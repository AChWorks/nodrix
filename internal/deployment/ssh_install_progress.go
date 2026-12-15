package deployment

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	"golang.org/x/crypto/ssh"
)

// Fixed native identity failure codes carry only an observation from the
// selected target. No remote log text, time value, certificate or secret
// is copied into a Controller receipt.
const (
	SSHInstallCertificateNotYetValid = "certificate_not_yet_valid"
	SSHInstallCertificateExpired     = "certificate_expired"
)

func sshInstallIdentityFailureDetail(code string) string {
	switch code {
	case SSHInstallCertificateNotYetValid:
		return "target reports a client trust certificate is not yet valid; check Controller and Node system clocks, then retry the original installation"
	case SSHInstallCertificateExpired:
		return "target reports a client trust certificate has expired; check system clocks and selected certificate validity, then reconcile the original installation"
	}
	return ""
}

// SSHInstallIdentityFailureReason recognizes only the terminal diagnostic
// built from the fixed observation and a confirmed native failure.
func SSHInstallIdentityFailureReason(stage, class string) string {
	if class != "native_failure" {
		return ""
	}
	for _, code := range []string{SSHInstallCertificateNotYetValid, SSHInstallCertificateExpired} {
		if stage == "deployment.ssh.identity."+code+"/deployment.ssh.exit" {
			return code
		}
	}
	return ""
}

// SSHInstallProgress is observation, never proof of native activation.
// Target file sizes are reported by the selected SSH peer; the controller
// independently counts the target SSH stream (including SSH protocol,
// excluding TCP/IP headers, outer jump encapsulation and target HTTPS).
// Expected sizes come from the selected immutable release identity.
type SSHInstallProgress struct {
	Stage                 string
	Source                string
	UnavailableSource     string
	UnavailableStage      string
	AcquisitionExit       int
	LauncherBytes         *int64
	ArtifactBytes         *int64
	ExpectedLauncherBytes int64
	ExpectedArtifactBytes int64
	SSHReadBytes          int64
	SSHWrittenBytes       int64
}

var installStageOrder = map[string]int{
	"connecting": 1, "authenticated": 2, "launcher_acquire": 3,
	"launcher_verify": 4, "artifact_acquire": 5, "artifact_verify": 6,
	"native_setup": 7, "identity_prepare": 8, "service_install": 9,
	"controller_source": 2,
}

type measuredSSHConn struct {
	net.Conn
	read, written *atomic.Int64
}

func (c measuredSSHConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c measuredSSHConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

// Fixed-format stderr records are only target-reported observations.
// Discard every other byte, including hostile output and secrets. The
// small parser buffer limits a protocol line, not the install's output
// or artifact size. Invalid/oversize records never stop an installation.
type sshInstallObserver struct {
	mu                     sync.Mutex
	read, written          atomic.Int64
	progress               SSHInstallProgress
	onProgress             func(SSHInstallProgress)
	line                   [128]byte
	n                      int
	discard                bool
	acquisitionUnavailable bool
	identityFailure        string
}

func newSSHInstallObserver(plan releasepackaging.AgentInstallPlan, notify func(SSHInstallProgress)) *sshInstallObserver {
	launcher, artifact := plan.ExpectedBytes()
	return &sshInstallObserver{onProgress: notify, progress: SSHInstallProgress{Source: plan.Source(), ExpectedLauncherBytes: launcher, ExpectedArtifactBytes: artifact}}
}

func (o *sshInstallObserver) wrap(c net.Conn) net.Conn {
	return measuredSSHConn{Conn: c, read: &o.read, written: &o.written}
}

func (o *sshInstallObserver) snapshot() SSHInstallProgress {
	v := o.progress
	v.SSHReadBytes, v.SSHWrittenBytes = o.read.Load(), o.written.Load()
	return v
}

func (o *sshInstallObserver) report() {
	if o.onProgress != nil {
		o.onProgress(o.snapshot())
	}
}

// Called serially before session output begins.
func (o *sshInstallObserver) stage(stage string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.progress.Stage = stage
	o.report()
}

func (o *sshInstallObserver) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, b := range p {
		if b == '\n' {
			if !o.discard {
				o.parse(string(o.line[:o.n]))
			}
			o.n, o.discard = 0, false
		} else if !o.discard {
			if o.n == len(o.line) {
				o.discard = true
			} else {
				o.line[o.n] = b
				o.n++
			}
		}
	}
	return len(p), nil
}

func (o *sshInstallObserver) parse(line string) {
	fields := strings.Fields(line)
	if len(fields) != 3 || fields[0] != "NODRIX_INSTALL_PROGRESS_V1" {
		return
	}
	stage, value := fields[1], fields[2]
	if stage == "identity_failure" {
		if o.progress.Stage == "identity_prepare" && sshInstallIdentityFailureDetail(value) != "" {
			o.identityFailure = value
		}
		return
	}
	if stage == "source_unavailable" {
		// A marker alone is only observation. Fallback additionally
		// requires the exact reserved terminal status of the trusted
		// launcher, never absence of a native-setup progress frame.
		n, err := strconv.Atoi(value)
		if err == nil && n > 0 && n <= 255 &&
			(o.progress.Stage == "launcher_acquire" || o.progress.Stage == "artifact_acquire") && o.progress.Source != "controller_local" {
			o.acquisitionUnavailable = true
			o.progress.UnavailableSource = o.progress.Source
			o.progress.UnavailableStage = o.progress.Stage
			o.progress.AcquisitionExit = n
			o.report()
		}
		return
	}
	rank := installStageOrder[stage]
	// Remote peers cannot assert the Controller-owned handshake stages.
	// Never regress the stage or a file size within one acquisition.
	if rank < installStageOrder["launcher_acquire"] || rank < installStageOrder[o.progress.Stage] {
		return
	}
	changed := stage != o.progress.Stage
	switch stage {
	case "launcher_acquire", "launcher_verify", "artifact_acquire", "artifact_verify":
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n < 0 || strconv.FormatInt(n, 10) != value {
			return
		}
		target := &o.progress.ArtifactBytes
		if stage == "launcher_acquire" || stage == "launcher_verify" {
			target = &o.progress.LauncherBytes
		}
		if *target != nil && n < **target {
			return
		}
		if *target == nil || n != **target {
			*target = &n
			changed = true
		}
	default:
		if value != "-" {
			return
		}
	}
	if changed {
		if rank >= installStageOrder["native_setup"] {
			o.acquisitionUnavailable = false
		}
		if stage != "identity_prepare" {
			o.identityFailure = ""
		}
		o.progress.Stage = stage
		o.report()
	}
}

// RunSSHAgentInstallObserved invokes the existing release launcher. The
// only alternate source is the independently selected exact Controller
// artifact, used after an explicit pre-native acquisition failure. Both
// invocations use the same pinned SSH connection and native setup entry.
// A lost result, integrity failure or native failure is never replayed.
func RunSSHAgentInstallObserved(ctx context.Context, access SSHAccess, plan releasepackaging.AgentInstallPlan, invitation, localSource string, notify func(SSHInstallProgress)) (SSHInstallProgress, error) {
	command, err := plan.SSHCommand()
	if err != nil {
		return SSHInstallProgress{}, diagnostic.Wrap("deployment.ssh.install_plan", err)
	}
	if invitation == "" || strings.ContainsAny(invitation, "\r\n\x00") {
		return SSHInstallProgress{}, sshFailure("install_invitation", "validation", "select the exact independent enrollment invitation")
	}
	o := newSSHInstallObserver(plan, notify)
	o.stage("connecting")
	err = withSSHObserved(ctx, access, o.wrap, func(client *ssh.Client) error {
		o.stage("authenticated")
		err := runSSHBootstrapSessionStreams(ctx, client, command, strings.NewReader(invitation+"\n"), io.Discard, o)
		var terminal *ssh.ExitError
		o.mu.Lock()
		unavailable := o.acquisitionUnavailable
		o.mu.Unlock()
		if err == nil || !unavailable || !errors.As(err, &terminal) || terminal.ExitStatus() != releasepackaging.AgentAcquisitionUnavailableExit {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if localSource == "" {
			return diagnostic.WithDetail("deployment.ssh.acquire", "source_unavailable", "selected target-side release source unavailable; use an independently verified matching local artifact or restore the selected mirror", err)
		}
		o.mu.Lock()
		o.progress.Source = "controller_local"
		o.progress.Stage = "controller_source"
		o.progress.LauncherBytes, o.progress.ArtifactBytes = nil, nil
		o.acquisitionUnavailable, o.discard, o.n = false, false, 0
		o.identityFailure = ""
		o.report()
		o.mu.Unlock()
		localCommand, e := plan.SSHLocalCommand()
		if e != nil {
			return diagnostic.Wrap("deployment.ssh.install_plan", e)
		}
		member := Member{Name: "nodrix", Identity: plan.Artifact(), Executable: true}
		if !filepath.IsAbs(localSource) {
			return sshFailure("controller_source", "validation", "select the exact absolute Controller-local release artifact")
		}
		// Verify the opened local source before sending any artifact or
		// starting the fallback command. Reuse the same descriptor,
		// avoiding another local staging copy. Target launcher verifies
		// the streamed bytes independently before any native effects.
		verified := false
		e = withSelectedLocalMember(member, localSource, func(source *os.File) error {
			if e := copyVerifiedMember(ctx, io.Discard, member, source); e != nil {
				return e
			}
			if _, e := source.Seek(0, io.SeekStart); e != nil {
				return e
			}
			verified = true
			input := io.MultiReader(strings.NewReader(invitation+"\n"), io.LimitReader(source, member.Bytes))
			return runSSHBootstrapSessionStreams(ctx, client, localCommand, input, io.Discard, o)
		})
		if !verified && e != nil && ctx.Err() == nil {
			return diagnostic.WithDetail("deployment.ssh.controller_source", "source_unavailable", "matching Controller-local artifact could not be verified; restore the exact release source", e)
		}
		return e
	})
	o.mu.Lock()
	defer o.mu.Unlock()
	// Only a confirmed terminal exit can qualify a reported reason.
	// A lost result remains uncertain and success is not overridden.
	d := diagnostic.Describe(err)
	if detail := sshInstallIdentityFailureDetail(o.identityFailure); detail != "" &&
		d.Stage == "deployment.ssh.exit" && d.Class == "native_failure" {
		err = diagnostic.WithDetail("deployment.ssh.identity."+o.identityFailure, "native_failure", detail, err)
	}
	return o.snapshot(), err
}
