package deployment

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	"golang.org/x/crypto/ssh"
)

// SSHInstallProgress is observation, never proof of native activation.
// Target file sizes are reported by the selected SSH peer; the controller
// independently counts the target SSH stream (including SSH protocol,
// excluding TCP/IP headers, outer jump encapsulation and target HTTPS).
// Expected sizes come from the selected immutable release identity.
type SSHInstallProgress struct {
	Stage                 string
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
	mu            sync.Mutex
	read, written atomic.Int64
	progress      SSHInstallProgress
	onProgress    func(SSHInstallProgress)
	line          [128]byte
	n             int
	discard       bool
}

func newSSHInstallObserver(plan releasepackaging.AgentInstallPlan, notify func(SSHInstallProgress)) *sshInstallObserver {
	launcher, artifact := plan.ExpectedBytes()
	return &sshInstallObserver{onProgress: notify, progress: SSHInstallProgress{ExpectedLauncherBytes: launcher, ExpectedArtifactBytes: artifact}}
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
		o.progress.Stage = stage
		o.report()
	}
}

// RunSSHAgentInstallObserved invokes the existing release launcher. Its
// typed report is optional, and cannot change the native result. A lost
// SSH result remains unconfirmed; there is no retry or secondary executor.
func RunSSHAgentInstallObserved(ctx context.Context, access SSHAccess, plan releasepackaging.AgentInstallPlan, invitation string, notify func(SSHInstallProgress)) (SSHInstallProgress, error) {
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
		return runSSHBootstrapSessionStreams(ctx, client, command, strings.NewReader(invitation+"\n"), io.Discard, o)
	})
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.snapshot(), err
}
