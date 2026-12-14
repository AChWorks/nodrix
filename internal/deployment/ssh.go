package deployment

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	"golang.org/x/crypto/ssh"
)

// SSHPeer is an explicitly trusted endpoint/account, not a discovered host
// key or authorization grant. The jump and the final peer each have their own
// independently selected identity and credentials.
type SSHPeer struct {
	Address       string `json:"address"`
	User          string `json:"user"`
	HostKeySHA256 string `json:"host_key_sha256"`
}

func sshFailure(stage, class, detail string) error {
	return diagnostic.Known("deployment.ssh."+stage, class, errors.New(detail))
}

func (p SSHPeer) Validate() error {
	host, port, err := net.SplitHostPort(p.Address)
	n, e := strconv.Atoi(port)
	pin, k := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.HostKeySHA256, "SHA256:"))
	if err != nil || e != nil || host == "" || n < 1 || n > 65535 ||
		strings.ContainsAny(p.Address, "\x00\r\n\t ") || p.User == "" || strings.ContainsAny(p.User, "\x00\r\n") ||
		!strings.HasPrefix(p.HostKeySHA256, "SHA256:") || k != nil || len(pin) != 32 ||
		p.HostKeySHA256 != "SHA256:"+base64.RawStdEncoding.EncodeToString(pin) {
		return sshFailure("peer", "validation", "select SSH address with port, account and verified SHA256 host key")
	}
	return nil
}

// SSHAuthentication is deliberately opaque to ordinary JSON/log output.
// The recoverable material is serialized only inside the encryption boundary.
type SSHAuthentication struct {
	material sshAuthMaterial
	auth     ssh.AuthMethod
}
type sshAuthMaterial struct {
	Kind       string `json:"kind"`
	Password   string `json:"password,omitempty"`
	Key        []byte `json:"key,omitempty"`
	Passphrase []byte `json:"passphrase,omitempty"`
}

func (SSHAuthentication) String() string   { return "[protected SSH authentication]" }
func (SSHAuthentication) GoString() string { return "[protected SSH authentication]" }

func SSHPassword(password string) (SSHAuthentication, error) {
	return newSSHAuthentication(sshAuthMaterial{Kind: "password", Password: password})
}
func SSHPrivateKey(key, passphrase []byte) (SSHAuthentication, error) {
	return newSSHAuthentication(sshAuthMaterial{Kind: "key", Key: append([]byte(nil), key...), Passphrase: append([]byte(nil), passphrase...)})
}
func (a SSHAuthentication) method() (ssh.AuthMethod, error) {
	if a.auth == nil {
		return nil, sshFailure("authentication", "configuration", "invalid selected SSH password or private key/passphrase")
	}
	return a.auth, nil
}
func newSSHAuthentication(m sshAuthMaterial) (SSHAuthentication, error) {
	a := SSHAuthentication{material: m}
	switch m.Kind {
	case "password":
		if m.Password != "" && len(m.Key) == 0 && len(m.Passphrase) == 0 {
			a.auth = ssh.Password(m.Password)
			return a, nil
		}
	case "key":
		if m.Password != "" || len(m.Key) == 0 {
			break
		}
		var signer ssh.Signer
		var err error
		if len(m.Passphrase) == 0 {
			signer, err = ssh.ParsePrivateKey(m.Key)
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(m.Key, m.Passphrase)
		}
		if err == nil {
			a.auth = ssh.PublicKeys(signer)
			return a, nil
		}
	}
	return SSHAuthentication{}, sshFailure("authentication", "configuration", "invalid selected SSH password or private key/passphrase")
}

// SSHLogin binds opaque authentication to the exact independently
// selected peer. In particular, a caller loading a saved credential
// cannot extract its authentication or retarget it by editing metadata.
type SSHLogin struct {
	peer           SSHPeer
	authentication SSHAuthentication
}

func NewSSHLogin(peer SSHPeer, auth SSHAuthentication) (SSHLogin, error) {
	if err := peer.Validate(); err != nil {
		return SSHLogin{}, err
	}
	if _, err := auth.method(); err != nil {
		return SSHLogin{}, err
	}
	return SSHLogin{peer: peer, authentication: auth}, nil
}
func (l SSHLogin) Peer() SSHPeer  { return l.peer }
func (SSHLogin) String() string   { return "[protected selected SSH login]" }
func (SSHLogin) GoString() string { return "[protected selected SSH login]" }

type SSHAccess struct {
	Target SSHLogin
	Jump   *SSHLogin
}

func (l SSHLogin) config() (*ssh.ClientConfig, error) {
	if err := l.peer.Validate(); err != nil {
		return nil, err
	}
	method, err := l.authentication.method()
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{User: l.peer.User, Auth: []ssh.AuthMethod{method}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if ssh.FingerprintSHA256(key) != l.peer.HostKeySHA256 {
			return sshFailure("host_key", "conflict", "SSH host key differs from independently selected identity")
		}
		return nil
	}}, nil
}

func sshHandshake(ctx context.Context, raw net.Conn, peer SSHPeer, config *ssh.ClientConfig, stage string) (*ssh.Client, error) {
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	conn, ch, req, err := ssh.NewClientConn(raw, peer.Address, config)
	stop()
	if ctx.Err() != nil {
		raw.Close()
		return nil, diagnostic.Wrap("deployment.ssh."+stage, ctx.Err())
	}
	if err != nil {
		raw.Close()
		// A peer can include arbitrary text in authentication errors. The
		// typed local host-key rejection is meaningful; never print raw SSH
		// errors, banners, disconnects or credential material.
		d := diagnostic.Describe(err)
		if d.Stage == "deployment.ssh.host_key" {
			return nil, err
		}
		return nil, diagnostic.WithDetail("deployment.ssh."+stage, "connection", "SSH handshake failed; check selected host identity, account and authentication", err)
	}
	return ssh.NewClient(conn, ch, req), nil
}

// Scope is bootstrap/recovery only. No exported raw client, arbitrary
// command, automatic credential forwarding, PTY, agent forwarding or shell.
func withSSH(ctx context.Context, access SSHAccess, use func(*ssh.Client) error) error {
	tc, err := access.Target.config()
	if err != nil {
		return err
	}
	var jc *ssh.ClientConfig
	var selectedJump SSHLogin
	if access.Jump != nil {
		selectedJump = *access.Jump
		jc, err = selectedJump.config()
		if err != nil {
			return err
		}
	}
	var dial net.Dialer
	var raw net.Conn
	if access.Jump != nil {
		raw, err = dial.DialContext(ctx, "tcp", selectedJump.peer.Address)
		if err != nil {
			return diagnostic.Wrap("deployment.ssh.jump_connect", err)
		}
		jump, e := sshHandshake(ctx, raw, selectedJump.peer, jc, "jump_handshake")
		if e != nil {
			return e
		}
		defer jump.Close()
		raw, err = jump.DialContext(ctx, "tcp", access.Target.peer.Address)
	} else {
		raw, err = dial.DialContext(ctx, "tcp", access.Target.peer.Address)
	}
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.target_connect", err)
	}
	client, err := sshHandshake(ctx, raw, access.Target.peer, tc, "target_handshake")
	if err != nil {
		return err
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	if err := ctx.Err(); err != nil {
		return diagnostic.Wrap("deployment.ssh.operation", err)
	}
	return use(client)
}

// VerifySSHAccess proves the selected authenticated SSH transport only. It
// does not claim installation, native privilege or Agent readiness.
func VerifySSHAccess(ctx context.Context, access SSHAccess) error {
	return withSSH(ctx, access, func(*ssh.Client) error { return nil })
}

// SSHLifecycleSelection refers to an already selected and staged remote
// executable and protected local plan. This consumer does not distribute
// files, establish artifact provenance or change the remote account.
type SSHLifecycleSelection struct {
	Executable string
	Plan       string
}
type SSHLifecycleAction string

const (
	SSHInstallPreview       SSHLifecycleAction = "install-preview"
	SSHInstallPrepare       SSHLifecycleAction = "install-prepare"
	SSHEnrollmentPrepare    SSHLifecycleAction = "enrollment-prepare"
	SSHNodeIdentityPrepare  SSHLifecycleAction = "node-identity-prepare"
	sshNodeIdentityFinalize SSHLifecycleAction = "node-identity-finalize"
)

func remotePath(p string) bool {
	return path.IsAbs(p) && path.Clean(p) == p && !strings.ContainsRune(p, 0)
}
func shellLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

// RunSSHLifecycle consumes the already-existing native lifecycle command.
// Only the selected typed lifecycle actions are accepted. Result stdout is private,
// untrusted remote evidence for the caller to decode; stderr is not a log
// sink. A lost result after Start is uncertain, never an automatic retry.
func lifecycleCommand(selected SSHLifecycleSelection, action SSHLifecycleAction, out io.Writer) (string, error) {
	if !remotePath(selected.Executable) || !remotePath(selected.Plan) || out == nil {
		return "", sshFailure("selection", "validation", "select absolute remote executable and protected plan paths")
	}
	switch action {
	case SSHInstallPreview, SSHInstallPrepare, SSHEnrollmentPrepare, SSHNodeIdentityPrepare, sshNodeIdentityFinalize:
	default:
		return "", sshFailure("action", "validation", "select an existing typed bootstrap lifecycle action")
	}
	return "exec " + shellLiteral(selected.Executable) + " deployment-local -action " + string(action) + " -plan " + shellLiteral(selected.Plan), nil
}

func RunSSHLifecycle(ctx context.Context, access SSHAccess, selected SSHLifecycleSelection, action SSHLifecycleAction, out io.Writer) error {
	if action == sshNodeIdentityFinalize {
		return sshFailure("action", "validation", "select the exact staged public identity response")
	}
	command, err := lifecycleCommand(selected, action, out)
	if err != nil {
		return err
	}
	return runSSHBootstrapCommand(ctx, access, command, out)
}

// Read exact retained worker intent or its durable activation status;
// neither action schedules or admits an effect.
func workerObservationCommand(executable, store, operation string, prepared bool, out io.Writer) (string, error) {
	if !remotePath(executable) || !remotePath(store) || !protocol.ValidID(operation) || out == nil {
		return "", sshFailure("worker_selection", "validation", "select exact remote executable, version store and operation")
	}
	flag := "-status"
	if prepared {
		flag = "-prepared"
	}
	return "exec " + shellLiteral(executable) + " deployment-worker -store " + shellLiteral(store) + " " + flag + " " + shellLiteral(operation), nil
}

func ObserveSSHWorker(ctx context.Context, access SSHAccess, executable, store, operation string, prepared bool, out io.Writer) error {
	command, err := workerObservationCommand(executable, store, operation, prepared, out)
	if err != nil {
		return err
	}
	return runSSHBootstrapCommand(ctx, access, command, out)
}

// Explicitly submit the retained native worker plan through the existing
// local scheduler, with the selected exact worker byte identity. This is
// not an Agent update transport or arbitrary remote process execution.
func workerScheduleCommand(executable, plan string, worker artifact.Identity, out io.Writer) (string, error) {
	if !remotePath(executable) || !remotePath(plan) || !validVersion(worker) || out == nil {
		return "", sshFailure("worker_selection", "validation", "select exact remote executable, retained plan and worker byte identity")
	}
	return "exec " + shellLiteral(executable) + " deployment-worker -plan " + shellLiteral(plan) + " -schedule -worker-sha256 " + worker.SHA256 + " -worker-bytes " + strconv.FormatInt(worker.Bytes, 10), nil
}

func ScheduleSSHWorker(ctx context.Context, access SSHAccess, executable, plan string, worker artifact.Identity, out io.Writer) error {
	command, err := workerScheduleCommand(executable, plan, worker, out)
	if err != nil {
		return err
	}
	return runSSHBootstrapCommand(ctx, access, command, out)
}

func runSSHBootstrapCommand(ctx context.Context, access SSHAccess, command string, out io.Writer) error {
	return withSSH(ctx, access, func(client *ssh.Client) error {
		return runSSHBootstrapSession(ctx, client, command, out)
	})
}

func runSSHBootstrapSession(ctx context.Context, client *ssh.Client, command string, out io.Writer) error {
	return runSSHBootstrapSessionInput(ctx, client, command, nil, out)
}

func runSSHBootstrapSessionInput(ctx context.Context, client *ssh.Client, command string, input io.Reader, out io.Writer) error {
	session, err := client.NewSession()
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.session", err)
	}
	defer session.Close()
	if err := ctx.Err(); err != nil {
		return diagnostic.Wrap("deployment.ssh.before_start", err)
	}
	session.Stdin, session.Stdout, session.Stderr = input, out, io.Discard
	if err = session.Start(command); err != nil {
		return diagnostic.WithDetail("deployment.ssh.start", "outcome_unknown", "remote lifecycle admission unconfirmed; inspect exact native state before retrying", err)
	}
	if err = session.Wait(); err != nil {
		var exit *ssh.ExitError
		if errors.As(err, &exit) && exit.ExitStatus() >= 0 {
			return diagnostic.WithDetail("deployment.ssh.exit", "native_failure", fmt.Sprintf("remote lifecycle returned exit status %d; inspect its native result", exit.ExitStatus()), err)
		}
		return diagnostic.WithDetail("deployment.ssh.wait", "outcome_unknown", "remote lifecycle result unconfirmed; inspect exact native state before retrying", err)
	}
	return nil
}

// RunSSHAgentInstall uses the native release launcher, with target-side
// downloads and the exact independently selected invitation. The target's
// raw output is not authoritative or logged. A lost SSH result remains
// outcome_unknown and must be reconciled through native/Controller state.
func RunSSHAgentInstall(ctx context.Context, access SSHAccess, plan releasepackaging.AgentInstallPlan, invitation string) error {
	command, err := plan.SSHCommand()
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.install_plan", err)
	}
	if invitation == "" || strings.ContainsAny(invitation, "\r\n\x00") {
		return sshFailure("install_invitation", "validation", "select the exact independent enrollment invitation")
	}
	return withSSH(ctx, access, func(client *ssh.Client) error {
		return runSSHBootstrapSessionInput(ctx, client, command, strings.NewReader(invitation+"\n"), io.Discard)
	})
}
