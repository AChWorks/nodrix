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
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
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

func (p SSHPeer) validateEndpoint() error {
	host, port, err := net.SplitHostPort(p.Address)
	n, e := strconv.Atoi(port)
	if err != nil || e != nil || host == "" || n < 1 || n > 65535 ||
		strings.ContainsAny(p.Address, "\x00\r\n\t ") || p.User == "" || strings.ContainsAny(p.User, "\x00\r\n") {
		return sshFailure("peer", "validation", "select SSH address with port and account")
	}
	return nil
}

func (p SSHPeer) Validate() error {
	if err := p.validateEndpoint(); err != nil {
		return err
	}
	pin, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(p.HostKeySHA256, "SHA256:"))
	if !strings.HasPrefix(p.HostKeySHA256, "SHA256:") || err != nil || len(pin) != 32 ||
		p.HostKeySHA256 != "SHA256:"+base64.RawStdEncoding.EncodeToString(pin) {
		return sshFailure("peer", "validation", "select verified SHA256 host key")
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

// A fingerprint identifies a key, not its SSH signature algorithm. A server
// may offer several keys and the default negotiation can select a different
// one from the independently supplied pin. Only after that mismatch, retry
// with each supported ordinary host-key algorithm. Every attempt still
// checks the exact pin in the handshake before any authentication.
func withPinnedSSH(ctx context.Context, l SSHLogin, attempt func(*ssh.ClientConfig) error) error {
	cfg, err := l.config()
	if err != nil {
		return err
	}
	verify := cfg.HostKeyCallback
	matched, rejected := false, false
	cfg.HostKeyCallback = func(host string, remote net.Addr, key ssh.PublicKey) error {
		err := verify(host, remote, key)
		matched = err == nil
		rejected = err != nil
		return err
	}
	err = attempt(cfg)
	if err == nil || !rejected {
		return err
	}
	conflict := err
	// ssh-rsa is still in the library's default host-key negotiation.
	// Preserve that existing compatibility rather than admitting it as a
	// new algorithm; the exact fingerprint remains mandatory.
	algorithms := append(ssh.SupportedAlgorithms().HostKeys, ssh.KeyAlgoRSA)
	for _, algorithm := range algorithms {
		if err := ctx.Err(); err != nil {
			return diagnostic.Wrap("deployment.ssh.handshake", err)
		}
		switch algorithm {
		case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA:
		default:
			continue
		}
		matched, rejected = false, false
		cfg.HostKeyAlgorithms = []string{algorithm}
		err = attempt(cfg)
		if err == nil || matched {
			// A matching host may have rejected credentials, or the
			// selected operation may have failed. Never repeat it.
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return diagnostic.Wrap("deployment.ssh.handshake", err)
	}
	return conflict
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

// One selected route for ordinary SSH, recovery and key observation.
// The optional jump is authenticated only under its independently pinned
// identity. No exported raw client or arbitrary proxy operation.
func withSSHRoute(ctx context.Context, address string, selectedJump *SSHLogin, use func(func() (net.Conn, error)) error) error {
	var dial net.Dialer
	if selectedJump != nil {
		return withPinnedSSH(ctx, *selectedJump, func(jc *ssh.ClientConfig) error {
			jumpRaw, err := dial.DialContext(ctx, "tcp", selectedJump.peer.Address)
			if err != nil {
				return diagnostic.Wrap("deployment.ssh.jump_connect", err)
			}
			jump, err := sshHandshake(ctx, jumpRaw, selectedJump.peer, jc, "jump_handshake")
			if err != nil {
				return err
			}
			defer jump.Close()
			stop := context.AfterFunc(ctx, func() { jump.Close() })
			defer stop()
			return use(func() (net.Conn, error) {
				raw, err := jump.DialContext(ctx, "tcp", address)
				if err != nil {
					return nil, diagnostic.Wrap("deployment.ssh.target_connect", err)
				}
				return raw, nil
			})
		})
	}
	return use(func() (net.Conn, error) {
		raw, err := dial.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, diagnostic.Wrap("deployment.ssh.target_connect", err)
		}
		return raw, nil
	})
}

func withSSHTransport(ctx context.Context, address string, selectedJump *SSHLogin, use func(net.Conn) error) error {
	return withSSHRoute(ctx, address, selectedJump, func(dial func() (net.Conn, error)) error {
		raw, err := dial()
		if err != nil {
			return err
		}
		defer raw.Close()
		return use(raw)
	})
}

// Scope is bootstrap/recovery only. No exported raw client, arbitrary
// command, automatic credential forwarding, PTY, agent forwarding or shell.
func withSSH(ctx context.Context, access SSHAccess, use func(*ssh.Client) error) error {
	return withSSHObserved(ctx, access, nil, use)
}

func withSSHObserved(ctx context.Context, access SSHAccess, wrap func(net.Conn) net.Conn, use func(*ssh.Client) error) error {
	// Reject invalid target selections before authenticating the jump.
	if _, err := access.Target.config(); err != nil {
		return err
	}
	return withSSHRoute(ctx, access.Target.peer.Address, access.Jump, func(dial func() (net.Conn, error)) error {
		return withPinnedSSH(ctx, access.Target, func(tc *ssh.ClientConfig) error {
			raw, err := dial()
			if err != nil {
				return err
			}
			defer raw.Close()
			if wrap != nil {
				raw = wrap(raw)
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
		})
	})
}

// SSHHostKeyObservation is a negotiated, signature-checked key observed
// on the selected route, not a trusted peer or permission to authenticate.
// The operator can compare it independently or supply an existing pin.
type SSHHostKeyObservation struct {
	Peer       SSHPeer   `json:"peer"`
	Algorithm  string    `json:"algorithm"`
	ObservedAt time.Time `json:"observed_at"`
}

func ObserveSSHHostKey(ctx context.Context, peer SSHPeer, jump *SSHLogin) (out SSHHostKeyObservation, err error) {
	if err = peer.validateEndpoint(); err != nil {
		return out, err
	}
	peer.HostKeySHA256 = ""
	// The Go SSH client verifies the exchange signature before invoking
	// this callback. Always abort at that boundary: no target auth method,
	// password, private key, session or command is sent.
	observed := errors.New("host key observation complete")
	err = withSSHTransport(ctx, peer.Address, jump, func(raw net.Conn) error {
		cfg := &ssh.ClientConfig{User: peer.User, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			peer.HostKeySHA256 = ssh.FingerprintSHA256(key)
			out = SSHHostKeyObservation{Peer: peer, Algorithm: key.Type(), ObservedAt: time.Now().UTC()}
			return observed
		}}
		client, e := sshHandshake(ctx, raw, peer, cfg, "observe_host_key")
		if client != nil {
			client.Close()
		}
		if ctx.Err() != nil {
			return diagnostic.Wrap("deployment.ssh.observe_host_key", ctx.Err())
		}
		if errors.Is(e, observed) && out.Peer.HostKeySHA256 != "" {
			return nil
		}
		if e != nil {
			return e
		}
		return sshFailure("observe_host_key", "unknown", "no negotiated host key observed")
	})
	if err != nil {
		return SSHHostKeyObservation{}, err
	}
	return out, nil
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
	return runSSHBootstrapSessionStreams(ctx, client, command, input, out, io.Discard)
}

func runSSHBootstrapSessionStreams(ctx context.Context, client *ssh.Client, command string, input io.Reader, out, stderr io.Writer) error {
	session, err := client.NewSession()
	if err != nil {
		return diagnostic.Wrap("deployment.ssh.session", err)
	}
	defer session.Close()
	if err := ctx.Err(); err != nil {
		return diagnostic.Wrap("deployment.ssh.before_start", err)
	}
	session.Stdin, session.Stdout, session.Stderr = input, out, stderr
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
