package deployment

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"golang.org/x/crypto/ssh"
)

func sshFixtureSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type sshFixture struct {
	peer         SSHPeer
	authAttempts atomic.Int32
	channels     atomic.Int32
	commands     chan string
}

func startSSHFixture(t *testing.T, password string, pub ssh.PublicKey, jumpTarget string) *sshFixture {
	return startSSHFixtureWithSession(t, password, pub, jumpTarget, nil)
}

func startSSHFixtureWithSession(t *testing.T, password string, pub ssh.PublicKey, jumpTarget string, handleSession func(ssh.Channel, <-chan *ssh.Request)) *sshFixture {
	return startSSHFixtureWithKeys(t, password, pub, jumpTarget, handleSession)
}

func startSSHFixtureWithKeys(t *testing.T, password string, pub ssh.PublicKey, jumpTarget string, handleSession func(ssh.Channel, <-chan *ssh.Request), additional ...ssh.Signer) *sshFixture {
	t.Helper()
	signer := sshFixtureSigner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	f := &sshFixture{peer: SSHPeer{Address: listener.Addr().String(), User: "fixture-user", HostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey())}, commands: make(chan string, 8)}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			f.authAttempts.Add(1)
			if c.User() == f.peer.User && password != "" && string(p) == password {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			f.authAttempts.Add(1)
			if c.User() == f.peer.User && pub != nil && bytes.Equal(pub.Marshal(), k.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected")
		},
	}
	cfg.AddHostKey(signer)
	for _, key := range additional {
		cfg.AddHostKey(key)
	}
	go func() {
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			go func() {
				defer conn.Close()
				sc, chans, reqs, e := ssh.NewServerConn(conn, cfg)
				if e != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					switch ch.ChannelType() {
					case "session":
						if jumpTarget != "" {
							ch.Reject(ssh.Prohibited, "not a session host")
							continue
						}
						channel, requests, e := ch.Accept()
						if e != nil {
							continue
						}
						go func() {
							defer channel.Close()
							if handleSession != nil {
								handleSession(channel, requests)
								return
							}
							for req := range requests {
								var data struct{ Command string }
								if req.Type != "exec" || ssh.Unmarshal(req.Payload, &data) != nil {
									req.Reply(false, nil)
									continue
								}
								f.commands <- data.Command
								req.Reply(true, nil)
								switch {
								case strings.Contains(data.Command, "/lost"):
									return // accepted command, missing terminal status
								case strings.Contains(data.Command, "/slow"):
									io.Copy(io.Discard, channel)
									return
								default:
									io.WriteString(channel, "{\"fixture\":true}\n")
									io.WriteString(channel.Stderr(), "untrusted-remote-secret")
									status := uint32(0)
									if strings.Contains(data.Command, "/failed") {
										status = 19
									}
									channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
									return
								}
							}
						}()
					case "direct-tcpip":
						var v struct {
							Host       string
							Port       uint32
							Origin     string
							OriginPort uint32
						}
						if ssh.Unmarshal(ch.ExtraData(), &v) != nil || jumpTarget == "" || net.JoinHostPort(v.Host, fmt.Sprint(v.Port)) != jumpTarget {
							ch.Reject(ssh.Prohibited, "wrong test target")
							continue
						}
						f.channels.Add(1)
						target, e := net.Dial("tcp", jumpTarget)
						if e != nil {
							ch.Reject(ssh.ConnectionFailed, "target unavailable")
							continue
						}
						channel, requests, e := ch.Accept()
						if e != nil {
							target.Close()
							continue
						}
						go ssh.DiscardRequests(requests)
						go func() {
							defer channel.Close()
							defer target.Close()
							done := make(chan struct{})
							go func() { io.Copy(channel, target); close(done) }()
							io.Copy(target, channel)
							target.Close()
							<-done
						}()
					default:
						ch.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}()
		}
	}()
	return f
}

func TestSSHPinnedAlternativeHostKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaKey)
	if err != nil {
		t.Fatal(err)
	}
	target := startSSHFixtureWithKeys(t, "target-password", nil, "", nil, rsaSigner, ecdsaSigner)
	jump := startSSHFixtureWithKeys(t, "jump-password", nil, target.peer.Address, nil, rsaSigner, ecdsaSigner)
	targetAuth, _ := SSHPassword("target-password")
	jumpAuth, _ := SSHPassword("jump-password")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	for _, tc := range []struct {
		name string
		pin  string
	}{
		{"ed25519", target.peer.HostKeySHA256},
		{"rsa", ssh.FingerprintSHA256(rsaSigner.PublicKey())},
		{"ecdsa", ssh.FingerprintSHA256(ecdsaSigner.PublicKey())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := target.peer
			peer.HostKeySHA256 = tc.pin
			login, e := NewSSHLogin(peer, targetAuth)
			if e != nil {
				t.Fatal(e)
			}
			before := target.authAttempts.Load()
			if e = VerifySSHAccess(ctx, SSHAccess{Target: login}); e != nil || target.authAttempts.Load() != before+1 {
				t.Fatalf("selected host key: %v, auth attempts %d", e, target.authAttempts.Load()-before)
			}
		})
	}

	observed, err := ObserveSSHHostKey(ctx, target.peer, nil)
	if err != nil {
		t.Fatal(err)
	}
	targetPeer := target.peer
	for _, pin := range []string{target.peer.HostKeySHA256, ssh.FingerprintSHA256(rsaSigner.PublicKey()), ssh.FingerprintSHA256(ecdsaSigner.PublicKey())} {
		if pin != observed.Peer.HostKeySHA256 {
			targetPeer.HostKeySHA256 = pin
			break
		}
	}
	targetLogin, _ := NewSSHLogin(targetPeer, targetAuth)
	jumpPeer := jump.peer
	jumpPeer.HostKeySHA256 = ssh.FingerprintSHA256(rsaSigner.PublicKey())
	jumpLogin, _ := NewSSHLogin(jumpPeer, jumpAuth)
	jumpBefore, targetBefore, channelsBefore := jump.authAttempts.Load(), target.authAttempts.Load(), jump.channels.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: targetLogin, Jump: &jumpLogin}); err != nil ||
		jump.authAttempts.Load() != jumpBefore+1 || target.authAttempts.Load() != targetBefore+1 || jump.channels.Load() <= channelsBefore+1 {
		t.Fatalf("pinned alternative keys via jump: %v, jump auth %d, target auth %d, channels %d", err,
			jump.authAttempts.Load()-jumpBefore, target.authAttempts.Load()-targetBefore, jump.channels.Load()-channelsBefore)
	}
	wrong := target.peer
	wrong.HostKeySHA256 = ssh.FingerprintSHA256(sshFixtureSigner(t).PublicKey())
	bad, _ := NewSSHLogin(wrong, targetAuth)
	before := target.authAttempts.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: bad}); err == nil || diagnostic.Describe(err).Class != "conflict" || target.authAttempts.Load() != before {
		t.Fatalf("wrong pin sent credentials or lost conflict: %v", err)
	}
	jumpBefore, targetBefore, channelsBefore = jump.authAttempts.Load(), target.authAttempts.Load(), jump.channels.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: bad, Jump: &jumpLogin}); err == nil ||
		diagnostic.Describe(err).Class != "conflict" || jump.authAttempts.Load() != jumpBefore+1 ||
		target.authAttempts.Load() != targetBefore || jump.channels.Load() <= channelsBefore+1 {
		t.Fatalf("wrong target pin via jump: %v, jump auth %d, target auth %d, channels %d", err,
			jump.authAttempts.Load()-jumpBefore, target.authAttempts.Load()-targetBefore, jump.channels.Load()-channelsBefore)
	}
	badJumpPeer := jump.peer
	badJumpPeer.HostKeySHA256 = ssh.FingerprintSHA256(sshFixtureSigner(t).PublicKey())
	badJump, _ := NewSSHLogin(badJumpPeer, jumpAuth)
	jumpBefore, targetBefore, channelsBefore = jump.authAttempts.Load(), target.authAttempts.Load(), jump.channels.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: targetLogin, Jump: &badJump}); err == nil ||
		diagnostic.Describe(err).Class != "conflict" || jump.authAttempts.Load() != jumpBefore ||
		target.authAttempts.Load() != targetBefore || jump.channels.Load() != channelsBefore {
		t.Fatalf("wrong jump pin: %v, jump auth %d, target auth %d, channels %d", err,
			jump.authAttempts.Load()-jumpBefore, target.authAttempts.Load()-targetBefore, jump.channels.Load()-channelsBefore)
	}
	wrongPassword, _ := SSHPassword("wrong-password")
	badAuth, _ := NewSSHLogin(targetPeer, wrongPassword)
	before = target.authAttempts.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: badAuth}); err == nil || target.authAttempts.Load() != before+1 {
		t.Fatalf("authentication retried: %v", err)
	}
	jumpBefore, targetBefore = jump.authAttempts.Load(), target.authAttempts.Load()
	if err = VerifySSHAccess(ctx, SSHAccess{Target: badAuth, Jump: &jumpLogin}); err == nil ||
		jump.authAttempts.Load() != jumpBefore+1 || target.authAttempts.Load() != targetBefore+1 {
		t.Fatalf("authentication retried via jump: %v, jump auth %d, target auth %d", err,
			jump.authAttempts.Load()-jumpBefore, target.authAttempts.Load()-targetBefore)
	}
}

func TestSSHCredentialEncryptionAndSelection(t *testing.T) {
	dir := t.TempDir()
	writeKey := func(name string) string {
		p := filepath.Join(dir, name)
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, key, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := writeKey("key")
	key, e := LoadSSHCredentialKey(file)
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprint(key) != "[protected SSH credential key]" || fmt.Sprintf("%#v", key) != "[protected SSH credential key]" {
		t.Fatal("credential key formatting exposed private state")
	}
	wrong, e := LoadSSHCredentialKey(writeKey("other"))
	if e != nil {
		t.Fatal(e)
	}
	auth, e := SSHPassword("exact-fixture-secret with whitespace\n")
	if e != nil {
		t.Fatal(e)
	}
	binding := []byte("record-revision-peer")
	sealed, e := key.Seal(binding, auth)
	if e != nil {
		t.Fatal(e)
	}
	again, e := key.Seal(binding, auth)
	if e != nil || bytes.Equal(sealed, again) || bytes.Contains(sealed, []byte("exact-fixture-secret")) {
		t.Fatal("nonce or plaintext")
	}
	reloaded, e := LoadSSHCredentialKey(file)
	if e != nil {
		t.Fatal(e)
	}
	a, e := reloaded.Open(binding, sealed)
	if e != nil || a.material.Password != auth.material.Password {
		t.Fatal("reopen failed", e)
	}
	for _, tc := range []struct {
		k    SSHCredentialKey
		b, c []byte
	}{{wrong, binding, sealed}, {key, []byte("changed"), sealed}, {key, binding, append([]byte{2}, sealed[1:]...)}, {key, binding, sealed[:len(sealed)-1]}} {
		if _, e = tc.k.Open(tc.b, tc.c); e == nil || diagnostic.Describe(e).Class != "integrity" {
			t.Fatal("invalid selection admitted", e)
		}
	}
	//lint:ignore SA9005 Deliberately verify private authentication material cannot be JSON serialized.
	encoded, e := json.Marshal(auth)
	if e != nil || string(encoded) != "{}" || strings.Contains(fmt.Sprintf("%+v %#v", auth, auth), "fixture-secret") {
		t.Fatal("secret exposed")
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(file, link); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadSSHCredentialKey(link); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Chmod(file, 0640); e != nil {
		t.Fatal(e)
	}
	if _, e = LoadSSHCredentialKey(file); e == nil {
		t.Fatal("nonprivate key accepted")
	}
}

func TestSSHBootstrapTransport(t *testing.T) {
	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	block, e := ssh.MarshalPrivateKeyWithPassphrase(priv, "fixture", []byte("fixture-passphrase"))
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	key, e := SSHPrivateKey(pem.EncodeToMemory(block), []byte("fixture-passphrase"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = SSHPrivateKey(pem.EncodeToMemory(block), []byte("wrong")); e == nil {
		t.Fatal("wrong passphrase accepted")
	}
	target := startSSHFixture(t, "fixture-password", signer.PublicKey(), "")
	jump := startSSHFixture(t, "jump-password", nil, target.peer.Address)
	password, _ := SSHPassword("fixture-password")
	jumpPassword, _ := SSHPassword("jump-password")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	selected, e := NewSSHLogin(target.peer, password)
	if e != nil {
		t.Fatal(e)
	}
	copy := selected.Peer()
	copy.User = "other"
	if selected.Peer() != target.peer || strings.Contains(fmt.Sprintf("%+v %#v", selected, selected), "fixture-password") {
		t.Fatal("login binding or redaction")
	}
	direct := SSHAccess{Target: selected}
	if e = VerifySSHAccess(ctx, direct); e != nil {
		t.Fatal(e)
	}
	via := SSHAccess{Target: SSHLogin{peer: target.peer, authentication: key}, Jump: &SSHLogin{peer: jump.peer, authentication: jumpPassword}}
	if e = VerifySSHAccess(ctx, via); e != nil {
		t.Fatal(e)
	}
	before := target.authAttempts.Load()
	bad := direct
	bad.Target.peer.HostKeySHA256 = jump.peer.HostKeySHA256
	if e = VerifySSHAccess(ctx, bad); e == nil || diagnostic.Describe(e).Class != "conflict" || target.authAttempts.Load() != before {
		t.Fatal("target pin not enforced before auth", e)
	}
	bad = via
	bad.Jump = &SSHLogin{peer: jump.peer, authentication: jumpPassword}
	bad.Jump.peer.HostKeySHA256 = target.peer.HostKeySHA256
	before = jump.authAttempts.Load()
	if e = VerifySSHAccess(ctx, bad); e == nil || jump.authAttempts.Load() != before {
		t.Fatal("jump pin not enforced before auth", e)
	}
	wrong, _ := SSHPassword("wrong-password")
	bad = direct
	bad.Target.authentication = wrong
	if e = VerifySSHAccess(ctx, bad); e == nil || strings.Contains(e.Error(), "wrong-password") {
		t.Fatal("wrong password accepted or leaked")
	}
	var out bytes.Buffer
	sel := SSHLifecycleSelection{Executable: "/opt/nodrix", Plan: "/tmp/quoted'path"}
	if e = RunSSHLifecycle(ctx, via, sel, SSHInstallPreview, &out); e != nil || out.String() != "{\"fixture\":true}\n" {
		t.Fatal("typed command or stderr separation", e)
	}
	if c := <-target.commands; c != "exec '/opt/nodrix' deployment-local -action install-preview -plan '/tmp/quoted'\"'\"'path'" {
		t.Fatal("command encoding", c)
	}
	if e = RunSSHLifecycle(ctx, direct, sel, "arbitrary-shell", &out); e == nil {
		t.Fatal("unsupported action accepted")
	}
	worker := artifact.Identity{SHA256: strings.Repeat("a", 64), Bytes: 123}
	if e = ScheduleSSHWorker(ctx, direct, "/opt/nodrix", "/tmp/worker plan", worker, &out); e != nil {
		t.Fatal(e)
	}
	if c := <-target.commands; c != "exec '/opt/nodrix' deployment-worker -plan '/tmp/worker plan' -schedule -worker-sha256 "+worker.SHA256+" -worker-bytes 123" {
		t.Fatal("worker command selection", c)
	}
	if e = ScheduleSSHWorker(ctx, direct, "/opt/nodrix", "/tmp/worker plan", artifact.Identity{}, &out); e == nil {
		t.Fatal("unbound worker identity accepted")
	}

	for _, tc := range []struct{ plan, class string }{{"/failed", "native_failure"}, {"/lost", "outcome_unknown"}} {
		sel.Plan = tc.plan
		if e = RunSSHLifecycle(ctx, direct, sel, SSHInstallPrepare, &out); e == nil || diagnostic.Describe(e).Class != tc.class {
			t.Fatal("terminal outcome classification", e)
		}
		<-target.commands
	}
	sel.Plan = "/slow"
	short, stop := context.WithTimeout(ctx, 150*time.Millisecond)
	defer stop()
	if e = RunSSHLifecycle(short, direct, sel, SSHInstallPrepare, &out); e == nil || diagnostic.Describe(e).Class != "outcome_unknown" {
		t.Fatal("lost admitted command", e)
	}
	<-target.commands
	if strings.Contains(out.String(), "untrusted-remote-secret") {
		t.Fatal("untrusted stderr exposed")
	}
}

// Validate the fixed two-stage operation selection without opening any
// SSH connection. The existing native SSH fixture covers transport.
func TestSSHIdentityActionSelection(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	stage := SSHStageSelection{Directory: "/selected/bootstrap", Selection: Selection{Component: "nodrix", Version: "fixture", Members: []Member{{Name: "nodrix", Identity: artifact.Identity{SHA256: strings.Repeat("a", 64), Bytes: 1}, Executable: true}}}}
	response := SSHStageSelection{Directory: "/selected/response", Selection: Selection{Component: "nodrix", Version: "fixture", Members: []Member{{Name: "identity-finalize.json", Identity: artifact.Identity{SHA256: strings.Repeat("b", 64), Bytes: 1}}, {Name: "client.pem", Identity: artifact.Identity{SHA256: strings.Repeat("c", 64), Bytes: 1}}}}}
	sel := SSHLifecycleSelection{Executable: "/selected/bootstrap/nodrix", Plan: "/selected/bootstrap/identity-prepare.json"}
	got, err := lifecycleCommand(sel, SSHNodeIdentityPrepare, &out)
	if err != nil || !strings.Contains(got, " deployment-local -action node-identity-prepare -plan ") {
		t.Fatal("fixed prepare command", err)
	}
	if _, err = lifecycleCommand(sel, SSHLifecycleAction("unselected-command"), &out); err == nil {
		t.Fatal("arbitrary action accepted")
	}
	if err = RunSSHLifecycle(ctx, SSHAccess{}, sel, sshNodeIdentityFinalize, &out); err == nil {
		t.Fatal("direct finalize accepted")
	}
	if err = RunStagedSSHLifecycle(ctx, SSHAccess{}, stage, "nodrix", "identity-finalize.json", sshNodeIdentityFinalize, &out); err == nil {
		t.Fatal("one-stage finalize accepted")
	}
	for _, bad := range []SSHStageSelection{
		{Directory: stage.Directory, Selection: response.Selection},
		{Directory: response.Directory, Selection: Selection{Component: "nodrix", Version: "fixture", Members: response.Selection.Members[:1]}},
	} {
		if err = FinalizeStagedSSHIdentity(ctx, SSHAccess{}, stage, "nodrix", bad, &out); err == nil {
			t.Fatal("incomplete or overlapping response accepted")
		}
	}
	// A certificate cannot be replaced by a second executable member.
	bad := response
	bad.Selection.Members = append([]Member(nil), response.Selection.Members...)
	bad.Selection.Members[1].Executable = true
	if err = FinalizeStagedSSHIdentity(ctx, SSHAccess{}, stage, "nodrix", bad, &out); err == nil {
		t.Fatal("unselected executable accepted")
	}
}

func TestSSHHostKeyObservationBeforeAuthentication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target := startSSHFixture(t, "target-fixture-secret", nil, "")
	unknown := target.peer
	unknown.HostKeySHA256 = ""
	got, err := ObserveSSHHostKey(ctx, unknown, nil)
	if err != nil || got.Peer != target.peer || got.Algorithm != ssh.KeyAlgoED25519 || got.ObservedAt.IsZero() {
		t.Fatal("unexpected negotiated host key", got, err)
	}
	if target.authAttempts.Load() != 0 {
		t.Fatal("target authentication attempted during key discovery")
	}
	jump := startSSHFixture(t, "jump-fixture-secret", nil, target.peer.Address)
	auth, err := SSHPassword("jump-fixture-secret")
	if err != nil {
		t.Fatal(err)
	}
	login, err := NewSSHLogin(jump.peer, auth)
	if err != nil {
		t.Fatal(err)
	}
	got, err = ObserveSSHHostKey(ctx, unknown, &login)
	if err != nil || got.Peer != target.peer || jump.authAttempts.Load() != 1 || target.authAttempts.Load() != 0 {
		t.Fatal("jump observation did not preserve independent trust", got, err)
	}
	wrong := jump.peer
	wrong.HostKeySHA256 = target.peer.HostKeySHA256
	bad, err := NewSSHLogin(wrong, auth)
	if err != nil {
		t.Fatal(err)
	}
	if got, err = ObserveSSHHostKey(ctx, unknown, &bad); err == nil || got.Peer.HostKeySHA256 != "" || jump.authAttempts.Load() != 1 {
		t.Fatal("untrusted jump authenticated", got, err)
	}
}

func TestSSHHostKeyObservationCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, e := listener.Accept()
		if e == nil {
			defer conn.Close()
			// A peer which never completes the handshake.
			io.Copy(io.Discard, conn)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	got, err := ObserveSSHHostKey(ctx, SSHPeer{Address: listener.Addr().String(), User: "fixture"}, nil)
	if err == nil || got.Peer.HostKeySHA256 != "" {
		t.Fatal("uncompleted observation accepted", got, err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("observation connection was not closed")
	}
}
