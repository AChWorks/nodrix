package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

// Actual SSH protocol and actual exact NODRIX candidate process, with only
// the private native-manager fixture. The fixture never runs an arbitrary
// command received over SSH or invokes the host's real systemd manager.
func TestSSHBootstrapCandidate(t *testing.T) {
	binary, dsn := os.Getenv("NODRIX_TEST_SSH_CANDIDATE"), os.Getenv("NODRIX_TEST_SSH_FLOW_DSN")
	if binary == "" || dsn == "" {
		t.Skip("requires private native SSH bootstrap fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_ssh_flow" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated private SSH flow database")
	}
	conn, e := pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		t.Fatal("private database unavailable")
	}
	var tables int
	e = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	conn.Close(ctx)
	if e != nil || tables != 0 {
		t.Fatal("private fixture must be empty")
	}
	f := newInstallFixture(t)
	f.binary = binary
	payload, e := os.ReadFile(binary)
	if e != nil {
		t.Fatal(e)
	}
	f.input.Artifact = installIdentity(payload)
	if f.input.Artifact.SHA256 != os.Getenv("NODRIX_TEST_SSH_CANDIDATE_SHA256") {
		t.Fatal("unexpected exact binary identity")
	}
	f.write(f.artifactSource, payload, 0700)
	f.input.RetainWorkerPlan = true
	installPlan := filepath.Join(f.dir, "install plan.json")
	input, e := json.Marshal(f.input)
	if e != nil {
		t.Fatal(e)
	}
	f.write(installPlan, input, 0600)
	enrollPlan := filepath.Join(f.dir, "enrollment.json")

	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	password := "private-ssh-flow-fixture"
	sc := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(p) == password {
			return nil, nil
		}
		return nil, errors.New("not the fixture credential")
	}}
	sc.AddHostKey(signer)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	peer := deployment.SSHPeer{Address: listener.Addr().String(), User: "fixture", HostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey())}
	literal := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	commands := map[string][]string{}
	for _, v := range []struct{ action, path string }{{"install-preview", installPlan}, {"install-prepare", installPlan}, {"enrollment-prepare", enrollPlan}} {
		commands["exec "+literal(binary)+" deployment-local -action "+v.action+" -plan "+literal(v.path)] = []string{"deployment-local", "-action", v.action, "-plan", v.path}
	}
	for _, flag := range []string{"-prepared", "-status"} {
		commands["exec "+literal(binary)+" deployment-worker -store "+literal(f.input.Store)+" "+flag+" 'first-install'"] = []string{"deployment-worker", "-store", f.input.Store, flag, "first-install"}
	}
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				server, channels, requests, err := ssh.NewServerConn(raw, sc)
				if err != nil {
					return
				}
				defer server.Close()
				go ssh.DiscardRequests(requests)
				for pending := range channels {
					if pending.ChannelType() != "session" {
						pending.Reject(ssh.Prohibited, "not a fixture action")
						continue
					}
					channel, reqs, err := pending.Accept()
					if err != nil {
						continue
					}
					func() {
						defer channel.Close()
						for req := range reqs {
							var x struct{ Command string }
							if req.Type != "exec" || ssh.Unmarshal(req.Payload, &x) != nil {
								req.Reply(false, nil)
								continue
							}
							args, ok := commands[x.Command]
							if !ok {
								req.Reply(false, nil)
								return
							}
							req.Reply(true, nil)
							cmd := exec.CommandContext(ctx, binary, args...)
							cmd.Stdout, cmd.Stderr = channel, channel.Stderr()
							code := uint32(0)
							if err := cmd.Run(); err != nil {
								var exit *exec.ExitError
								if errors.As(err, &exit) && exit.ExitCode() >= 0 {
									code = uint32(exit.ExitCode())
								} else {
									code = 255
								}
							}
							channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
							return
						}
					}()
				}
			}()
		}
	}()
	keyPath := filepath.Join(f.dir, "credential-key")
	keyBytes := make([]byte, 32)
	if _, e = rand.Read(keyBytes); e != nil {
		t.Fatal(e)
	}
	f.write(keyPath, keyBytes, 0600)
	key, e := deployment.LoadSSHCredentialKey(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := deployment.SSHPassword(password)
	if e != nil {
		t.Fatal(e)
	}
	s, e := controller.Open(ctx, dsn, "fixture-epoch")
	if e != nil {
		t.Fatal(e)
	}
	selected, e := s.SaveSSHCredential(ctx, key, "fixture-host", "", peer, auth)
	s.Close()
	if e != nil {
		t.Fatal(e)
	}
	// Independent reopening of database and key, not cached material.
	s, e = controller.Open(ctx, dsn, "fixture-epoch")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	key, e = deployment.LoadSSHCredentialKey(keyPath)
	if e != nil {
		t.Fatal(e)
	}
	login, e := s.LoadSSHCredential(ctx, key, selected)
	if e != nil {
		t.Fatal(e)
	}
	access := deployment.SSHAccess{Target: login}
	run := func(action deployment.SSHLifecycleAction, path string, out any) error {
		t.Helper()
		var data bytes.Buffer
		err := deployment.RunSSHLifecycle(ctx, access, deployment.SSHLifecycleSelection{Executable: binary, Plan: path}, action, &data)
		if bytes.Contains(data.Bytes(), []byte(password)) {
			t.Fatal("SSH password exposed")
		}
		if err != nil {
			return err
		}
		return decodeConfig(bytes.NewReader(data.Bytes()), out)
	}
	var preview, prepared, again localInstallationPreparation
	if e = run(deployment.SSHInstallPreview, installPlan, &preview); e != nil || preview.Inspection.StoreState != "absent" || preview.Update.Plan != nil {
		t.Fatal("remote read-only preview", e)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	if e = run(deployment.SSHInstallPrepare, installPlan, &prepared); e != nil {
		t.Fatal("remote prepare", e)
	}
	f.assertPrepared(prepared)
	if prepared.Worker == nil || prepared.Worker.Worker != f.input.Artifact || prepared.Worker.State != "not_submitted" {
		t.Fatal("retained exact worker missing")
	}
	var observed deployment.WorkerSubmission
	var data bytes.Buffer
	if e = deployment.ObserveSSHWorker(ctx, access, binary, f.input.Store, "first-install", true, &data); e != nil {
		t.Fatal(e)
	}
	if e = decodeConfig(bytes.NewReader(data.Bytes()), &observed); e != nil || observed.State != "plan_retained" || observed.Plan != prepared.Worker.Plan || observed.Worker != prepared.Worker.Worker {
		t.Fatal("remote retained plan readback", e)
	}
	if e = deployment.ObserveSSHWorker(ctx, access, binary, f.input.Store, "first-install", false, io.Discard); e == nil {
		t.Fatal("unsubmitted activation observed as success")
	}
	reloads, e := os.ReadFile(f.reloadLog)
	if e != nil || string(reloads) != "reload\n" {
		t.Fatal("unexpected native fixture effects", e)
	}
	if e = run(deployment.SSHInstallPrepare, installPlan, &again); e != nil {
		t.Fatal("remote exact replay", e)
	}
	f.assertPrepared(again)
	if again.Worker == nil || !reflect.DeepEqual(again.Update.Plan, prepared.Update.Plan) || again.Worker.Plan != prepared.Worker.Plan {
		t.Fatal("remote preparation replay changed intent")
	}
	after, e := os.ReadFile(f.reloadLog)
	if e != nil || !bytes.Equal(reloads, after) {
		t.Fatal("repeat changed native manager state", e)
	}
	// Enrollment remains node-local. Only ordinary exact digest document
	// crosses the authenticated SSH session; this is not registration.
	m := recoveryRuntimeMaterial(t, f.dir, "fixture-epoch", "unused-fixture-dsn")
	installRecoveryRuntimeMaterial(t, f.dir, m)
	join := filepath.Join(f.dir, "join")
	secret := "fixture-node-private-join-0123456789"
	f.write(join, []byte(secret), 0600)
	var c map[string]any
	if e = json.Unmarshal(f.rawConfig, &c); e != nil {
		t.Fatal(e)
	}
	c["tls"] = map[string]string{"cert": filepath.Join(f.dir, "cert.pem"), "key": filepath.Join(f.dir, "key.pem"), "ca": filepath.Join(f.dir, "ca.pem")}
	c["join_file"] = join
	raw, e := json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	f.write(f.config, raw, 0600)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	p := localLifecyclePlan{Binding: &deployment.SystemdBinding{Role: deployment.AgentRole, Config: f.config, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, RegistrationExpiresAt: expiry}
	input, e = json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	f.write(enrollPlan, input, 0600)
	data.Reset()
	if e = deployment.RunSSHLifecycle(ctx, access, deployment.SSHLifecycleSelection{Executable: binary, Plan: enrollPlan}, deployment.SSHEnrollmentPrepare, &data); e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(data.Bytes(), []byte(secret)) || bytes.Contains(data.Bytes(), []byte("PRIVATE KEY")) || bytes.Contains(data.Bytes(), []byte(f.dir)) {
		t.Fatal("node-local enrollment material exposed")
	}
	var registration protocol.NodeRegistration
	cert, _ := pem.Decode(m.Certificate)
	want := protocol.NodeRegistration{Node: "fixture-node", CertificateSHA256: protocol.Digest(cert.Bytes), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: expiry}
	if e = decodeConfig(bytes.NewReader(data.Bytes()), &registration); e != nil || registration != want {
		t.Fatal("wrong remote registration", e)
	}
	f.absent(filepath.Join(f.dir, "journal"), filepath.Join(f.dir, "agent.sock"))
	t.Log("NATIVE_SSH_BOOTSTRAP_CANDIDATE_PASS exact binary bytes=" + strconv.FormatInt(f.input.Artifact.Bytes, 10) + " saved credential reopen, native preview/prepare/replay, worker readback, node-local enrollment digest; manager fixture only")
}
