package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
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
	"github.com/pkg/sftp"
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
	// The remote stage begins absent. The exact candidate, plan, unit
	// source and protected non-enrollment configuration all cross SFTP.
	remoteDir := filepath.Join(f.dir, "remote-stage")
	remoteBinary := filepath.Join(remoteDir, "nodrix")
	installPlan := filepath.Join(remoteDir, "install-plan.json")
	enrollPlan := filepath.Join(f.dir, "enrollment.json")
	originalConfig := f.config
	f.config = filepath.Join(remoteDir, "agent.json")
	f.rawUnit = bytes.ReplaceAll(f.rawUnit, []byte(originalConfig), []byte(f.config))
	f.write(f.unitSource, f.rawUnit, 0600)
	f.input.Unit.Fragment.Identity = installIdentity(f.rawUnit)
	f.input.UnitSource = filepath.Join(remoteDir, "unit.source")
	f.input.Source = remoteBinary
	f.input.Activation.Binding.Config = f.config
	busctl := f.input.Activation.Binding.Busctl
	rawBusctl, e := os.ReadFile(busctl)
	if e != nil {
		t.Fatal(e)
	}
	f.write(busctl, bytes.ReplaceAll(rawBusctl, []byte(originalConfig), []byte(f.config)), 0700)
	f.input.RetainWorkerPlan = true
	input, e := json.Marshal(f.input)
	if e != nil {
		t.Fatal(e)
	}
	localPlan := filepath.Join(f.dir, "selected-plan.json")
	f.write(localPlan, input, 0600)
	stage := deployment.SSHStageSelection{Directory: remoteDir, Selection: deployment.Selection{
		Component: "nodrix", Version: "fixture-exact",
		Members: []deployment.Member{
			{Name: "nodrix", Identity: f.input.Artifact, Executable: true},
			{Name: "agent.json", Identity: installIdentity(f.rawConfig)},
			{Name: "unit.source", Identity: installIdentity(f.rawUnit)},
			{Name: "install-plan.json", Identity: installIdentity(input)},
		},
	}}
	localStage := filepath.Join(f.dir, "local-stage")
	if _, e = deployment.Stage(ctx, localStage, stage.Selection, map[string]string{
		"nodrix": binary, "agent.json": originalConfig, "unit.source": f.unitSource, "install-plan.json": localPlan,
	}); e != nil {
		t.Fatal(e)
	}
	f.absent(remoteDir)

	_, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	signer, e := ssh.NewSignerFromKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	var passwordBytes [32]byte
	if _, e = rand.Read(passwordBytes[:]); e != nil {
		t.Fatal(e)
	}
	password := hex.EncodeToString(passwordBytes[:])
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
		commands["exec "+literal(remoteBinary)+" deployment-local -action "+v.action+" -plan "+literal(v.path)] = []string{"deployment-local", "-action", v.action, "-plan", v.path}
	}
	for _, flag := range []string{"-prepared", "-status"} {
		commands["exec "+literal(remoteBinary)+" deployment-worker -store "+literal(f.input.Store)+" "+flag+" 'first-install'"] = []string{"deployment-worker", "-store", f.input.Store, flag, "first-install"}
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
							if req.Type == "subsystem" {
								var subsystem struct{ Name string }
								if ssh.Unmarshal(req.Payload, &subsystem) != nil || subsystem.Name != "sftp" {
									req.Reply(false, nil)
									return
								}
								// Private loopback test endpoint with per-invocation
								// random authentication; no externally accessible server.
								req.Reply(true, nil)
								sftpServer, err := sftp.NewServer(channel)
								if err == nil {
									defer sftpServer.Close()
									_ = sftpServer.Serve()
								}
								return
							}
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
							cmd := exec.CommandContext(ctx, remoteBinary, args...)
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
	keyPath, e := deployment.ProvisionSSHCredentialKey(ctx, filepath.Join(f.dir, "credential-key"))
	if e != nil {
		t.Fatal(e)
	}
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
	login, e := s.ResolveSSHBootstrapLogin(ctx, key, peer, &selected, nil)
	if e != nil {
		t.Fatal(e)
	}
	access := deployment.SSHAccess{Target: login}
	result, e := deployment.StageSSH(ctx, access, localStage, stage)
	if e != nil || !result.Verified || result.Reused {
		t.Fatal("exact remote SFTP transfer", e)
	}
	operationOnly, e := s.ResolveSSHBootstrapLogin(ctx, key, peer, nil, &auth)
	if e != nil {
		t.Fatal(e)
	}
	reused, e := deployment.StageSSH(ctx, deployment.SSHAccess{Target: operationOnly}, localStage, stage)
	if e != nil || !reused.Verified || !reused.Reused {
		t.Fatal("exact stage reconciliation with operation-only credential", e)
	}
	if _, e = s.ResolveSSHBootstrapLogin(ctx, key, peer, &selected, &auth); e == nil {
		t.Fatal("ambiguous credential selection")
	}
	run := func(action deployment.SSHLifecycleAction, path string, out any) error {
		t.Helper()
		var data bytes.Buffer
		err := deployment.RunStagedSSHLifecycle(ctx, access, stage, "nodrix", filepath.Base(path), action, &data)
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
	if e = deployment.ObserveSSHWorker(ctx, access, remoteBinary, f.input.Store, "first-install", true, &data); e != nil {
		t.Fatal(e)
	}
	if e = decodeConfig(bytes.NewReader(data.Bytes()), &observed); e != nil || observed.State != "plan_retained" || observed.Plan != prepared.Worker.Plan || observed.Worker != prepared.Worker.Worker {
		t.Fatal("remote retained plan readback", e)
	}
	if e = deployment.ObserveSSHWorker(ctx, access, remoteBinary, f.input.Store, "first-install", false, io.Discard); e == nil {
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
	enrollConfig := filepath.Join(f.dir, "node-local-enrollment.json")
	f.write(enrollConfig, raw, 0600)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	p := localLifecyclePlan{Binding: &deployment.SystemdBinding{Role: deployment.AgentRole, Config: enrollConfig, UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())}, RegistrationExpiresAt: expiry}
	input, e = json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	f.write(enrollPlan, input, 0600)
	data.Reset()
	if e = deployment.RunSSHLifecycle(ctx, access, deployment.SSHLifecycleSelection{Executable: remoteBinary, Plan: enrollPlan}, deployment.SSHEnrollmentPrepare, &data); e != nil {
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
	// A partial or conflicting directory is never completed by writing
	// over unverified remote state. No mutation is admitted on same-size
	// digest drift, unexpected modes or extra members.
	partial := stage
	partial.Directory = filepath.Join(f.dir, "partial-stage")
	if e = os.Mkdir(partial.Directory, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = deployment.StageSSH(ctx, access, localStage, partial); e == nil {
		t.Fatal("incomplete remote stage accepted")
	}
	entries, e := os.ReadDir(partial.Directory)
	if e != nil || len(entries) != 0 {
		t.Fatal("partial stage overwritten", e)
	}
	drift := append([]byte(nil), input...)
	drift[0] ^= 1
	f.write(installPlan, drift, 0600)
	if e = run(deployment.SSHInstallPrepare, installPlan, &again); e == nil {
		t.Fatal("same-length digest drift admitted")
	}
	if _, e = deployment.StageSSH(ctx, access, localStage, stage); e == nil {
		t.Fatal("changed remote stage overwritten")
	}
	actual, e := os.ReadFile(installPlan)
	if e != nil || !bytes.Equal(actual, drift) {
		t.Fatal("conflicting remote plan changed", e)
	}
	f.write(installPlan, input, 0600)
	if e = os.Chmod(installPlan, 0644); e != nil {
		t.Fatal(e)
	}
	if e = deployment.InspectSSHStage(ctx, access, stage); e == nil {
		t.Fatal("unprotected plan accepted")
	}
	if e = os.Chmod(installPlan, 0600); e != nil {
		t.Fatal(e)
	}
	f.write(filepath.Join(remoteDir, "unexpected"), []byte("foreign"), 0600)
	if e = deployment.InspectSSHStage(ctx, access, stage); e == nil {
		t.Fatal("foreign stage member accepted")
	}
	t.Log("NATIVE_SSH_BOOTSTRAP_CANDIDATE_PASS exact binary bytes=" + strconv.FormatInt(f.input.Artifact.Bytes, 10) + " exact SFTP transfer/reconciliation, saved and operation-only selection, native preview/prepare/replay, drift refusal, worker readback, node-local enrollment digest; manager fixture only")
}
