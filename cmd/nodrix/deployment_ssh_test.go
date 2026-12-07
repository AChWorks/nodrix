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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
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
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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
	enrollPlan := filepath.Join(remoteDir, "enrollment.json")
	originalConfig := f.config
	// The same exact configuration is selected for both native install
	// and ordinary enrollment. Only the node-local synthetic TLS/join
	// files remain outside the transfer inventory.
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
	f.rawConfig, e = json.Marshal(c)
	if e != nil {
		t.Fatal(e)
	}
	f.write(originalConfig, f.rawConfig, 0600)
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
	submissions := filepath.Join(f.dir, "worker-submissions")
	// Typed manager fixture acknowledges the exact native worker request;
	// it does not run or schedule any host process.
	rawBusctl = bytes.ReplaceAll(rawBusctl, []byte(originalConfig), []byte(f.config))
	rawBusctl = bytes.Replace(rawBusctl, []byte("#!/bin/sh\n"), []byte("#!/bin/sh\nif [ \"$9\" = StartTransientUnit ]; then\n  printf 'submitted\\n' >> "+literalForFixture(submissions)+"\n  printf '%s\\n' '{\"type\":\"o\",\"data\":[\"/org/freedesktop/systemd1/job/12\"]}'\n  exit 0\nfi\n"), 1)
	f.write(busctl, rawBusctl, 0700)
	f.input.RetainWorkerPlan = true
	f.input.ExpectedConfiguration = installIdentity(f.rawConfig)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	enrollment := localLifecyclePlan{Binding: &f.input.Activation.Binding, RegistrationExpiresAt: expiry, RegistrationEpoch: "fixture-epoch", ExpectedConfiguration: f.input.ExpectedConfiguration}
	enrollmentBytes, e := json.Marshal(enrollment)
	if e != nil {
		t.Fatal(e)
	}
	localEnrollment := filepath.Join(f.dir, "selected-enrollment.json")
	f.write(localEnrollment, enrollmentBytes, 0600)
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
			{Name: "enrollment.json", Identity: installIdentity(enrollmentBytes)},
		},
	}}
	localStage := filepath.Join(f.dir, "local-stage")
	if _, e = deployment.Stage(ctx, localStage, stage.Selection, map[string]string{
		"nodrix": binary, "agent.json": originalConfig, "unit.source": f.unitSource, "install-plan.json": localPlan, "enrollment.json": localEnrollment,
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
	var commandsMu sync.RWMutex
	allowLifecycle := func(binary, action, plan string) {
		commandsMu.Lock()
		defer commandsMu.Unlock()
		commands["exec "+literal(binary)+" deployment-local -action "+action+" -plan "+literal(plan)] = []string{binary, "deployment-local", "-action", action, "-plan", plan}
	}
	for _, v := range []struct{ action, path string }{{"install-preview", installPlan}, {"install-prepare", installPlan}, {"enrollment-prepare", enrollPlan}} {
		allowLifecycle(remoteBinary, v.action, v.path)
	}
	for _, flag := range []string{"-prepared", "-status"} {
		commands["exec "+literal(remoteBinary)+" deployment-worker -store "+literal(f.input.Store)+" "+flag+" 'first-install'"] = []string{remoteBinary, "deployment-worker", "-store", f.input.Store, flag, "first-install"}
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
							commandsMu.RLock()
							args, ok := commands[x.Command]
							commandsMu.RUnlock()
							if !ok {
								req.Reply(false, nil)
								return
							}
							req.Reply(true, nil)
							cmd := exec.CommandContext(ctx, args[0], args[1:]...)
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
	selection := controller.SSHBootstrapAccessSelection{Target: controller.SSHBootstrapLoginSelection{Peer: peer, Saved: &selected}}
	access, e := s.ResolveSSHBootstrapAccess(ctx, key, selection)
	if e != nil {
		t.Fatal(e)
	}
	// A second independently selected login cannot retarget a saved
	// credential. Resolve both before any network operation.
	badJump := selection
	jump := selection.Target
	jump.Peer.User = "wrong-account"
	badJump.Jump = &jump
	if a, err := s.ResolveSSHBootstrapAccess(ctx, key, badJump); err == nil || a.Target.Peer() != (deployment.SSHPeer{}) {
		t.Fatal("partially resolved wrong jump accepted")
	}
	o, e := newSSHOnboarding(ctx, sshOnboardingSelection{LocalStage: localStage, RemoteStage: stage,
		Executable: "nodrix", InstallPlan: "install-plan.json", EnrollmentPlan: "enrollment.json", Node: "fixture-node", ControllerEpoch: "fixture-epoch", TargetPeer: peer})
	if e != nil {
		t.Fatal(e)
	}
	wrongPeer := peer
	wrongPeer.User = "different-selected-account"
	wrongLogin, e := deployment.NewSSHLogin(wrongPeer, auth)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = o.stage(ctx, deployment.SSHAccess{Target: wrongLogin}); e == nil {
		t.Fatal("different target accepted for same onboarding selection")
	}
	f.absent(remoteDir)
	// Native pending expiry and successful enrollment are independent.
	// A short expiry in this disposable database is not a product limit.
	expiredAt := time.Now().Add(5 * time.Second).UTC().Format(time.RFC3339Nano)
	pendingExpiry := protocol.NodeRegistration{Node: "expiry-pending", CertificateSHA256: protocol.Digest([]byte("expiry-pending-cert")),
		JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: expiredAt}
	enrolledExpiry := pendingExpiry
	enrolledExpiry.Node = "expiry-enrolled"
	enrolledExpiry.CertificateSHA256 = protocol.Digest([]byte("expiry-enrolled-cert"))
	for _, r := range []protocol.NodeRegistration{pendingExpiry, enrolledExpiry} {
		if e = s.Register(ctx, r); e != nil {
			t.Fatal("private expiry registration", e)
		}
	}
	if _, e = s.Join(ctx, enrolledExpiry.CertificateSHA256, protocol.Join{Version: protocol.Version, Node: enrolledExpiry.Node, Epoch: "fixture-epoch", Secret: secret}); e != nil {
		t.Fatal("private expiry join", e)
	}
	oneShot, e := s.ResolveSSHBootstrapAccess(ctx, deployment.SSHCredentialKey{}, controller.SSHBootstrapAccessSelection{
		Target: controller.SSHBootstrapLoginSelection{Peer: peer, Supplied: &auth}})
	if e != nil {
		t.Fatal(e)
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
	// Reuse this same real SSH/SFTP fixture and exact candidate, now
	// through the actual authenticated panel and its rendered form fields.
	// No second installation or fake HTTP/SSH execution path is needed.
	panelCfg := panelTestConfig(t, t.TempDir())
	panelCfg.SSHOnboardingCatalog = filepath.Join(f.dir, "onboarding-catalog")
	panelCfg.SSHCredentialKey = keyPath
	const selectionID = "web-fixture"
	if e = publishOnboardingSelection(ctx, panelCfg.SSHOnboardingCatalog, selectionID, o.selected, nil, io.Discard); e != nil {
		t.Fatal("publish verified fixture selection", e)
	}
	web := openPanelTestClient(t, ctx, panelCfg, &backupManager{store: s}, "")
	route := onboardingURL(selectionID)
	web.get(route, http.StatusSeeOther)
	web.login()
	panelState := panel{cfg: panelCfg}
	manifest := ""
	form := func(action string, extra url.Values) url.Values {
		t.Helper()
		raw := web.get(route+"?lang=fa", http.StatusOK)
		requirePanelText(t, raw, "lang=\"fa\" dir=\"rtl\"")
		for _, secret := range []string{password, panelCfg.PasswordHash, "PRIVATE KEY-----"} {
			if secret != "" && bytes.Contains(raw, []byte(secret)) {
				t.Fatal("private fixture material rendered")
			}
		}
		fields := url.Values{}
		for _, name := range []string{"manifest", "revision"} {
			match := regexp.MustCompile("name=\"" + name + "\" value=\"([^\"]*)\"").FindSubmatch(raw)
			if len(match) != 2 {
				t.Fatalf("missing form field %s", name)
			}
			fields.Set(name, string(match[1]))
		}
		if manifest != "" && fields.Get("manifest") != manifest {
			t.Fatal("selected catalog identity changed")
		}
		manifest = fields.Get("manifest")
		fields.Set("action", action)
		fields.Set("confirm", "yes")
		for k, values := range extra {
			fields[k] = values
		}
		return fields
	}
	post := func(values url.Values, status int) {
		t.Helper()
		raw, loc := web.post(route, values, status)
		if bytes.Contains(raw, []byte(password)) || bytes.Contains(raw, []byte(secret)) {
			t.Fatal("private fixture material in response")
		}
		if status == http.StatusSeeOther && loc != route {
			t.Fatal("unexpected onboarding redirect", loc)
		}
	}
	receipt := func(phase string) panelOnboardingRecord {
		t.Helper()
		got, err := panelState.readOnboardingRecord(selectionID, manifest)
		if err != nil || got.Phase != phase {
			t.Fatalf("receipt phase %q want %q: %v", got.Phase, phase, err)
		}
		return got
	}
	post(form("connect", url.Values{"target_mode": {"saved"}, "target_saved": {selected.ID + ":" + selected.Revision}}), http.StatusSeeOther)
	requirePanelText(t, web.get(route+"?lang=en", 200), "Authentication selected")
	post(form("forget", nil), http.StatusSeeOther)
	receipt("onboarding_new")
	post(form("preview", nil), http.StatusUnprocessableEntity)
	receipt("onboarding_new")
	post(form("connect", url.Values{"target_mode": {"password"}, "target_password": {password}}), http.StatusSeeOther)
	stale := form("preview", nil)
	bad := form("preview", nil)
	bad.Set("manifest", protocol.Digest([]byte("wrong selected manifest")))
	post(bad, http.StatusUnprocessableEntity)
	receipt("onboarding_new")
	f.absent(remoteDir)
	// The first actual transfer happens through the Web action.
	requirePanelText(t, web.get(route+"?lang=en", 200), "Stage and preview")
	post(stale, http.StatusSeeOther)
	if e = deployment.InspectSSHStage(ctx, access, stage); e != nil {
		t.Fatal("exact remote SFTP readback after Web preview", e)
	}
	reused, e := o.stage(ctx, oneShot)
	if e != nil || !reused.Verified || !reused.Reused {
		t.Fatal("exact stage reconciliation with operation-only credential", e)
	}
	previewRecord := receipt("onboarding_previewed")
	if previewRecord.Preview == nil || previewRecord.Preview.Inspection.StoreState != "absent" || previewRecord.Preview.Update.Plan != nil {
		t.Fatal("Web remote read-only preview")
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	post(stale, http.StatusUnprocessableEntity)
	if receipt("onboarding_previewed").Revision != previewRecord.Revision {
		t.Fatal("stale form changed receipt")
	}
	post(form("submit", nil), http.StatusUnprocessableEntity)
	f.absent(submissions, f.input.Store)
	requirePanelText(t, web.get(route+"?lang=en", 200), "Prepare installation")
	post(form("prepare", nil), http.StatusSeeOther)
	preparedRecord := receipt("onboarding_prepared")
	if preparedRecord.Prepared == nil || preparedRecord.Registration == nil {
		t.Fatal("Web preparation missing retained evidence")
	}
	prepared := *preparedRecord.Prepared
	var again localInstallationPreparation
	f.assertPrepared(prepared)
	if prepared.Worker == nil || prepared.Worker.Worker != f.input.Artifact || prepared.Worker.State != "not_submitted" {
		t.Fatal("retained exact worker missing")
	}
	var observed deployment.WorkerSubmission
	var data bytes.Buffer
	if e = deployment.ObserveStagedSSHWorker(ctx, access, o.worker, true, &data); e != nil {
		t.Fatal(e)
	}
	if e = decodeConfig(bytes.NewReader(data.Bytes()), &observed); e != nil || observed.State != "plan_retained" || observed.Plan != prepared.Worker.Plan || observed.Worker != prepared.Worker.Worker || observed.PlanIdentity != prepared.Worker.PlanIdentity {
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
	// Enrollment digests and exact config binding; preview/prepare and
	// admission are separate calls, never automatic SSH activation.
	registration, e := o.registration(ctx, access)
	cert, _ := pem.Decode(m.Certificate)
	want := protocol.NodeRegistration{Node: "fixture-node", CertificateSHA256: protocol.Digest(cert.Bytes), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: expiry}
	if e != nil || registration != want {
		t.Fatal("wrong remote registration", e)
	}
	data.Reset()
	if e = deployment.RunSSHLifecycle(ctx, access, deployment.SSHLifecycleSelection{Executable: remoteBinary, Plan: enrollPlan}, deployment.SSHEnrollmentPrepare, &data); e != nil ||
		bytes.Contains(data.Bytes(), []byte(secret)) || bytes.Contains(data.Bytes(), []byte("PRIVATE KEY")) || bytes.Contains(data.Bytes(), []byte(f.dir)) {
		t.Fatal("manual enrollment path or protected material", e)
	}
	if _, e := s.ObserveRegistration(ctx, "different-epoch", registration); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("wrong Controller epoch accepted", e)
	}
	if observed, e := s.ObserveRegistration(ctx, "fixture-epoch", registration); e != nil || observed.State != "absent" {
		t.Fatal("registration preparation admitted a node", observed, e)
	}
	if _, e := o.submit(ctx, s, access, prepared, registration); e == nil {
		t.Fatal("first-install submitted before ordinary registration")
	}
	f.absent(submissions)
	// The fixture permits only the exact expected typed schedule argv,
	// including the protected plan digest. No general command dispatch.
	args := []string{"deployment-worker", "-plan", prepared.Worker.Plan, "-schedule", "-worker-sha256",
		prepared.Worker.Worker.SHA256, "-worker-bytes", strconv.FormatInt(prepared.Worker.Worker.Bytes, 10),
		"-plan-sha256", prepared.Worker.PlanIdentity.SHA256}
	cmd := "exec " + literal(remoteBinary) + " deployment-worker -plan " + literal(prepared.Worker.Plan) + " -schedule -worker-sha256 " + prepared.Worker.Worker.SHA256 + " -worker-bytes " + strconv.FormatInt(prepared.Worker.Worker.Bytes, 10) + " -plan-sha256 " + prepared.Worker.PlanIdentity.SHA256
	commandsMu.Lock()
	commands[cmd] = append([]string{remoteBinary}, args...)
	commandsMu.Unlock()
	forged := prepared
	copyWorker := *prepared.Worker
	copyWorker.PlanIdentity.SHA256 = protocol.Digest([]byte("different plan"))
	forged.Worker = &copyWorker
	if _, e = o.submit(ctx, s, access, forged, registration); e == nil {
		t.Fatal("changed worker plan digest accepted")
	}
	// Also exercise the lower transport boundary with a valid but wrong
	// digest, so remote plan readback itself rejects the mismatch.
	wrongWorker := o.worker
	wrongWorker.PlanIdentity = copyWorker.PlanIdentity
	if e = deployment.ScheduleStagedSSHWorker(ctx, access, wrongWorker, io.Discard); e == nil {
		t.Fatal("remote retained plan mismatch submitted")
	}
	f.absent(submissions)
	if *preparedRecord.Registration != registration {
		t.Fatal("Web retained registration differs from node-local identity")
	}
	requirePanelText(t, web.get(route+"?lang=en", 200), "Register and submit activation")
	post(form("submit", nil), http.StatusSeeOther)
	submittedRecord := receipt("onboarding_submitted")
	if submittedRecord.Submission == nil || submittedRecord.Submission.Worker == nil || submittedRecord.Submission.Worker.State != "submitted" || submittedRecord.Activation != nil {
		t.Fatal("Web submission misrepresented native activation")
	}
	requirePanelText(t, web.get(route+"?lang=en", 200), "Submission acknowledged")
	requirePanelText(t, web.get(route+"?lang=en", 200), "Observe native activation")
	post(form("observe", nil), http.StatusUnprocessableEntity)
	receipt("onboarding_observation_unconfirmed")
	requirePanelText(t, web.get(route+"?lang=en", 200), "Native observation unavailable / reconcile")
	if observed, e := o.admitRegistration(ctx, s, registration); e != nil || observed.State != "pending" {
		t.Fatal("registration not admitted", observed, e)
	}
	if observed, e := o.admitRegistration(ctx, s, registration); e != nil || observed.State != "pending" {
		t.Fatal("exact registration replay differs", observed, e)
	}
	changed := registration
	changed.CertificateSHA256 = protocol.Digest([]byte("different certificate"))
	if observed, e := o.admitRegistration(ctx, s, changed); e == nil || observed.State != "conflict" {
		t.Fatal("conflicting registration accepted", observed, e)
	}
	nativeCalls, e := os.ReadFile(submissions)
	if e != nil || string(nativeCalls) != "submitted\n" {
		t.Fatal("fixture native submission count differs", e)
	}
	if _, e = o.activation(ctx, access, prepared); e == nil {
		t.Fatal("submission misrepresented as verified activation")
	}
	if contact, e := o.contact(ctx, s, prepared, registration, deployment.ActivationRecord{}); e != nil || contact.State != "pending" {
		t.Fatal("pending registration misrepresented as onboarding", contact, e)
	}
	// Exercise the actual Controller admission and authenticated-poll
	// storage methods, with a synthetic report (not a native activation).
	if _, e = s.Join(ctx, registration.CertificateSHA256, protocol.Join{Version: protocol.Version, Node: registration.Node, Epoch: "fixture-epoch", Secret: secret}); e != nil {
		t.Fatal("ordinary enrollment admission", e)
	}
	if contact, e := o.contact(ctx, s, prepared, registration, deployment.ActivationRecord{}); e != nil || contact.State != "native_activation_unverified" {
		t.Fatal("enrollment alone misrepresented as activation", contact, e)
	}
	if observed, e := o.admitRegistration(ctx, s, registration); e != nil || observed.State != "enrolled" {
		t.Fatal("exact enrolled registration reconciliation", observed, e)
	}
	// Persist a deliberately synthetic process observation through the
	// actual native PostgreSQL Store. Compare to a synthetic receipt;
	// this tests composition only, never asserts an installed process.
	now := time.Now().UTC()
	record := deployment.ActivationRecord{Request: *prepared.Update.Plan.ExpectedRequest, Phase: "verified",
		PreparedAt: now, VerifiedAt: &now, RestartRequested: true,
		VerifiedProcess: &deployment.ProcessEvidence{PID: 44, BootID: "fixture-boot", StartTicks: "123",
			State: "observed", File: &deployment.FileEvidence{Identity: o.worker.Worker}}}
	poll := protocol.PollRequest{Version: protocol.Version, Node: registration.Node, Epoch: "fixture-epoch", ConfiguredAdapters: []string{}}
	if contact, e := o.contact(ctx, s, prepared, registration, record); e != nil || contact.State != "waiting_authenticated_runtime" {
		t.Fatal("missing runtime became verified", contact, e)
	}
	poll.Runtime = &protocol.AgentRuntimeReport{Identity: protocol.AgentRuntimeIdentity{Artifact: o.worker.Worker,
		OS: "linux", Arch: "amd64", PID: 44, BootID: "fixture-boot", StartTicks: "123"}}
	if _, e = s.Poll(ctx, registration.Node, poll); e != nil {
		t.Fatal("fixture runtime observation", e)
	}
	if contact, e := o.contact(ctx, s, prepared, registration, record); e != nil || contact.State != "matching_authenticated_runtime_observed" {
		t.Fatal("exact runtime contact not matched", contact, e)
	}
	poll.Runtime.Identity.PID++
	if _, e = s.Poll(ctx, registration.Node, poll); e != nil {
		t.Fatal("fixture changed runtime", e)
	}
	if contact, e := o.contact(ctx, s, prepared, registration, record); e != nil || contact.State != "different_runtime_observed" {
		t.Fatal("different runtime matched", contact, e)
	}
	if e = s.Revoke(ctx, registration.Node); e != nil {
		t.Fatal("fixture revocation", e)
	}
	if contact, e := o.contact(ctx, s, prepared, registration, record); e != nil || contact.State != "revoked" {
		t.Fatal("revoked registration matched", contact, e)
	}
	if _, e = o.submit(ctx, s, access, prepared, registration); e == nil {
		t.Fatal("revoked registration submitted")
	}
	if nativeCalls, e = os.ReadFile(submissions); e != nil || string(nativeCalls) != "submitted\n" {
		t.Fatal("revoked selection admitted another worker", e)
	}
	// Check the expiry against the selected fixture's native clock; no
	// new remote admission or timeout policy. Usually already elapsed.
	edge, _ := time.Parse(time.RFC3339Nano, expiredAt)
	if remaining := time.Until(edge); remaining > 0 {
		time.Sleep(remaining + 10*time.Millisecond)
	}
	for _, expected := range []struct {
		r     protocol.NodeRegistration
		state string
	}{{pendingExpiry, "pending_expired"}, {enrolledExpiry, "enrolled"}} {
		if seen, e := s.ObserveRegistration(ctx, "fixture-epoch", expected.r); e != nil || seen.State != expected.state {
			t.Fatal("exact registration expiry reconciliation", seen, e)
		}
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
	qualifyWebGeneratedProfile(t, ctx, s, peer, selected, keyPath, binary, f.input.Artifact, allowLifecycle)
	t.Log("NATIVE_WEB_SSH_ONBOARDING_PASS authenticated owner forms, saved and operation-only selection, exact revision, preview/prepare/admission/submission and unconfirmed observation; native manager fixture only")
	t.Log("NATIVE_SSH_BOOTSTRAP_CANDIDATE_PASS exact binary bytes=" + strconv.FormatInt(f.input.Artifact.Bytes, 10) + " exact SFTP transfer/reconciliation, saved and operation-only selection, native preview/prepare/replay, drift refusal, exact retained worker submission, node-local registration and reconciliation; manager fixture only, no activation claim")
}

func literalForFixture(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// Exercise the generated-profile-specific Web/SSH steps using the same
// private transport and Store. The prepared-bundle path above owns the
// ordinary submission/observation checks, so do not duplicate activation.
func qualifyWebGeneratedProfile(t *testing.T, ctx context.Context, store *controller.Store, peer deployment.SSHPeer, saved controller.SSHCredentialSelection, keyPath, binary string, identity artifact.Identity, allow func(string, string, string)) {
	t.Helper()
	f, native := newIdentityFixture(t), newInstallFixture(t)
	nodeIdentity := filepath.Join(f.dir, "node-identity")
	native.write(native.unitSource, bytes.ReplaceAll(native.rawUnit, []byte(native.config), []byte(filepath.Join(nodeIdentity, nodeIdentityConfig))), 0600)
	binding := native.input.Activation.Binding
	binding.Config = ""
	bus, err := os.ReadFile(binding.Busctl)
	if err != nil {
		t.Fatal(err)
	}
	native.write(binding.Busctl, bytes.ReplaceAll(bus, []byte(native.config), []byte(filepath.Join(nodeIdentity, nodeIdentityConfig))), 0700)
	native.artifactSource, native.input.Artifact = binary, identity
	cfg := panelTestConfig(t, t.TempDir())
	cfg.SSHOnboardingCatalog = filepath.Join(f.dir, "catalog")
	cfg.SSHOnboardingProfiles = filepath.Join(f.dir, "profiles")
	cfg.SSHCredentialKey = keyPath
	if err = os.Mkdir(cfg.SSHOnboardingProfiles, 0700); err != nil {
		t.Fatal(err)
	}
	profile := localOnboardingProfile{
		Version: "fixture-exact", BinarySource: binary, BinaryIdentity: identity,
		ConfigTemplate: f.template, UnitSource: native.unitSource, UnitPath: native.fragment,
		Store: native.input.Store, RemoteParent: f.dir, IdentityDirectory: nodeIdentity,
		Binding: binding, IssuerCertificate: f.issuerCert, IssuerKey: f.issuerKey,
	}
	f.writeJSON(filepath.Join(cfg.SSHOnboardingProfiles, "fixture.json"), profile)
	runtime, err := loadControllerRuntime(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	g := backupGenerationFor(runtime.config, runtime.material)
	web := openPanelTestClient(t, ctx, cfg, &backupManager{store: store, current: g}, "")
	web.login()
	const catalogRoute = "/node-onboarding/bundles"
	raw := web.get(catalogRoute+"?lang=en", http.StatusOK)
	operation := regexp.MustCompile("name=\"operation\" value=\"([^\"]+)\"").FindSubmatch(raw)
	profileChoice := regexp.MustCompile("<option value=\"(fixture:[0-9a-f]{64})\"").FindSubmatch(raw)
	if len(operation) != 2 || len(profileChoice) != 2 {
		t.Fatal("missing exact generated profile form")
	}
	now := time.Now().UTC()
	fields := url.Values{
		"operation": {string(operation[1])}, "profile": {string(profileChoice[1])},
		"node": {"web-generated-node"}, "target_address": {peer.Address}, "target_user": {peer.User},
		"target_host_key": {peer.HostKeySHA256}, "jump_enabled": {"no"}, "issuer_mode": {"dedicated"},
		"registration_expiry": {now.Add(10 * time.Minute).Format(time.RFC3339)},
		"certificate_expiry":  {now.Add(20 * time.Minute).Format(time.RFC3339)}, "confirm": {"yes"},
	}
	id := "auto-" + string(operation[1])
	route := onboardingURL(id)
	_, loc := web.post(catalogRoute, fields, http.StatusSeeOther)
	if loc != route {
		t.Fatal("unexpected generated selection redirect", loc)
	}
	selected, manifest, err := loadOnboardingSelection(cfg.SSHOnboardingCatalog, id)
	if err != nil || selected.Identity == nil || selected.Identity.Issuer == nil || selected.Node != "web-generated-node" || selected.TargetPeer != peer {
		t.Fatal("generated Web selection differs", err)
	}
	f.absent(nodeIdentity, selected.RemoteStage.Directory, native.input.Store)
	exe := filepath.Join(selected.RemoteStage.Directory, selected.Executable)
	// Permit only exact typed actions for this independently readback
	// private selection; no arbitrary received shell command is run.
	allow(exe, "node-identity-prepare", filepath.Join(selected.RemoteStage.Directory, identityPrepareMember))
	allow(exe, "node-identity-finalize", filepath.Join(selected.RemoteStage.Directory+"-identity-response", "identity-finalize.json"))
	allow(exe, "install-preview", filepath.Join(selected.RemoteStage.Directory, selected.InstallPlan))
	allow(exe, "install-prepare", filepath.Join(selected.RemoteStage.Directory, selected.InstallPlan))
	allow(exe, "enrollment-prepare", filepath.Join(selected.RemoteStage.Directory, selected.EnrollmentPlan))
	panelState := panel{cfg: cfg}
	post := func(action string, extra url.Values, want int) {
		t.Helper()
		raw := web.get(route+"?lang=fa", http.StatusOK)
		requirePanelText(t, raw, "lang=\"fa\" dir=\"rtl\"")
		fields := url.Values{"action": {action}, "confirm": {"yes"}}
		for _, name := range []string{"manifest", "revision"} {
			match := regexp.MustCompile("name=\"" + name + "\" value=\"([^\"]*)\"").FindSubmatch(raw)
			if len(match) != 2 {
				t.Fatalf("missing generated form field %s", name)
			}
			fields.Set(name, string(match[1]))
		}
		if fields.Get("manifest") != manifest {
			t.Fatal("generated selection changed")
		}
		for k, v := range extra {
			fields[k] = v
		}
		response, loc := web.post(route, fields, want)
		if bytes.Contains(response, []byte("PRIVATE KEY-----")) || (want == http.StatusSeeOther && loc != route) {
			t.Fatal("unexpected generated action response")
		}
	}
	receipt := func(phase string) panelOnboardingRecord {
		t.Helper()
		r, err := panelState.readOnboardingRecord(id, manifest)
		if err != nil || r.Phase != phase {
			t.Fatalf("generated receipt %q want %q: %v", r.Phase, phase, err)
		}
		return r
	}
	post("connect", url.Values{"target_mode": {"saved"}, "target_saved": {saved.ID + ":" + saved.Revision}}, http.StatusSeeOther)
	post("identity-prepare", nil, http.StatusSeeOther)
	requested := receipt("onboarding_identity_requested")
	if requested.Identity == nil || requested.Identity.Request == nil || requested.Registration != nil {
		t.Fatal("generated public request evidence")
	}
	f.absent(native.input.Store, native.fragment)
	post("identity-finalize", nil, http.StatusSeeOther)
	final := receipt("onboarding_identity_finalized")
	if final.Identity == nil || final.Identity.Finalized == nil || final.Registration == nil || *final.Registration != final.Identity.Finalized.Registration {
		t.Fatal("generated identity not bound to ordinary enrollment")
	}
	observed, err := store.ObserveRegistration(ctx, "fixture-epoch", *final.Registration)
	if err != nil || observed.State != "absent" {
		t.Fatal("identity finalization admitted registration", err)
	}
	join, err := readIdentityPrivate(filepath.Join(nodeIdentity, nodeIdentityJoin))
	if err != nil || len(join) == 0 {
		t.Fatal("missing node-local join", err)
	}
	for _, dir := range []string{selected.LocalStage, filepath.Join(panelState.onboardingRecordDir(id), "identity-response")} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == selected.Executable {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil || bytes.Contains(raw, join) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
				t.Fatal("private identity entered public stage", err)
			}
		}
	}
	raw, err = json.Marshal(final)
	if err != nil || bytes.Contains(raw, join) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Fatal("private identity entered receipt", err)
	}
	post("preview", nil, http.StatusSeeOther)
	preview := receipt("onboarding_previewed")
	if preview.Preview == nil || preview.Preview.Inspection.StoreState != "absent" || preview.Preview.Update.Plan != nil {
		t.Fatal("generated Web preview differs")
	}
	f.absent(native.input.Store, native.fragment, native.reloadLog)
	post("prepare", nil, http.StatusSeeOther)
	prepared := receipt("onboarding_prepared")
	if prepared.Prepared == nil || prepared.Registration == nil || *prepared.Registration != *final.Registration {
		t.Fatal("generated preparation lost identity")
	}
	native.assertPrepared(*prepared.Prepared)
	observed, err = store.ObserveRegistration(ctx, "fixture-epoch", *prepared.Registration)
	if err != nil || observed.State != "absent" {
		t.Fatal("preparation admitted registration", err)
	}
	t.Log("NATIVE_WEB_GENERATED_PROFILE_PASS exact Web profile selection, SSH node-local identity, dedicated issuance, verified public response, same bound native preview and preparation; no native activation or external provider")
}
