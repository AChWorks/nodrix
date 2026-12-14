package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	native "github.com/AChWorks/nodrix/packaging/systemd"
	"github.com/jackc/pgx/v5"
)

func independentFixtureProfile(t *testing.T, f *identityFixture, g backupGeneration, catalog, name, endpoint string) resolvedOnboardingProfile {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	directory := filepath.Join(f.dir, name+"-identity")
	template := filepath.Join(f.dir, name+"-template.json")
	raw, err := os.ReadFile(f.template)
	must(err)
	var fields map[string]any
	must(json.Unmarshal(raw, &fields))
	fields["controller_url"] = endpoint
	f.writeJSON(template, fields)
	unit, err := native.AgentBootstrapTemplate(filepath.Join(directory, nodeIdentityConfig))
	must(err)
	unitPath := filepath.Join(f.dir, name+".service")
	f.write(unitPath, unit)
	binary := filepath.Join(f.dir, name+"-artifact")
	arch := "amd64"
	if name == "command" {
		arch = "arm64"
	}
	payload := independentFixtureELF(arch)
	f.write(binary, payload)
	profile := localOnboardingProfile{
		Version: "v0.0.0-fixture", BinarySource: binary, BinaryIdentity: bundleIdentity(payload),
		ConfigTemplate: template, UnitSource: unitPath, UnitPath: "/etc/systemd/system/nodrix-agent.service",
		Store: "/usr/local/libexec/nodrix", RemoteParent: "/root", IdentityDirectory: directory,
		Binding:           deployment.SystemdBinding{Role: deployment.AgentRole, Unit: "nodrix-agent.service", Config: filepath.Join(directory, nodeIdentityConfig)},
		IssuerCertificate: f.issuerCert, IssuerKey: f.issuerKey,
	}
	f.writeJSON(filepath.Join(catalog, name+".json"), profile)
	resolved, err := resolveOnboardingProfile(catalog, name, g)
	must(err)
	return resolved
}

func TestIndependentOnboardingIdentity(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	loaded, err := loadControllerRuntime(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	g := backupGenerationFor(loaded.config, loaded.material)
	catalog := filepath.Join(f.dir, "profiles")
	if err := os.Mkdir(catalog, 0700); err != nil {
		t.Fatal(err)
	}
	resolved := independentFixtureProfile(t, f, g, catalog, "offline", "https://localhost:8443")
	now := time.Now().UTC()
	p, err := independentProfileFor(resolved, diagnostic.NewRequestID(), "independent-offline", now.Add(10*time.Minute).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.prepare(ctx, p.Directory, "wrong", p.Artifact); err == nil {
		t.Fatal("wrong artifact accepted")
	}
	f.absent(p.Directory)
	req, err := p.prepare(ctx, p.Directory, p.Version, p.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := p.prepare(ctx, p.Directory, p.Version, p.Artifact)
	if err != nil || retry.RequestSHA256 != req.RequestSHA256 {
		t.Fatal("identity replay changed", err)
	}
	issuer := sshOnboardingIssuer{Certificate: f.issuerCert, Key: f.issuerKey, SHA256: resolved.IssuerSHA256, NotAfter: now.Add(20 * time.Minute).Format(time.RFC3339)}
	issued := filepath.Join(f.dir, "issued")
	changed := req
	changed.Request.Node = "other-node"
	calls := 0
	admit := func(_ context.Context, r protocol.NodeRegistration) error {
		calls++
		if calls == 1 {
			return errors.New("fixture interrupted admission")
		}
		return nil
	}
	if _, err = issueIndependentNode(ctx, p, issuer, g, issued, changed, admit); err == nil || calls != 0 {
		t.Fatal("changed public request accepted")
	}
	f.absent(issued)
	if _, err = issueIndependentNode(ctx, p, issuer, g, issued, req, admit); err == nil {
		t.Fatal("lost admission was hidden")
	}
	before, err := os.ReadFile(filepath.Join(issued, nodeIdentityCert))
	if err != nil {
		t.Fatal(err)
	}
	response, err := issueIndependentNode(ctx, p, issuer, g, issued, req, admit)
	if err != nil {
		t.Fatal(err)
	}
	if response.Certificate != string(before) || calls != 2 {
		t.Fatal("issuance replay changed")
	}
	invalid := response
	invalid.Registration.JoinSHA256 = protocol.Digest([]byte("unrelated"))
	if _, err = invalid.finish(ctx, p.Directory); err == nil {
		t.Fatal("mismatched response accepted")
	}
	f.absent(filepath.Join(p.Directory, nodeIdentityCert))
	if _, err = response.finish(ctx, p.Directory); err != nil {
		t.Fatal(err)
	}
	if _, err = response.finish(ctx, p.Directory); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]any{p, req, response})
	if err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(filepath.Join(p.Directory, nodeIdentityJoin))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, bytes.TrimSpace(secret)) || bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, []byte(f.issuerKey)) {
		t.Fatal("private enrollment material escaped Node or issuer")
	}
	command, _, err := independentCommands(p, "amd64", "synthetic-fixture-code", "")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("sh", "-n", "-c", command).CombinedOutput(); err != nil {
		t.Fatalf("command syntax: %v: %s", err, out)
	}
}

// Private database, real HTTPS, actual enrollment handlers and local identity
// files. No installed native unit, external network or existing Node changes.
func TestIndependentOnboardingPostgres(t *testing.T) {
	testIndependentOnboardingPostgres(t, os.Getenv("NODRIX_TEST_INDEPENDENT_ONBOARDING_DSN"), "nodrix_stage_b_test_independent_onboarding", false)
}
func TestIndependentOnboardingRelayPostgres(t *testing.T) {
	testIndependentOnboardingPostgres(t, os.Getenv("NODRIX_TEST_RELAY_ONBOARDING_DSN"), "nodrix_stage_b_test_relay_onboarding", true)
}

func testIndependentOnboardingPostgres(t *testing.T, dsn, database string, useRelay bool) {
	if dsn == "" {
		t.Skip("requires private independent-onboarding PostgreSQL fixture")
	}
	db, err := pgx.ParseConfig(dsn)
	if err != nil || db.Database != database || !filepath.IsAbs(db.Host) || db.Password != "" {
		t.Fatal("select private empty fixture database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, db)
	must(err)
	var count int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count))
	must(conn.Close(ctx))
	if count != 0 {
		t.Fatal("fixture must be empty")
	}
	f := newIdentityFixture(t)
	loaded, err := loadControllerRuntime(f.controller)
	must(err)
	g := backupGenerationFor(loaded.config, loaded.material)
	store, err := controller.Open(ctx, dsn, loaded.config.Epoch)
	must(err)
	defer store.Close()
	machine := httptest.NewUnstartedServer(store.Remote(5 * time.Second))
	machine.TLS = loaded.tls.Clone()
	machine.StartTLS()
	defer machine.Close()
	_, port, err := net.SplitHostPort(machine.Listener.Addr().String())
	must(err)
	machineOrigin := "https://localhost:" + port
	var managementDial, enrollmentDial string
	var blockedMachine, blockedPanel *atomic.Int64
	if useRelay {
		blocked, attempts := independentTCPPath(t, "")
		blockedMachine = attempts
		_, port, err = net.SplitHostPort(blocked)
		must(err)
		machineOrigin = "https://localhost:" + port
		managementDial, _ = independentTCPPath(t, machine.Listener.Addr().String())
	}
	catalog := filepath.Join(f.dir, "profiles")
	must(os.Mkdir(catalog, 0700))
	commandProfile := independentFixtureProfile(t, f, g, catalog, "command", machineOrigin)
	offlineProfile := independentFixtureProfile(t, f, g, catalog, "offline", machineOrigin)
	cfg := panelTestConfig(t, t.TempDir())
	cfg.SSHOnboardingProfiles = catalog
	cfg.Cert, cfg.Key = f.servingCert, f.servingKey
	panelServer := httptest.NewUnstartedServer(nil)
	defer panelServer.Close()
	_, port, err = net.SplitHostPort(panelServer.Listener.Addr().String())
	must(err)
	cfg.PublicURL = "https://localhost:" + port
	if useRelay {
		blocked, attempts := independentTCPPath(t, "")
		blockedPanel = attempts
		_, port, err = net.SplitHostPort(blocked)
		must(err)
		cfg.PublicURL = "https://localhost:" + port
		enrollmentDial, _ = independentTCPPath(t, panelServer.Listener.Addr().String())
		cfg.AgentMirrorURL = "https://mirror.example/nodrix"
	}
	h, err := newPanel(ctx, cfg, &backupManager{store: store, current: g, requestTimeout: 5 * time.Second}, "")
	must(err)
	panelServer.Config.Handler = h
	pair, err := tls.LoadX509KeyPair(f.servingCert, f.servingKey)
	must(err)
	panelServer.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	panelServer.StartTLS()
	panelServer.URL = cfg.PublicURL
	owner := panelClientAt(t, panelServer)
	if useRelay {
		// The local owner can administer the panel independently of
		// the destination's blocked canonical TCP route.
		transport, e := agent.ManagementRouteTransport(owner.client.Transport.(*http.Transport), panelServer.Listener.Addr().String())
		must(e)
		defer transport.CloseIdleConnections()
		owner.client.Transport = transport
	}
	owner.login()
	// Independent profiles remain selectable without an SSH bundle catalog.
	requirePanelText(t, owner.get("/node-onboarding/command?lang=en", 200), "command:"+commandProfile.Revision)
	requirePanelText(t, owner.get("/node-onboarding/offline?lang=en", 200), "offline:"+offlineProfile.Revision)
	values := func(mode, id, node string, p resolvedOnboardingProfile) url.Values {
		v := url.Values{"operation": {id}, "node": {node}, "profile": {mode + ":" + p.Revision},
			"registration_expiry": {time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)},
			"certificate_expiry":  {time.Now().Add(20 * time.Minute).UTC().Format(time.RFC3339)}}
		if useRelay {
			v.Set("management_dial_address", managementDial)
			if mode == "command" {
				v.Set("enrollment_dial_address", enrollmentDial)
			}
		}
		return v
	}
	operation := diagnostic.NewRequestID()
	raw, _ := owner.post("/node-onboarding/command", values("command", operation, "command-node", commandProfile), 200)
	match := regexp.MustCompile(`-- -join ([A-Za-z0-9_-]+)</textarea>`).FindStringSubmatch(html.UnescapeString(string(raw)))
	if len(match) != 2 {
		t.Fatal("generated install command missing")
	}
	requirePanelText(t, raw, "install-agent-linux-arm64.sh")
	if bytes.Contains(raw, []byte("install-agent-linux-amd64.sh")) {
		t.Fatal("command selected Controller architecture instead of the exact ARM64 profile")
	}
	code := match[1]
	invitation, err := decodeIndependentJoinCode(code)
	must(err)
	if invitation.ID != operation || invitation.Pin == "" || invitation.DialAddress != enrollmentDial {
		t.Fatal("private HTTPS trust or selected dial route not retained")
	}
	if useRelay {
		requirePanelText(t, raw, cfg.AgentMirrorURL+"/releases/"+commandProfile.Profile.Version+"/install-agent-linux-arm64.sh")
		requirePanelText(t, raw, cfg.AgentMirrorURL+"/releases/"+commandProfile.Profile.Version+"/nodrix-linux-arm64")
		// The authentic invitation is not usable through the blocked
		// direct route; the explicit relay is sufficient, not a fallback
		// that requires a successful direct probe first.
		direct := invitation
		direct.DialAddress = ""
		directCode, e := direct.encode()
		must(e)
		if _, e = prepareIndependentJoin(ctx, directCode, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, ""); e == nil || blockedPanel.Load() == 0 {
			t.Fatal("direct enrollment unexpectedly available", e)
		}
		f.absent(commandProfile.Profile.IdentityDirectory)
	}
	bad := invitation
	bad.Pin = protocol.Digest([]byte("wrong pin"))
	badCode, err := bad.encode()
	must(err)
	if _, err = prepareIndependentJoin(ctx, badCode, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, ""); err == nil {
		t.Fatal("wrong trust pin accepted")
	}
	f.absent(commandProfile.Profile.IdentityDirectory)
	bad = invitation
	bad.Secret = panelToken()
	badCode, err = bad.encode()
	must(err)
	if _, err = prepareIndependentJoin(ctx, badCode, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, ""); err == nil {
		t.Fatal("wrong invitation accepted")
	}
	f.absent(commandProfile.Profile.IdentityDirectory)
	config, err := prepareIndependentJoin(ctx, code, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, "")
	must(err)
	if _, err = prepareIndependentJoin(ctx, code, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, config); err != nil {
		t.Fatal(err)
	}
	persisted, err := os.ReadFile(filepath.Join(cfg.State, "onboarding-independent-"+operation, "selection.json"))
	must(err)
	if bytes.Contains(persisted, []byte(invitation.Secret)) {
		t.Fatal("invitation secret persisted")
	}

	// Exercise the existing authenticated machine Join, not a second
	// management admission path.
	joinMachine := func(config, node string) {
		var c agentConfig
		data, e := os.ReadFile(config)
		must(e)
		must(decodeConfig(bytes.NewReader(data), &c))
		if c.ControllerURL != machineOrigin || c.ControllerDialAddress != managementDial {
			t.Fatal("selected canonical authority or management route not retained")
		}
		transport, e := agent.ManagementRouteTransport(&http.Transport{}, c.ControllerDialAddress)
		must(e)
		transport.TLSClientConfig, e = tlsConfig(c.TLS, false)
		must(e)
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		secret, e := os.ReadFile(c.JoinFile)
		must(e)
		inv, e := store.Inventory(ctx, node)
		must(e)
		body, e := json.Marshal(protocol.Join{Version: protocol.Version, Node: node, Epoch: c.Epoch, WriterGeneration: inv.WriterGeneration, Secret: strings.TrimSpace(string(secret))})
		must(e)
		if useRelay {
			direct := &http.Client{Transport: &http.Transport{TLSClientConfig: transport.TLSClientConfig.Clone()}, Timeout: time.Second}
			defer direct.CloseIdleConnections()
			if response, directErr := direct.Get(c.ControllerURL + "/v1/session"); directErr == nil {
				response.Body.Close()
				t.Fatal("direct management unexpectedly available")
			}
			if blockedMachine.Load() == 0 {
				t.Fatal("direct management failure did not reach the blocked fixture")
			}
		}
		res, e := client.Post(c.ControllerURL+"/v1/join", "application/json", bytes.NewReader(body))
		must(e)
		defer res.Body.Close()
		if res.StatusCode != 200 {
			t.Fatalf("mTLS Join status %d", res.StatusCode)
		}
		res2, e := client.Get(c.ControllerURL + "/v1/session")
		must(e)
		defer res2.Body.Close()
		if res2.StatusCode != 200 {
			t.Fatalf("mTLS session status %d", res2.StatusCode)
		}
		_, _ = io.Copy(io.Discard, res2.Body)
	}
	joinMachine(config, "command-node")
	if _, err = prepareIndependentJoin(ctx, code, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, config); err != nil {
		t.Fatal("enrolled identity retry:", err)
	}
	requirePanelText(t, owner.get("/node-onboarding/command", 200), "/node-onboarding/command/"+operation)
	detail := owner.get("/node-onboarding/command/"+operation, 200)
	requirePanelText(t, detail, "command-node")
	if bytes.Contains(detail, []byte(code)) {
		t.Fatal("command replay exposed the invitation")
	}
	owner.post("/node-onboarding/command/"+operation, url.Values{"action": {"cancel"}}, 303)
	if _, err = prepareIndependentJoin(ctx, code, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, config); err == nil {
		t.Fatal("cancelled invitation accepted")
	}

	offlineID := diagnostic.NewRequestID()
	owner.post("/node-onboarding/offline", values("offline", offlineID, "offline-node", offlineProfile), 200)
	var record independentOnboardingRecord
	recordPath := filepath.Join(cfg.State, "onboarding-independent-"+offlineID)
	data, err := os.ReadFile(filepath.Join(recordPath, "selection.json"))
	must(err)
	must(json.Unmarshal(data, &record))
	req, err := record.Profile.prepare(ctx, record.Profile.Directory, record.Profile.Version, record.Profile.Artifact)
	must(err)
	reqRaw, err := json.Marshal(req)
	must(err)
	owner.post("/node-onboarding/offline/"+offlineID, url.Values{"action": {"issue"}, "request": {string(reqRaw)}}, 303)
	data, err = os.ReadFile(filepath.Join(recordPath, "response", "response.json"))
	must(err)
	var response independentNodeResponse
	must(json.Unmarshal(data, &response))
	_, err = response.finish(ctx, response.Directory)
	must(err)
	joinMachine(filepath.Join(response.Directory, nodeIdentityConfig), "offline-node")
	detail = owner.get("/node-onboarding/offline/"+offlineID, 200)
	requirePanelText(t, detail, "offline-node")
	t.Log("owner command/offline selection, pinned HTTPS, denial, replay, durable registration, and real mTLS Join/session passed")
}

// A fixture ELF identity is not an executable or a compatibility claim.
// These fixed public header bytes exercise the real observed platform and
// exact artifact identity, without executing foreign-architecture code.
func independentFixtureELF(arch string) []byte {
	h := make([]byte, 20)
	copy(h, elf.ELFMAG)
	h[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	h[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	h[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	machine := elf.EM_X86_64
	if arch == "arm64" {
		machine = elf.EM_AARCH64
	}
	binary.LittleEndian.PutUint16(h[18:20], uint16(machine))
	return h
}

func TestIndependentLauncherUsesExactAgentTarget(t *testing.T) {
	ctx := context.Background()
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			raw := independentFixtureELF(arch)
			path := filepath.Join(t.TempDir(), "selected-agent")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			p := localOnboardingProfile{Version: "v0.0.0-fixture", BinarySource: path, BinaryIdentity: bundleIdentity(raw)}
			got, err := independentLauncherArch(ctx, p)
			if err != nil || got != arch {
				t.Fatal(got, err)
			}
			profile := independentNodeProfile{Version: p.Version, Artifact: p.BinaryIdentity}
			command, local, err := independentCommands(profile, got, "synthetic-code", "")
			if err != nil {
				t.Fatal(err)
			}
			name := "install-agent-linux-" + arch + ".sh"
			launcher, source := releasepackaging.AgentReleaseLauncher(profile.Version, "linux", arch, p.BinaryIdentity)
			if !strings.Contains(command, source) || !strings.Contains(command, protocol.Digest(launcher)) || !strings.Contains(local, name) {
				t.Fatal("launcher does not match exact selected artifact")
			}
			p.BinaryArch = "other"
			if _, err = independentLauncherArch(ctx, p); err == nil {
				t.Fatal("conflicting selected metadata accepted")
			}
			p.BinaryArch = ""
			p.BinaryIdentity = bundleIdentity([]byte("other exact release"))
			if got, err = independentLauncherArch(ctx, p); err != nil || got != "" {
				t.Fatal("derived target from different bytes", got, err)
			}
			p.BinaryArch = arch
			p.BinarySource = filepath.Join(filepath.Dir(path), "not-local")
			if got, err = independentLauncherArch(ctx, p); err != nil || got != arch {
				t.Fatal("explicit release target unavailable without local bytes", got, err)
			}
		})
	}
	if independentLocalLauncher("") != "install-agent.sh" {
		t.Fatal("unknown target guessed a published launcher")
	}
}

// independentTCPPath is a fixture-only TCP forwarder; the empty target
// accepts and closes so the canonical direct port cannot be used.
func independentTCPPath(t *testing.T, target string) (string, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := make(map[net.Conn]bool)
	closing := false
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			from, err := l.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			mu.Lock()
			if closing || target == "" {
				mu.Unlock()
				from.Close()
				continue
			}
			conns[from] = true
			wg.Add(1)
			mu.Unlock()
			go func() {
				defer wg.Done()
				defer from.Close()
				defer func() { mu.Lock(); delete(conns, from); mu.Unlock() }()
				to, err := net.DialTimeout("tcp", target, time.Second)
				if err != nil {
					return
				}
				defer to.Close()
				mu.Lock()
				if closing {
					mu.Unlock()
					return
				}
				conns[to] = true
				mu.Unlock()
				defer func() { mu.Lock(); delete(conns, to); mu.Unlock() }()
				done := make(chan struct{})
				go func() { defer close(done); io.Copy(to, from); to.Close() }()
				io.Copy(from, to)
				from.Close()
				<-done
			}()
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		closing = true
		for conn := range conns {
			conn.Close()
		}
		mu.Unlock()
		l.Close()
		wg.Wait()
	})
	return l.Addr().String(), &accepts
}

func TestIndependentMirrorCommand(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "executed")
	// The payload is an inert fixture executable, not a real Agent.
	payload := []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$NODRIX_FIXTURE_MARKER\"\n")
	profile := independentNodeProfile{Version: "v0.0.0-fixture", Artifact: bundleIdentity(payload)}
	launcher, _ := releasepackaging.AgentReleaseLauncher(profile.Version, "linux", "amd64", profile.Artifact)
	base := "/nodrix/releases/" + profile.Version + "/"
	var launcherCalls, artifactCalls atomic.Int64
	var mode atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
			t.Error("invitation leaked to mirror")
		}
		switch r.URL.Path {
		case base + "install-agent-linux-amd64.sh":
			launcherCalls.Add(1)
			if mode.Load() == 1 {
				w.Write([]byte("tampered"))
				return
			}
			w.Write(launcher)
		case base + "nodrix-linux-amd64":
			artifactCalls.Add(1)
			if mode.Load() == 2 {
				bad := bytes.Clone(payload)
				bad[len(bad)-1] = 'x'
				w.Write(bad)
				return
			}
			w.Write(payload)
		default:
			t.Errorf("unexpected mirror asset path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_CA_BUNDLE", ca)
	t.Setenv("NODRIX_FIXTURE_MARKER", marker)
	t.Setenv("TMPDIR", dir)
	command, _, err := independentCommands(profile, "amd64", "synthetic-private-code", server.URL+"/nodrix")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(command, "github.com") {
		t.Fatal("mirror command still selects GitHub")
	}
	run := func() error {
		_, err := exec.Command("sh", "-c", command).CombinedOutput()
		return err
	}
	if err = run(); err != nil {
		t.Fatal("verified mirror command failed", err)
	}
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	want := "setup\nagent\n-join\nsynthetic-private-code\n-version\n" + profile.Version + "\n-sha256\n" + profile.Artifact.SHA256 + "\n"
	if string(raw) != want || launcherCalls.Load() != 1 || artifactCalls.Load() != 1 {
		t.Fatal("shared installer did not receive exact selected inputs")
	}
	if err = os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []int32{1, 2} {
		mode.Store(bad)
		before := artifactCalls.Load()
		if err = run(); err == nil {
			t.Fatal("tampered mirror bytes executed", bad)
		}
		if _, err = os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("native setup ran after tampering", bad)
		}
		if bad == 1 && artifactCalls.Load() != before {
			t.Fatal("unverified launcher ran")
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "ca.pem" {
		t.Fatal("temporary installer files not cleaned")
	}
}
