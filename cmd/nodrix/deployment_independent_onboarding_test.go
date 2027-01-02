package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	native "github.com/AChWorks/nodrix/packaging/systemd"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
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
	// A newly issued certificate can be ahead of a separate Node's
	// clock. Exercise the actual certificate/request and verification
	// time without changing OS time, trust anchors or the issued bytes.
	chain, leaf, _, err := identityCertificateChain([]byte(response.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	roots, err := identityRoots(p.ClientCA)
	if err != nil {
		t.Fatal(err)
	}
	_, csr, err := p.request(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODRIX_INSTALL_PROGRESS", "1")
	for _, tc := range []struct {
		now  time.Time
		want string
	}{
		{leaf.NotBefore.Add(-time.Nanosecond), deployment.SSHInstallCertificateNotYetValid},
		{leaf.NotBefore, ""},
		{leaf.NotAfter.Add(time.Nanosecond), deployment.SSHInstallCertificateExpired},
	} {
		e := validateIdentityClient(chain, leaf, csr, roots, tc.now)
		var marker bytes.Buffer
		agentInstallIdentityFailure(&marker, e)
		if tc.want == "" {
			if e != nil || marker.Len() != 0 {
				t.Fatal("valid exact certificate rejected", e, marker.String())
			}
			continue
		}
		d := diagnostic.Describe(e)
		if d.Class != "validation" || d.Stage != "deployment.identity."+tc.want ||
			marker.String() != "NODRIX_INSTALL_PROGRESS_V1 identity_failure "+tc.want+"\n" {
			t.Fatal("certificate validity diagnosis differs", d, marker.String())
		}
	}
	wrongRoots, err := identityRoots(p.ServerCA)
	if err != nil {
		t.Fatal(err)
	}
	other := validateIdentityClient(chain, leaf, csr, wrongRoots, leaf.NotBefore)
	var marker bytes.Buffer
	agentInstallIdentityFailure(&marker, other)
	if other == nil || marker.Len() != 0 {
		t.Fatal("untrusted certificate mislabeled as time failure", other, marker.String())
	}
	t.Setenv("NODRIX_INSTALL_PROGRESS", "")
	agentInstallIdentityFailure(&marker, validateIdentityClient(chain, leaf, csr, roots, leaf.NotBefore.Add(-time.Second)))
	if marker.Len() != 0 {
		t.Fatal("private SSH observation emitted for normal CLI")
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
	if useRelay {
		cfg.SSHCredentialKey, err = deployment.ProvisionSSHCredentialKey(ctx, filepath.Join(t.TempDir(), "key"))
		must(err)
	}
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

	// The existing-Agent workflow accepts the same native registration
	// document and the independently selected manual digest alternative.
	requirePanelText(t, owner.get("/nodes/register?lang=en", 200), "nodrix enrollment export")
	for _, mode := range []string{"document", "manual"} {
		r := protocol.NodeRegistration{Node: "existing-" + mode, CertificateSHA256: protocol.Digest([]byte("certificate-" + mode)), JoinSHA256: protocol.Digest([]byte("join-" + mode))}
		v := url.Values{"registration_input": {mode}}
		if mode == "document" {
			raw, err := json.Marshal(r)
			must(err)
			v.Set("registration_document", string(raw))
		} else {
			v.Set("node", r.Node)
			v.Set("certificate_sha256", r.CertificateSHA256)
			v.Set("join_sha256", r.JoinSHA256)
			v.Set("registration_expiry_mode", "date")
			r.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			v.Set("expires_at", r.ExpiresAt)
		}
		owner.post("/nodes/register", v, 303)
		seen, e := store.ObserveRegistration(ctx, loaded.config.Epoch, r)
		if e != nil || seen.State != "pending" {
			t.Fatal("existing registration differs", seen, e)
		}
	}
	invalid, _ := owner.post("/nodes/register", url.Values{"registration_input": {"document"}, "registration_document": {`{"private_key":"fixture-not-a-real-key"}`}}, 422)
	if bytes.Contains(invalid, []byte("fixture-not-a-real-key")) {
		t.Fatal("unvalidated import echoed")
	}
	// Independent profiles remain selectable without an SSH bundle catalog.
	requirePanelText(t, owner.get("/node-onboarding/command?lang=en", 200), "command:"+commandProfile.Revision)
	requirePanelText(t, owner.get("/node-onboarding/offline?lang=en", 200), "offline:"+offlineProfile.Revision)
	values := func(mode, id, node string, p resolvedOnboardingProfile) url.Values {
		v := url.Values{"operation": {id}, "node": {node}, "profile": {mode + ":" + p.Revision},
			"registration_expiry_mode": {"date"},
			"registration_expiry":      {time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)},
			"certificate_expiry":       {time.Now().Add(20 * time.Minute).UTC().Format(time.RFC3339)}}
		if useRelay {
			v.Set("management_dial_address", managementDial)
			if mode == "command" {
				v.Set("enrollment_dial_address", enrollmentDial)
			}
		}
		return v
	}
	operation := diagnostic.NewRequestID()
	commandValues := values("command", operation, "command-node", commandProfile)
	// The ordinary command default is retained without a deadline.
	commandValues.Del("registration_expiry")
	commandValues.Set("registration_expiry_mode", "date")
	owner.post("/node-onboarding/command", commandValues, 422)
	f.absent(filepath.Join(cfg.State, "onboarding-independent-"+operation))
	commandValues.Set("registration_expiry_mode", "never")
	raw, _ := owner.post("/node-onboarding/command", commandValues, 200)
	match := regexp.MustCompile(`-- -join ([A-Za-z0-9_-]+)</textarea>`).FindStringSubmatch(html.UnescapeString(string(raw)))
	if len(match) != 2 {
		t.Fatal("generated install command missing")
	}
	requirePanelText(t, raw, "install-agent-linux-arm64.sh")
	requirePanelText(t, raw, "local-join-files-command")
	requirePanelText(t, raw, "sha256sum -c SHA256SUMS")
	requirePanelText(t, raw, "/node-onboarding/command/"+operation+"/bundle.zip/download")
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
	// Exercise the ordinary setup dispatcher used by the guide and
	// release launcher without activating host systemd services.
	version, artifactID := commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity
	var config string
	setupInvocations := 0
	observeSetup := func(_ context.Context, path, exe string, identity artifact.Identity) (agentHostResult, error) {
		setupInvocations++
		raw, e := readIdentityPrivate(path)
		if e != nil {
			return agentHostResult{}, e
		}
		plan, result, _, e := agentHostPlan(path, exe, filepath.Join(f.dir, "observed-agent.service"), raw, identity)
		if e != nil {
			return result, e
		}
		if identity != artifactID || plan.ExpectedConfiguration != bundleIdentity(raw) || plan.Activation.Binding.Config != path || !plan.EnableOnBoot {
			t.Fatal("setup dispatcher changed the selected native plan")
		}
		config = path
		result.State = "fixture_plan_observed"
		return result, nil
	}
	must(runSelectedAgentSetup(ctx, agentSetupSelection{Config: filepath.Join(commandProfile.Profile.IdentityDirectory, nodeIdentityConfig), Join: code}, version, "/fixture/nodrix", artifactID, true, "en", io.Discard, io.Discard, observeSetup))
	if setupInvocations != 1 || config != filepath.Join(commandProfile.Profile.IdentityDirectory, nodeIdentityConfig) {
		t.Fatal("ordinary Join did not dispatch exactly one native plan")
	}
	if _, err = prepareIndependentJoin(ctx, code, commandProfile.Profile.Version, commandProfile.Profile.BinaryIdentity, config); err != nil {
		t.Fatal(err)
	}
	persisted, err := os.ReadFile(filepath.Join(cfg.State, "onboarding-independent-"+operation, "selection.json"))
	must(err)
	var commandRecord independentOnboardingRecord
	must(json.Unmarshal(persisted, &commandRecord))
	if commandRecord.Profile.RegistrationExpiresAt != "" {
		t.Fatal("command default has an unexpected deadline")
	}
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
		replay, e := client.Post(c.ControllerURL+"/v1/join", "application/json", bytes.NewReader(body))
		must(e)
		replay.Body.Close()
		if replay.StatusCode != http.StatusForbidden {
			t.Fatal("one-use join was reused", replay.StatusCode)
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

	// External issuance uses the same node-owned identity and ordinary
	// existing-Agent registration. Local setup cannot attest admission.
	standaloneDir := filepath.Join(f.dir, "standalone-external")
	standalone := agentSetupSelection{
		Config: filepath.Join(standaloneDir, nodeIdentityConfig),
		Mode:   "external-issuer", Node: "standalone-external",
		Epoch: loaded.config.Epoch, ControllerURL: machineOrigin,
		ServerCA: f.serverCA, ClientCA: f.clientCA,
		ManagementDialAddress: managementDial,
	}
	var standaloneOut bytes.Buffer
	must(runSelectedAgentSetup(ctx, standalone, version, "/fixture/nodrix", artifactID, true, "en", &standaloneOut, io.Discard, observeSetup))
	if setupInvocations != 1 {
		t.Fatal("CSR preparation activated a native installation")
	}
	var standaloneRequest localNodeIdentityResult
	must(json.Unmarshal(standaloneOut.Bytes(), &standaloneRequest))
	issue := f.issue(localNodeIdentityPlan{Directory: standaloneDir}, standaloneRequest, "standalone-issued")
	issued, standaloneErr := issueLocalNodeClient(ctx, issue)
	must(standaloneErr)
	standaloneOut.Reset()
	originalConfig, standaloneErr := readIdentityPrivate(standalone.Config)
	must(standaloneErr)
	commandConfig := config
	must(runSelectedAgentSetup(ctx, agentSetupSelection{Config: standalone.Config, FinishCertificate: filepath.Join(issue.Directory, nodeIdentityCert)}, version, "/fixture/nodrix", artifactID, true, "en", &standaloneOut, io.Discard, observeSetup))
	if setupInvocations != 2 || config != standalone.Config {
		t.Fatal("certificate finalization did not dispatch exactly one native plan")
	}
	config = commandConfig
	var standaloneResult agentHostResult
	must(json.Unmarshal(standaloneOut.Bytes(), &standaloneResult))
	standaloneReg := standaloneResult.Registration
	if standaloneReg == nil || standaloneReg.Node != standalone.Node || standaloneReg.CertificateSHA256 != issued.CertificateSHA256 || standaloneReg.JoinSHA256 != standaloneRequest.Request.JoinSHA256 || standaloneReg.ExpiresAt != "" || standaloneResult.RegistrationState != "admission_unverified" || standaloneResult.Management != "controller_contact_unverified" {
		t.Fatal("standalone finalization did not report exact registration separately from admission")
	}
	standaloneSeen, standaloneErr := store.ObserveRegistration(ctx, standalone.Epoch, *standaloneReg)
	must(standaloneErr)
	if standaloneSeen.State != "absent" {
		t.Fatal("local setup admitted the Node without the Controller Owner")
	}
	registrationDocument, standaloneErr := json.Marshal(standaloneReg)
	must(standaloneErr)
	owner.post("/nodes/register", url.Values{"registration_input": {"document"}, "registration_document": {string(registrationDocument)}}, 303)
	standaloneSeen, standaloneErr = store.ObserveRegistration(ctx, standalone.Epoch, *standaloneReg)
	must(standaloneErr)
	if standaloneSeen.State != "pending" {
		t.Fatal("explicit ordinary registration did not admit the prepared identity")
	}
	joinMachine(standalone.Config, standalone.Node)
	standaloneSeen, standaloneErr = store.ObserveRegistration(ctx, standalone.Epoch, *standaloneReg)
	must(standaloneErr)
	if standaloneSeen.State != "enrolled" {
		t.Fatal("standalone mTLS Join did not enroll the exact registration")
	}
	retainedConfig, standaloneErr := readIdentityPrivate(standalone.Config)
	must(standaloneErr)
	if !bytes.Equal(retainedConfig, originalConfig) {
		t.Fatal("standalone enrollment rewrote the generated configuration")
	}
	t.Log("STANDALONE_EXTERNAL_ADMISSION_PASS: public CSR, trusted issuer, single native plan, explicit Owner registration and authenticated mTLS session")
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

	// Lose the original invitation before the first identity exchange.
	// The Owner recovers the same retained selection through the shared
	// public profile/request/response workflow, without rotating any
	// credential, recreating the registration or invoking an installer.
	recoveryProfile := independentFixtureProfile(t, f, g, catalog, "recovery", machineOrigin)
	recoveryID := diagnostic.NewRequestID()
	recoveryValues := values("recovery", recoveryID, "recovery-node", recoveryProfile)
	recoveryValues.Set("registration_expiry_mode", "never")
	recoveryValues.Del("registration_expiry")
	owner.post("/node-onboarding/command", recoveryValues, 200)
	recoveryRoute := "/node-onboarding/command/" + recoveryID
	recoveryPage := owner.get(recoveryRoute+"?lang=en", 200)
	requirePanelText(t, recoveryPage, "Recover prepared identity")
	requirePanelText(t, recoveryPage, "nodrix enrollment request")
	anonymous := panelClientAt(t, panelServer)
	anonymous.client.Transport = owner.client.Transport
	anonymous.get(recoveryRoute+"/profile.json/download", 303)
	anonymous.post(recoveryRoute, url.Values{"action": {"issue"}}, 401)
	anonymous.get(recoveryRoute+"/bundle.zip/download", 303)
	recoveryBundle, _, recoveryHeaders := owner.request("GET", recoveryRoute+"/bundle.zip/download", "", nil, 200)
	if recoveryHeaders.Get("Content-Type") != "application/zip" {
		t.Fatal("local recovery bundle response differs")
	}
	recoveryZIP, e := zip.NewReader(bytes.NewReader(recoveryBundle), int64(len(recoveryBundle)))
	must(e)
	recoveryMembers := map[string][]byte{}
	for _, member := range recoveryZIP.File {
		reader, e := member.Open()
		must(e)
		raw, e := io.ReadAll(reader)
		must(e)
		must(reader.Close())
		recoveryMembers[member.Name] = raw
	}
	recoveryOriginal, e := os.ReadFile(recoveryProfile.Profile.BinarySource)
	must(e)
	if len(recoveryMembers) != 4 || !bytes.Equal(recoveryMembers["nodrix-linux-amd64"], recoveryOriginal) || bytes.Contains(recoveryBundle, []byte("PRIVATE KEY")) {
		t.Fatal("same-selection local recovery bundle differs")
	}
	recoveryAltered := bytes.Clone(recoveryOriginal)
	recoveryAltered[len(recoveryAltered)-1] ^= 1
	must(os.WriteFile(recoveryProfile.Profile.BinarySource, recoveryAltered, 0600))
	_, _, badBundleHeaders := owner.request("GET", recoveryRoute+"/bundle.zip/download", "", nil, 422)
	if badBundleHeaders.Get("Content-Type") == "application/zip" {
		t.Fatal("tampered local recovery artifact downloaded")
	}
	must(os.WriteFile(recoveryProfile.Profile.BinarySource, recoveryOriginal, 0600))
	owner.get(recoveryRoute+"/response.json/download", 404)
	profileBytes, _, _ := owner.request("GET", recoveryRoute+"/profile.json/download", "", nil, 200)
	var recoveredProfile independentNodeProfile
	must(json.Unmarshal(profileBytes, &recoveredProfile))
	if !bytes.Equal(recoveryMembers["profile.json"], profileBytes) {
		t.Fatal("same-selection profile differs")
	}
	recoveredRequest, e := recoveredProfile.prepare(ctx, recoveredProfile.Directory, recoveredProfile.Version, recoveredProfile.Artifact)
	must(e)
	var exported bytes.Buffer
	must(runEnrollmentCommand(ctx, []string{"request", "-directory", recoveredProfile.Directory}, &exported, &exported))
	var exportedRequest localNodeIdentityResult
	must(json.Unmarshal(exported.Bytes(), &exportedRequest))
	if exportedRequest != recoveredRequest || bytes.Contains(exported.Bytes(), []byte("PRIVATE KEY")) {
		t.Fatal("recovery exported a different identity or private key")
	}
	badRequest := exportedRequest
	badRequest.RequestSHA256 = protocol.Digest([]byte("foreign request"))
	badRaw, e := json.Marshal(badRequest)
	must(e)
	owner.post(recoveryRoute, url.Values{"action": {"issue"}, "request": {string(badRaw)}}, 422)
	owner.get(recoveryRoute+"/response.json/download", 404)
	uploadRecovery := func(token string, want int) {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		must(form.WriteField("csrf", token))
		part, e := form.CreateFormFile("request_file", "request.json")
		must(e)
		_, e = part.Write(exported.Bytes())
		must(e)
		must(form.Close())
		owner.request("POST", recoveryRoute, form.FormDataContentType(), &body, want)
	}
	uploadRecovery("invalid", 403)
	uploadRecovery(owner.csrf, 303)
	responseBytes, _, _ := owner.request("GET", recoveryRoute+"/response.json/download", "", nil, 200)
	// Model publication interrupted after certificate issuance/admission,
	// leaving the existing native issuer receipt. Retrying must return
	// exactly the original public certificate and registration.
	responseDir := filepath.Join(cfg.State, "onboarding-independent-"+recoveryID, "response")
	must(os.Remove(filepath.Join(responseDir, "response.json")))
	must(os.Remove(responseDir))
	uploadRecovery(owner.csrf, 303)
	replayed, _, _ := owner.request("GET", recoveryRoute+"/response.json/download", "", nil, 200)
	if !bytes.Equal(responseBytes, replayed) {
		t.Fatal("lost response recovery changed exact issuance/admission")
	}
	var recoveredResponse independentNodeResponse
	must(json.Unmarshal(replayed, &recoveredResponse))
	responseFile := filepath.Join(f.dir, "recovered-response.json")
	f.write(responseFile, replayed)
	var finished bytes.Buffer
	must(runEnrollmentCommand(ctx, []string{"finish", "-directory", recoveredProfile.Directory, "-response", responseFile}, &finished, &finished))
	var finalized localNodeFinalizeResult
	must(json.Unmarshal(finished.Bytes(), &finalized))
	if finalized.Registration != recoveredResponse.Registration || finalized.RequestSHA256 != recoveredRequest.RequestSHA256 {
		t.Fatal("local finalization changed retained identity")
	}
	finished.Reset()
	must(runEnrollmentCommand(ctx, []string{"finish", "-directory", recoveredProfile.Directory, "-response", responseFile}, &finished, &finished))
	owner.post(recoveryRoute, url.Values{"action": {"cancel"}}, 303)
	uploadRecovery(owner.csrf, 422)
	recoveryPage = owner.get(recoveryRoute+"?lang=en", 200)
	requirePanelText(t, recoveryPage, "previously admitted Node is not revoked")
	requirePanelText(t, recoveryPage, "recovery-finish-command")

	// Use the actual Agent runtime with the exact retained identity and
	// journal. A deliberately blocked management route does not disable
	// the local socket. The ordinary local route editor restores contact
	// with no reinstall and no new invitation; subsequent reconnection
	// works after the one-use join material is removed.
	recoveryConfig := filepath.Join(recoveredProfile.Directory, nodeIdentityConfig)
	configBytes, e := os.ReadFile(recoveryConfig)
	must(e)
	var recoveryAgent agentConfig
	must(decodeConfig(bytes.NewReader(configBytes), &recoveryAgent))
	certBefore, e := os.ReadFile(recoveryAgent.TLS.Cert)
	must(e)
	keyBefore, e := os.ReadFile(recoveryAgent.TLS.Key)
	must(e)
	blocked, blockedAttempts := independentTCPPath(t, "")
	firstRelay, firstAttempts := independentTCPPath(t, machine.Listener.Addr().String())
	secondRelay, secondAttempts := independentTCPPath(t, machine.Listener.Addr().String())
	setRoute := func(address string) {
		var result bytes.Buffer
		must(runRecoveryCommand(ctx, []string{"node", "management-paths", "set", "-config", recoveryConfig, "-primary", address}, nil, &result, &result))
		var routes localManagementPathsResult
		must(json.Unmarshal(result.Bytes(), &routes))
		if routes.Primary != address || routes.State != "saved_for_next_start" || routes.ControllerURL != recoveryAgent.ControllerURL {
			t.Fatal("route change differs from selected authority", routes)
		}
	}
	waitFor := func(reason string, ready func() bool) {
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) && ctx.Err() == nil {
			if ready() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatal(reason)
	}
	setRoute(blocked)
	stopRecovery := startConfigAgent(t, recoveryConfig, recoveryAgent.Socket)
	waitFor("blocked route not exercised", func() bool { return blockedAttempts.Load() > 0 })
	inv, e := store.Inventory(ctx, "recovery-node")
	must(e)
	if inv.Enrolled || inv.LastSeen != nil {
		t.Fatal("blocked route incorrectly reported enrollment/contact")
	}
	setRoute(firstRelay)
	stopRecovery()
	stopRecovery = startConfigAgent(t, recoveryConfig, recoveryAgent.Socket)
	waitFor("same prepared Agent did not enroll through changed route", func() bool {
		inv, e = store.Inventory(ctx, "recovery-node")
		return e == nil && inv.Enrolled && inv.LastRuntime != nil && firstAttempts.Load() > 0
	})
	firstContact := *inv.LastSeen
	journalBefore, e := os.Stat(recoveryAgent.Journal)
	must(e)
	stopRecovery()
	must(os.Remove(recoveryAgent.JoinFile))
	setRoute(secondRelay)
	stopRecovery = startConfigAgent(t, recoveryConfig, recoveryAgent.Socket)
	waitFor("enrolled Agent did not reconnect without invitation or used join material", func() bool {
		inv, e = store.Inventory(ctx, "recovery-node")
		return e == nil && inv.Enrolled && inv.LastSeen != nil && inv.LastSeen.After(firstContact) && inv.LastRuntime != nil && secondAttempts.Load() > 0
	})
	stopRecovery()
	observed, e := store.ObserveRegistration(ctx, recoveryAgent.Epoch, recoveredResponse.Registration)
	must(e)
	if observed.State != "enrolled" {
		t.Fatal("registration changed during recovery", observed)
	}
	journalAfter, e := os.Stat(recoveryAgent.Journal)
	must(e)
	if !os.SameFile(journalBefore, journalAfter) {
		t.Fatal("route edit replaced Agent journal")
	}
	for _, pair := range []struct {
		path   string
		before []byte
	}{{recoveryConfig, configBytes}, {recoveryAgent.TLS.Cert, certBefore}, {recoveryAgent.TLS.Key, keyBefore}} {
		after, e := os.ReadFile(pair.path)
		must(e)
		if !bytes.Equal(after, pair.before) {
			t.Fatal("route edit changed existing identity/configuration")
		}
	}
	t.Log("PREPARED_IDENTITY_RECOVERY_PASS owner public exchange, lost response, exact replay, cancellation independent of admission; actual Agent runtime local socket during partition, same registration/journal/key/certificate and authenticated reconnect through two selected routes without invitation or join file")

	offlineID := diagnostic.NewRequestID()
	offlineValues := values("offline", offlineID, "offline-node", offlineProfile)
	// Exercise both the explicit finite selection and default absence
	// through the independent offline response path.
	if useRelay {
		offlineValues.Del("registration_expiry")
		offlineValues.Set("registration_expiry_mode", "never")
	}
	rawOffline, _ := owner.post("/node-onboarding/offline", offlineValues, 200)
	requirePanelText(t, rawOffline, "Download verified installation bundle")
	requirePanelText(t, rawOffline, "request_file")
	offlineRoute := "/node-onboarding/offline/" + offlineID
	profileDownload, _, profileHeaders := owner.request("GET", offlineRoute+"/profile.json/download", "", nil, 200)
	if !strings.Contains(profileHeaders.Get("Content-Disposition"), "profile.json") {
		t.Fatal("profile download header")
	}
	zipBytes, _, zipHeaders := owner.request("GET", offlineRoute+"/bundle.zip/download", "", nil, 200)
	if zipHeaders.Get("Content-Type") != "application/zip" {
		t.Fatal("bundle download header")
	}
	archive, e := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	must(e)
	members := map[string][]byte{}
	for _, member := range archive.File {
		reader, e := member.Open()
		must(e)
		body, e := io.ReadAll(reader)
		must(e)
		must(reader.Close())
		members[member.Name] = body
	}
	owner.get(offlineRoute+"/response.json/download", 404)
	// Same-size local source tampering must never produce a completed
	// download; the immutable profile remains independently usable.
	artifactSource := offlineProfile.Profile.BinarySource
	original, e := os.ReadFile(artifactSource)
	must(e)
	altered := bytes.Clone(original)
	altered[len(altered)-1] ^= 1
	must(os.WriteFile(artifactSource, altered, 0600))
	failure, _, failureHeaders := owner.request("GET", offlineRoute+"/bundle.zip/download", "", nil, 422)
	if failureHeaders.Get("Content-Type") == "application/zip" || bytes.Contains(failure, []byte(artifactSource)) {
		t.Fatal("invalid bundle or private locator exposed")
	}
	must(os.WriteFile(artifactSource, original, 0600))
	owner.get(offlineRoute+"/profile.json/download", 200)

	var record independentOnboardingRecord
	recordPath := filepath.Join(cfg.State, "onboarding-independent-"+offlineID)
	data, err := os.ReadFile(filepath.Join(recordPath, "selection.json"))
	must(err)
	must(json.Unmarshal(data, &record))
	var downloadedProfile independentNodeProfile
	must(json.Unmarshal(profileDownload, &downloadedProfile))
	expectedProfile, e := json.Marshal(record.Profile)
	must(e)
	gotProfile, e := json.Marshal(downloadedProfile)
	must(e)
	launcherName := independentLocalLauncher(record.LauncherArch)
	binaryName := "nodrix-linux-" + record.LauncherArch
	exactLauncher, _ := releasepackaging.AgentReleaseLauncher(record.Profile.Version, "linux", record.LauncherArch, record.Profile.Artifact)
	if len(members) != 4 || !bytes.Equal(expectedProfile, gotProfile) || !bytes.Equal(members["profile.json"], profileDownload) ||
		!bytes.Equal(members[launcherName], exactLauncher) || !bytes.Equal(members[binaryName], original) ||
		!bytes.Contains(members["SHA256SUMS"], []byte(record.Profile.Artifact.SHA256+"  "+binaryName)) ||
		bytes.Contains(zipBytes, []byte(record.LocalArtifactSource)) || bytes.Contains(zipBytes, []byte("PRIVATE KEY")) {
		t.Fatal("offline bundle is not exact public installation material")
	}
	if useRelay && record.Profile.RegistrationExpiresAt != "" || !useRelay && record.Profile.RegistrationExpiresAt == "" {
		t.Fatal("offline expiry differs from selected policy")
	}
	req, err := record.Profile.prepare(ctx, record.Profile.Directory, record.Profile.Version, record.Profile.Artifact)
	must(err)
	reqRaw, err := json.Marshal(req)
	must(err)
	upload := func(token string, raw []byte, extra bool, want int) {
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		must(form.WriteField("csrf", token))
		part, e := form.CreateFormFile("request_file", "request.json")
		must(e)
		_, e = part.Write(raw)
		must(e)
		if extra {
			must(form.WriteField("extra", "unexpected"))
		}
		must(form.Close())
		res, _, _ := owner.request("POST", offlineRoute, form.FormDataContentType(), &body, want)
		if bytes.Contains(res, []byte("fixture-private-upload")) {
			t.Fatal("private invalid input reflected")
		}
	}
	upload("invalid", reqRaw, false, 403)
	upload(owner.csrf, []byte(`{"private_key":"fixture-private-upload"}`), false, 422)
	upload(owner.csrf, reqRaw, true, 422)
	f.absent(filepath.Join(recordPath, "response"), filepath.Join(recordPath, "issued-client"))
	if useRelay {
		upload(owner.csrf, reqRaw, false, 303)
	} else {
		owner.post(offlineRoute, url.Values{"action": {"issue"}, "request": {string(reqRaw)}}, 303)
	}
	// Reuse exact same retained response; no duplicate identity or issue.
	upload(owner.csrf, reqRaw, false, 303)
	data, err = os.ReadFile(filepath.Join(recordPath, "response", "response.json"))
	must(err)
	var response independentNodeResponse
	must(json.Unmarshal(data, &response))
	responseDownload, _, responseHeaders := owner.request("GET", offlineRoute+"/response.json/download", "", nil, 200)
	var downloadedResponse independentNodeResponse
	must(json.Unmarshal(responseDownload, &downloadedResponse))
	if downloadedResponse != response || !strings.Contains(responseHeaders.Get("Content-Disposition"), "response.json") ||
		bytes.Contains(responseDownload, []byte("PRIVATE KEY")) {
		t.Fatal("offline response download differs")
	}
	_, err = response.finish(ctx, response.Directory)
	must(err)
	joinMachine(filepath.Join(response.Directory, nodeIdentityConfig), "offline-node")
	detail = owner.get("/node-onboarding/offline/"+offlineID, 200)
	requirePanelText(t, detail, "offline-node")
	if useRelay {
		sshProfile := independentFixtureProfile(t, f, g, catalog, "ssh", machineOrigin)
		// The fixture executable records the exact native setup arguments.
		// The fixture SSH server then performs the real enrollment exchange;
		// it never changes a host's systemd services or privileged paths.
		payload := []byte("#!/bin/sh\n exit 0\n#" + strings.Repeat("x", 1<<20) + "\n")
		partialStarted := make(chan struct{})
		allowDownload := make(chan struct{})
		var allowOnce sync.Once
		releaseDownload := func() { allowOnce.Do(func() { close(allowDownload) }) }
		profileSource := sshProfile.Profile
		profileSource.BinaryArch = "amd64"
		profileSource.BinaryIdentity = bundleIdentity(payload)
		f.write(profileSource.BinarySource, payload)
		f.writeJSON(filepath.Join(catalog, "ssh.json"), profileSource)
		sshProfile, err = resolveOnboardingProfile(catalog, "ssh", g)
		must(err)
		launcher, _ := releasepackaging.AgentReleaseLauncher(profileSource.Version, "linux", "amd64", profileSource.BinaryIdentity)
		var downloads atomic.Int64
		var tampered, unavailable atomic.Bool
		tampered.Store(true)
		mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			downloads.Add(1)
			switch filepath.Base(r.URL.Path) {
			case "install-agent-linux-amd64.sh":
				if unavailable.Load() {
					http.Error(w, "source unavailable", 503)
					return
				}
				if tampered.Load() {
					w.Write([]byte("bad launcher"))
					return
				}
				w.Write(launcher)
			case "nodrix-linux-amd64":
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.Write(payload[:len(payload)/2])
				w.(http.Flusher).Flush()
				close(partialStarted)
				select {
				case <-allowDownload:
				case <-r.Context().Done():
					return
				}
				w.Write(payload[len(payload)/2:])
			default:
				http.NotFound(w, r)
			}
		}))
		defer func() { releaseDownload(); mirror.Close() }()
		ca := filepath.Join(t.TempDir(), "ca.pem")
		must(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mirror.Certificate().Raw}), 0600))
		plan, err := releasepackaging.NewAgentInstallPlan(profileSource.Version, "linux", "amd64", profileSource.BinaryIdentity, mirror.URL)
		must(err)
		exactCommand, err := plan.SSHCommand()
		must(err)
		localCommand, err := plan.SSHLocalCommand()
		must(err)
		var executed atomic.Int64
		peer := independentSSHFixture(t, ctx, []string{exactCommand, localCommand}, ca, func(invitation string) error {
			executed.Add(1)
			_, err := prepareIndependentJoin(ctx, invitation, profileSource.Version, profileSource.BinaryIdentity, "")
			return err
		})
		// Exercise owner-only discovery and exact-peer metadata through
		// the actual panel handler before any installation is attempted.
		observe := url.Values{"action": {"observe"}, "peer": {"target"}, "target_address": {peer.Address}, "target_user": {peer.User}}
		anonymous := panelClientAt(t, panelServer)
		anonymous.client.Transport = owner.client.Transport // Same selected route, independent cookie jar.
		anonymous.post("/node-onboarding/ssh/peer", observe, 401)
		owner.request("POST", "/node-onboarding/ssh/peer", "application/x-www-form-urlencoded", strings.NewReader(observe.Encode()), 403)
		raw, _ := owner.post("/node-onboarding/ssh/peer", observe, 200)
		var observation onboardingPeerResult
		must(json.Unmarshal(raw, &observation))
		if observation.Observation == nil || observation.Observation.Peer != peer || observation.Observation.Algorithm == "" || downloads.Load() != 0 {
			t.Fatal("peer observation changed selection or invoked installer")
		}
		key, err := deployment.LoadSSHCredentialKey(cfg.SSHCredentialKey)
		must(err)
		auth, err := deployment.SSHPassword("fixture-password")
		must(err)
		credential, err := store.SaveSSHCredential(ctx, key, "fixture-target", "", peer, auth)
		must(err)
		observe.Set("action", "credentials")
		observe.Set("target_host_key", peer.HostKeySHA256)
		raw, _ = owner.post("/node-onboarding/ssh/peer", observe, 200)
		var choices onboardingPeerResult
		must(json.Unmarshal(raw, &choices))
		if len(choices.Credentials) != 1 || choices.Credentials[0] != credential || bytes.Contains(raw, []byte("fixture-password")) {
			t.Fatal("saved credential lookup returned incorrect or private data")
		}
		observe.Set("target_user", "different-account")
		raw, _ = owner.post("/node-onboarding/ssh/peer", observe, 200)
		// Decode into a fresh value because omitted JSON fields retain old values.
		choices = onboardingPeerResult{}
		must(json.Unmarshal(raw, &choices))
		if len(choices.Credentials) != 0 {
			t.Fatal("saved credential returned for different peer")
		}
		sshID := diagnostic.NewRequestID()
		v := values("ssh", sshID, "ssh-node", sshProfile)
		v.Del("registration_expiry")
		v.Set("registration_expiry_mode", "never")
		v.Set("mirror_url", mirror.URL)
		v.Set("enrollment_dial_address", enrollmentDial)
		v.Set("target_address", peer.Address)
		v.Set("target_user", peer.User)
		v.Set("target_host_key", peer.HostKeySHA256)
		v.Set("target_mode", "password")
		v.Set("target_password", "fixture-password")
		v.Set("confirm", "yes")
		// A wrong host key must not authorize the installation.
		v.Set("target_host_key", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		owner.post("/node-onboarding/ssh", v, 422)
		if downloads.Load() != 0 {
			t.Fatal("wrong SSH pin reached installer")
		}
		v.Set("target_host_key", peer.HostKeySHA256)
		raw, _ = owner.post("/node-onboarding/ssh", v, 422)
		requirePanelText(t, raw, "Installer did not return success")
		match := regexp.MustCompile("name=\"invitation\" value=\"([A-Za-z0-9_-]+)\"").FindStringSubmatch(string(raw))
		if len(match) != 2 {
			t.Fatal("retry invitation missing")
		}
		sshCode := match[1]
		if downloads.Load() != 1 || executed.Load() != 0 {
			t.Fatal("tampered launcher executed")
		}
		sshRecordPath := filepath.Join(cfg.State, "onboarding-independent-"+sshID, "selection.json")
		saved, err := os.ReadFile(sshRecordPath)
		must(err)
		var sshRecord independentOnboardingRecord
		must(json.Unmarshal(saved, &sshRecord))
		if sshRecord.Profile.RegistrationExpiresAt != "" {
			t.Fatal("SSH selection lost no-expiry policy")
		}
		if bytes.Contains(saved, []byte(sshCode)) || bytes.Contains(saved, []byte("fixture-password")) {
			t.Fatal("readable credentials persisted")
		}
		detail := owner.get("/node-onboarding/ssh/"+sshID, 200)
		if bytes.Contains(detail, []byte(sshCode)) {
			t.Fatal("GET exposed invitation")
		}
		requirePanelText(t, detail, credential.ID+":"+credential.Revision)
		progressRoute := "/node-onboarding/ssh/" + sshID + "/progress"
		anonymous.get(progressRoute, 303)
		var report struct {
			Attempt                                    int
			Stage, State, Elapsed, Failure, ObservedAt string
			Progress                                   deployment.SSHInstallProgress
		}
		getProgress := func() {
			raw := owner.get(progressRoute, 200)
			if bytes.Contains(raw, []byte(sshCode)) || bytes.Contains(raw, []byte("fixture-password")) {
				t.Fatal("progress exposed credential")
			}
			must(json.Unmarshal(raw, &report))
		}
		getProgress()
		if report.Attempt != 1 || report.Progress.Stage != "launcher_verify" || report.Progress.LauncherBytes == nil ||
			*report.Progress.LauncherBytes != int64(len("bad launcher")) || report.Progress.ArtifactBytes != nil ||
			report.Progress.SSHReadBytes <= 0 || report.Progress.SSHWrittenBytes <= 0 || report.Failure == "" {
			t.Fatal("failed launcher observation inaccurate", report)
		}
		tampered.Store(false)
		retry := url.Values{"csrf": {owner.csrf}, "action": {"ssh-install"}, "confirm": {"yes"}, "invitation": {sshCode}, "target_mode": {"saved"}, "target_saved": {credential.ID + ":" + credential.Revision}}
		done := make(chan error, 1)
		go func() {
			req, e := http.NewRequestWithContext(ctx, http.MethodPost, panelServer.URL+"/node-onboarding/ssh/"+sshID, strings.NewReader(retry.Encode()))
			if e == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				var res *http.Response
				res, e = owner.client.Do(req)
				if e == nil {
					res.Body.Close()
					if res.StatusCode != 303 {
						e = fmt.Errorf("retry status %d", res.StatusCode)
					}
				}
			}
			done <- e
		}()
		select {
		case <-partialStarted:
		case <-ctx.Done():
			t.Fatal("partial artifact not started", ctx.Err())
		case e := <-done:
			t.Fatal("installer completed before partial transfer", e)
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			getProgress()
			if report.Attempt == 2 && report.Progress.Stage == "artifact_acquire" && report.Progress.ArtifactBytes != nil &&
				*report.Progress.ArtifactBytes > 0 && *report.Progress.ArtifactBytes < int64(len(payload)) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("live partial file measurement not observed", report)
			}
			select {
			case e := <-done:
				t.Fatal("installer ended during partial acquisition", e)
			case <-time.After(100 * time.Millisecond):
			}
		}
		partialBytes := *report.Progress.ArtifactBytes
		releaseDownload()
		select {
		case e := <-done:
			must(e)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		getProgress()
		if report.Attempt != 2 || report.Progress.Stage != "native_setup" || report.Progress.ArtifactBytes == nil ||
			*report.Progress.ArtifactBytes != int64(len(payload)) || report.Progress.LauncherBytes == nil ||
			*report.Progress.LauncherBytes != int64(len(launcher)) || report.Progress.SSHReadBytes <= 0 ||
			report.Progress.SSHWrittenBytes <= 0 || report.Elapsed == "" || report.Failure != "" {
			t.Fatal("final byte/timing observation differs", report)
		}
		t.Logf("SSH_ACTUAL_PROGRESS_PASS partial=%d artifact=%d launcher=%d target_ssh_rx=%d target_ssh_tx=%d elapsed=%s",
			partialBytes, *report.Progress.ArtifactBytes, *report.Progress.LauncherBytes, report.Progress.SSHReadBytes, report.Progress.SSHWrittenBytes, report.Elapsed)
		if executed.Load() != 1 || downloads.Load() != 3 {
			t.Fatal("shared SSH did not download and invoke the exact installer")
		}
		joinMachine(filepath.Join(profileSource.IdentityDirectory, nodeIdentityConfig), "ssh-node")
		detail = owner.get("/node-onboarding/ssh/"+sshID, 200)
		requirePanelText(t, detail, "Installer returned success")
		requirePanelText(t, detail, "ssh-node")
		if bytes.Contains(detail, []byte(sshCode)) {
			t.Fatal("successful receipt exposed invitation")
		}
		// Replaying the original create form observes the same selection.
		owner.post("/node-onboarding/ssh", v, 303)
		if executed.Load() != 1 {
			t.Fatal("duplicate create executed installer again")
		}

		// The target cannot acquire the selected release, but can reach
		// the pinned enrollment/management paths. The same Owner POST,
		// invitation, SSH connection and exact installer automatically
		// consume the verified Controller-local source. No offline CSR
		// exchange and no second native setup invocation.
		fallback := independentFixtureProfile(t, f, g, catalog, "ssh-local-source", machineOrigin)
		fp := fallback.Profile
		fp.BinaryArch = profileSource.BinaryArch
		fp.BinaryIdentity = profileSource.BinaryIdentity
		f.write(fp.BinarySource, payload)
		f.writeJSON(filepath.Join(catalog, "ssh-local-source.json"), fp)
		fallback, err = resolveOnboardingProfile(catalog, "ssh-local-source", g)
		must(err)
		fallbackID := diagnostic.NewRequestID()
		fv := values("ssh-local-source", fallbackID, "ssh-local-source-node", fallback)
		for _, name := range []string{"mirror_url", "enrollment_dial_address", "target_address", "target_user", "target_host_key", "target_mode", "target_password", "confirm"} {
			fv.Set(name, v.Get(name))
		}
		fv.Del("registration_expiry")
		fv.Set("registration_expiry_mode", "never")
		unavailable.Store(true)
		owner.post("/node-onboarding/ssh", fv, 200)
		fallbackRoute := "/node-onboarding/ssh/" + fallbackID
		raw = owner.get(fallbackRoute+"/progress", 200)
		report = struct {
			Attempt                                    int
			Stage, State, Elapsed, Failure, ObservedAt string
			Progress                                   deployment.SSHInstallProgress
		}{}
		must(json.Unmarshal(raw, &report))
		if executed.Load() != 2 || downloads.Load() != 4 || report.Attempt != 1 || report.Progress.Source != "controller_local" || report.Progress.UnavailableSource != "mirror" || report.Progress.UnavailableStage != "launcher_acquire" || report.Progress.AcquisitionExit != 22 || report.Progress.SSHWrittenBytes < int64(len(payload)) || report.Failure != "" {
			t.Fatal("Controller-local SSH acquisition differs", report, executed.Load(), downloads.Load())
		}
		joinMachine(filepath.Join(fp.IdentityDirectory, nodeIdentityConfig), "ssh-local-source-node")
		detail = owner.get(fallbackRoute+"?lang=en", 200)
		requirePanelText(t, detail, "Verified Controller-local release via SSH")
		requirePanelText(t, detail, "ssh-local-source-node")
		owner.post("/node-onboarding/ssh", fv, 303)
		if executed.Load() != 2 || downloads.Load() != 4 {
			t.Fatal("duplicate fallback selection replayed native setup")
		}
		t.Logf("SSH_CONTROLLER_ARTIFACT_PASS same selection, native invocation=1, artifact=%d target_ssh_tx=%d elapsed=%s; real mTLS Join/session", len(payload), report.Progress.SSHWrittenBytes, report.Elapsed)
		t.Log("shared SSH installer, pinned authentication, target-side mirror, tamper failure, exact retry, real relay enrollment and duplicate reconciliation passed")
	}
	t.Log("owner command/offline selection, optional finite/never expiry, pinned HTTPS, denial, one-use join, replay, durable registration, and real mTLS Join/session passed")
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

// Only the exact generated shared Installer is accepted, and the secret
// is read from authenticated SSH stdin rather than the exec request.
func independentSSHFixture(t *testing.T, ctx context.Context, exactCommands []string, ca string, afterInstall func(string) error) deployment.SSHPeer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "fixture" && string(p) == "fixture-password" {
			return nil, nil
		}
		return nil, errors.New("fixture rejected authentication")
	}}
	server.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				sc, chans, requests, err := ssh.NewServerConn(raw, server)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(requests)
				for c := range chans {
					if c.ChannelType() != "session" {
						c.Reject(ssh.Prohibited, "fixture only")
						continue
					}
					ch, reqs, err := c.Accept()
					if err != nil {
						continue
					}
					func() {
						defer ch.Close()
						for req := range reqs {
							var x struct{ Command string }
							if req.Type != "exec" || ssh.Unmarshal(req.Payload, &x) != nil || !slices.Contains(exactCommands, x.Command) {
								req.Reply(false, nil)
								continue
							}
							req.Reply(true, nil)
							input, e := io.ReadAll(ch)
							status := uint32(1)
							if e == nil {
								cmd := exec.CommandContext(ctx, "sh", "-c", x.Command)
								cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+ca)
								cmd.Stdin = bytes.NewReader(input)
								cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
								if err := cmd.Run(); err == nil {
									invitation, _, ok := bytes.Cut(input, []byte("\n"))
									if ok && afterInstall(string(invitation)) == nil {
										status = 0
									}
								} else {
									var exit *exec.ExitError
									if errors.As(err, &exit) && exit.ExitCode() >= 0 {
										status = uint32(exit.ExitCode())
									}
								}
							}
							ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
							return
						}
					}()
				}
			}()
		}
	}()
	return deployment.SSHPeer{Address: l.Addr().String(), User: "fixture", HostKeySHA256: ssh.FingerprintSHA256(signer.PublicKey())}
}

func TestIndependentSelectionsByMode(t *testing.T) {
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
	state := filepath.Join(f.dir, "history")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	p := &panel{cfg: panelConfig{State: state}}
	for _, mode := range []string{"command", "ssh", "offline"} {
		if links, partial := p.independentSelections(mode); partial || len(links) != 0 {
			t.Fatal("unexpected entries", mode)
		}
		resolved := independentFixtureProfile(t, f, g, catalog, mode, "https://localhost:8443")
		profile, err := independentProfileFor(resolved, diagnostic.NewRequestID(), "independent-"+mode, time.Now().UTC().Add(time.Hour).Format(time.RFC3339))
		if err != nil {
			t.Fatal(err)
		}
		rec := independentOnboardingRecord{Mode: mode, Profile: profile, LocalArtifactSource: f.dir}
		if mode != "offline" {
			rec.TokenSHA256 = strings.Repeat("a", 64)
		}
		if mode == "ssh" {
			rec.Target = &deployment.SSHPeer{Address: "example.invalid:22", User: "test", HostKeySHA256: "SHA256:" + strings.Repeat("A", 43)}
		}
		if err := p.publishIndependentRecord(t.Context(), rec); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"command", "ssh", "offline"} {
		links, partial := p.independentSelections(mode)
		if partial || len(links) != 1 || links[0].Mode != mode || links[0].Node != "independent-"+mode {
			t.Fatalf("wrong selection %s %v %v", mode, links, partial)
		}
	}
	if links, partial := p.independentSelections(""); partial || len(links) != 3 {
		t.Fatal("clearing filter changed catalog")
	}
}
