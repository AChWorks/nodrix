package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

// The real configuration and identity consumers run in private fixture
// directories. Observe the native installation plan, but never activate
// a real systemd unit or write the production journal/socket here.
func TestStandaloneLocalAgentSetup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s := agentSetupSelection{Mode: "local-only", Node: "local-node", Config: filepath.Join(root, "identity", nodeIdentityConfig)}
	id := bundleIdentity([]byte("exact fixture release"))
	installCount := 0
	var firstOperation string
	install := func(ctx context.Context, path, exe string, identity artifact.Identity) (agentHostResult, error) {
		installCount++
		raw, e := readIdentityPrivate(path)
		if e != nil {
			return agentHostResult{}, e
		}
		p, result, _, e := agentHostPlan(path, exe, filepath.Join(root, "unit"), raw, identity)
		if e != nil {
			return result, e
		}
		if path != s.Config || identity != id || p.ExpectedConfiguration != bundleIdentity(raw) || !p.EnableOnBoot || p.Activation.Binding.Config != path || result.Management != "local_only" {
			t.Fatal("native install contract differs", p, result)
		}
		if firstOperation == "" {
			firstOperation = p.Activation.Operation
		} else if p.Activation.Operation != firstOperation {
			t.Fatal("retry changed installation operation")
		}
		result.State = "fixture_plan_observed"
		return result, nil
	}
	if _, e := selectAgentSetup(ctx, agentSetupSelection{Config: s.Config}, io.Discard, "en", false); e == nil {
		t.Fatal("missing config silently selected noninteractively")
	}
	t.Setenv(setupReadinessEnv, "invalid")
	if e := runSelectedAgentSetup(ctx, s, "fixture", filepath.Join(root, "binary"), id, true, "en", io.Discard, io.Discard, install); e == nil || installCount != 0 {
		t.Fatal("invalid readiness allowed installation", e)
	}
	if _, e := os.Stat(filepath.Dir(s.Config)); !os.IsNotExist(e) {
		t.Fatal("invalid readiness published identity state")
	}
	t.Setenv(setupReadinessEnv, "")
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if e := runSelectedAgentSetup(canceled, s, "fixture", filepath.Join(root, "binary"), id, true, "en", io.Discard, io.Discard, install); !errors.Is(e, context.Canceled) {
		t.Fatal("canceled setup did not cancel", e)
	}
	if _, e := os.Stat(filepath.Dir(s.Config)); !os.IsNotExist(e) {
		t.Fatal("canceled setup published a directory")
	}
	var out bytes.Buffer
	if e := runSelectedAgentSetup(ctx, s, "fixture", filepath.Join(root, "binary"), id, true, "en", &out, io.Discard, install); e != nil {
		t.Fatal(e)
	}
	var result agentHostResult
	if e := json.Unmarshal(out.Bytes(), &result); e != nil || result.Node != s.Node || result.Management != "local_only" || result.Registration != nil {
		t.Fatal("wrong local-only result", result, e)
	}
	raw, e := readIdentityPrivate(s.Config)
	if e != nil {
		t.Fatal(e)
	}
	var cfg agentConfig
	if e = decodeConfig(bytes.NewReader(raw), &cfg); e != nil || !protocol.ValidID(cfg.Epoch) || cfg.Node != s.Node || cfg.ControllerURL != "" || cfg.TLS.Cert != "" || cfg.JoinFile != "" || !cfg.ManagedEngineProvisioning {
		t.Fatal("wrong local-only configuration", cfg, e)
	}
	entries, e := os.ReadDir(filepath.Dir(s.Config))
	if e != nil || len(entries) != 1 || entries[0].Name() != nodeIdentityConfig {
		t.Fatal("invented local-only credentials", entries, e)
	}
	st, e := os.Stat(s.Config)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private config", e)
	}
	dir, e := os.Stat(filepath.Dir(s.Config))
	if e != nil || dir.Mode().Perm() != 0700 {
		t.Fatal("private directory", e)
	}
	// Exact repeat (including concurrent preparation) must keep the
	// generated epoch and exact immutable configuration.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			path, e := prepareStandaloneLocalAgent(ctx, s)
			if e != nil || path != s.Config {
				t.Errorf("exact local-only reconcile failed: %v", e)
			}
		})
	}
	wg.Wait()
	out.Reset()
	if e = runSelectedAgentSetup(ctx, s, "fixture", filepath.Join(root, "another-binary"), id, true, "en", &out, io.Discard, install); e != nil {
		t.Fatal(e)
	}
	other := s
	other.Epoch = "different-epoch"
	if e = runSelectedAgentSetup(ctx, other, "fixture", "/fixture", id, true, "en", io.Discard, io.Discard, install); e == nil {
		t.Fatal("changed epoch accepted")
	}
	other = s
	other.Node = "different-node"
	if e = runSelectedAgentSetup(ctx, other, "fixture", "/fixture", id, true, "en", io.Discard, io.Discard, install); e == nil {
		t.Fatal("changed node accepted")
	}
	other = s
	other.Mode = "external-issuer"
	other.Epoch = cfg.Epoch
	other.ControllerURL = "https://controller.invalid:7790"
	other.ServerCA = "/missing"
	other.ClientCA = "/missing"
	if e = runSelectedAgentSetup(ctx, other, "fixture", "/fixture", id, true, "en", io.Discard, io.Discard, install); e == nil {
		t.Fatal("new identity over local-only accepted")
	}
	after, e := readIdentityPrivate(s.Config)
	if e != nil || !bytes.Equal(raw, after) || installCount != 2 {
		t.Fatal("identity replaced or incorrect invocation count", installCount, e)
	}
	existing := agentSetupSelection{Config: s.Config}
	if got, e := selectAgentSetup(ctx, existing, io.Discard, "en", false); e != nil || got.hasAction() {
		t.Fatal("retained config retry not recognized", e)
	}
	t.Log("STANDALONE_LOCAL_PLAN_PASS exact local-only configuration, retained epoch, private state, concurrent retry, conflict/cancel and same native plan")
}

func TestStandaloneExternalAgentSetup(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	dir := filepath.Join(f.dir, "standalone-identity")
	s := agentSetupSelection{Mode: "external-issuer", Config: filepath.Join(dir, nodeIdentityConfig), Node: "external-node", Epoch: "fixture-epoch", ControllerURL: "https://localhost:8443", ServerCA: f.serverCA, ClientCA: f.clientCA, ServerName: "localhost", ManagementDialAddress: "127.0.0.1:8444"}
	id := bundleIdentity([]byte("fixture release"))
	installCount := 0
	install := func(ctx context.Context, path, exe string, identity artifact.Identity) (agentHostResult, error) {
		installCount++
		raw, e := readIdentityPrivate(path)
		if e != nil {
			return agentHostResult{}, e
		}
		p, result, _, e := agentHostPlan(path, exe, filepath.Join(f.dir, "unit"), raw, identity)
		if e != nil {
			return result, e
		}
		if path != s.Config || identity != id || p.ExpectedConfiguration != bundleIdentity(raw) || result.Node != s.Node || result.Management != "controller_contact_unverified" {
			t.Fatal("native setup plan differs", p, result)
		}
		result.State = "fixture_plan_observed"
		return result, nil
	}
	var out, prompts bytes.Buffer
	if err := runSelectedAgentSetup(ctx, s, "fixture", "/fixture", id, true, "en", &out, &prompts, install); err != nil {
		t.Fatal(err)
	}
	var req localNodeIdentityResult
	if err := json.Unmarshal(out.Bytes(), &req); err != nil || req.Request.Node != s.Node || req.Request.Epoch != s.Epoch || !protocol.ValidDigest(req.RequestSHA256) {
		t.Fatal("wrong public request", err)
	}
	key, err := readIdentityPrivate(filepath.Join(dir, nodeIdentityKey))
	if err != nil {
		t.Fatal(err)
	}
	join, err := readIdentityPrivate(filepath.Join(dir, nodeIdentityJoin))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	defer clear(join)
	assertPublic := func(b []byte) {
		t.Helper()
		if bytes.Contains(b, join) || bytes.Contains(b, key) || bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Fatal("private material in public output")
		}
	}
	assertPublic(out.Bytes())
	assertPublic(prompts.Bytes())
	f.absent(filepath.Join(dir, nodeIdentityCertDir))
	if pending, e := pendingAgentPreparation(s.Config); e != nil || !pending || installCount != 0 {
		t.Fatal("preparation not distinguished from installation", e)
	}
	if _, e := selectAgentSetup(ctx, agentSetupSelection{Config: s.Config}, io.Discard, "en", false); e == nil {
		t.Fatal("incomplete generated identity implicitly installed")
	}
	n, e := readLocalNodeIdentity(dir)
	if e != nil || n.result != req {
		t.Fatal("retained identity differs", e)
	}
	var c agentConfig
	if e = decodeConfig(bytes.NewReader(n.configuration), &c); e != nil || c.ControllerURL != s.ControllerURL || c.ControllerDialAddress != s.ManagementDialAddress || c.TLS.ServerName != s.ServerName || !c.ManagedEngineProvisioning {
		t.Fatal("wrong standalone managed configuration", c, e)
	}
	out.Reset()
	prompts.Reset()
	if e = runSelectedAgentSetup(ctx, s, "fixture", "/fixture", id, false, "fa", &out, &prompts, install); e != nil || out.String() != req.Request.CSR || installCount != 0 {
		t.Fatal("CSR retry differs", e)
	}
	assertPublic(out.Bytes())
	assertPublic(prompts.Bytes())
	out.Reset()
	if e = runEnrollmentCommand(ctx, []string{"request", "-directory", dir, "-pem"}, &out, io.Discard); e != nil || out.String() != req.Request.CSR {
		t.Fatal("public CSR recovery differs", e)
	}
	out.Reset()
	if e = runEnrollmentCommand(ctx, []string{"request", "-directory", dir}, &out, io.Discard); e != nil {
		t.Fatal(e)
	}
	var recovered localNodeIdentityResult
	if e = json.Unmarshal(out.Bytes(), &recovered); e != nil || recovered != req {
		t.Fatal("public request recovery differs", e)
	}
	other := s
	other.ManagementDialAddress = "127.0.0.1:8445"
	if _, e = prepareStandaloneExternalAgent(ctx, other); e == nil {
		t.Fatal("changed prepared selection accepted")
	}
	other = s
	other.ClientCA = f.serverCA
	if _, e = prepareStandaloneExternalAgent(ctx, other); e == nil {
		t.Fatal("changed trust accepted")
	}
	// Use the existing dedicated signing path as a trusted external
	// issuer. No private issuer key is copied to the Node directory.
	issue := f.issue(localNodeIdentityPlan{Directory: dir}, req, "issued-standalone")
	issued, e := issueLocalNodeClient(ctx, issue)
	if e != nil {
		t.Fatal(e)
	}
	finish := agentSetupSelection{Config: s.Config, FinishCertificate: f.servingCert, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if e = runSelectedAgentSetup(ctx, finish, "fixture", "/fixture", id, true, "en", io.Discard, io.Discard, install); e == nil {
		t.Fatal("unrelated certificate installed")
	}
	f.absent(filepath.Join(dir, nodeIdentityCertDir))
	finish.FinishCertificate = filepath.Join(issue.Directory, nodeIdentityCert)
	want := protocol.NodeRegistration{Node: s.Node, CertificateSHA256: issued.CertificateSHA256, JoinSHA256: protocol.Digest(join), ExpiresAt: finish.ExpiresAt}
	for range 2 {
		out.Reset()
		prompts.Reset()
		if e = runSelectedAgentSetup(ctx, finish, "fixture", "/fixture", id, true, "en", &out, &prompts, install); e != nil {
			t.Fatal(e)
		}
		var result agentHostResult
		if e = json.Unmarshal(out.Bytes(), &result); e != nil || result.Registration == nil || *result.Registration != want || result.RegistrationState != "admission_unverified" {
			t.Fatal("wrong standalone registration result", result, e)
		}
		assertPublic(out.Bytes())
		assertPublic(prompts.Bytes())
	}
	if installCount != 2 {
		t.Fatal("unexpected native plan invocation", installCount)
	}
	after, e := readLocalNodeIdentity(dir)
	if e != nil || after.result != req {
		t.Fatal("finalization changed prepared identity", e)
	}
	// After ordinary enrollment consumes Join, a plain existing-config
	// selection still uses the same certificate and configuration.
	if e = os.Remove(filepath.Join(dir, nodeIdentityJoin)); e != nil {
		t.Fatal(e)
	}
	if pending, e := pendingAgentPreparation(s.Config); e != nil || pending {
		t.Fatal("finalized identity required consumed Join", e)
	}
	existing := agentSetupSelection{Config: s.Config}
	if got, e := selectAgentSetup(ctx, existing, io.Discard, "en", false); e != nil || got.hasAction() {
		t.Fatal("existing finalized config cannot resume", e)
	}
	t.Log("STANDALONE_EXTERNAL_PLAN_PASS retained public CSR, wrong trust/cert denial, exact issuance replay, digest registration and consumed-Join-safe resume")
}

func TestAgentSetupGuideSelections(t *testing.T) {
	ctx := context.Background()
	code, e := (independentJoinCode{Origin: "https://controller.example.invalid", ID: diagnostic.NewRequestID(), Secret: panelToken()}).encode()
	if e != nil {
		t.Fatal(e)
	}
	base := agentSetupSelection{Config: filepath.Join(t.TempDir(), "identity", nodeIdentityConfig)}
	for _, tc := range []struct {
		name, lang string
		pending    bool
		answers    []string
		want       func(agentSetupSelection) bool
	}{
		{"join", "en", false, []string{"invalid", "1", "bad", code, "yes"}, func(s agentSetupSelection) bool { return s.Join == code && !s.ConfigSelected }},
		{"local", "fa", false, []string{"۳", "bad/node", "local-node", "", "بله"}, func(s agentSetupSelection) bool {
			return s.Mode == "local-only" && s.Node == "local-node" && s.Epoch == ""
		}},
		{"external", "en", false, []string{"4", "external", "https://controller.example.invalid:7790", "fixture-epoch", "/server.pem", "/client.pem", "", "relay.example:7790", "yes"}, func(s agentSetupSelection) bool {
			return s.Mode == "external-issuer" && s.ManagementDialAddress == "relay.example:7790" && s.ClientCA == "/client.pem"
		}},
		{"offline-profile", "en", false, []string{"2", "relative", "/profile.json", "yes"}, func(s agentSetupSelection) bool { return s.PrepareProfile == "/profile.json" }},
		{"pending-response", "en", true, []string{"3", "5", "/response.json", "yes"}, func(s agentSetupSelection) bool { return s.FinishProfile == "/response.json" }},
		{"pending-cert", "fa", true, []string{"۶", "/client.pem", "wrong-time", "", "بله"}, func(s agentSetupSelection) bool { return s.FinishCertificate == "/client.pem" && s.ExpiresAt == "" }},
		{"existing", "en", false, []string{"7", "/existing/agent.json", "yes"}, func(s agentSetupSelection) bool { return s.ConfigSelected && s.Config == "/existing/agent.json" }},
		{"cancel", "en", false, []string{"3", "local-node", "", "no"}, nil},
		{"back", "en", false, []string{"1", "/back"}, nil},
		{"exit", "en", false, []string{"0"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			i := 0
			g := agentSetupGuide{ctx: ctx, out: &out, lang: tc.lang, read: func(_ context.Context, prompt string, hidden bool) ([]byte, error) {
				if i >= len(tc.answers) {
					t.Fatalf("unexpected prompt %q", prompt)
				}
				v := tc.answers[i]
				i++
				if (v == code || v == "bad" || v == "/back" && tc.name == "back") && !hidden {
					t.Fatal("invitation prompt not hidden")
				}
				if hidden && tc.name != "join" && tc.name != "back" {
					t.Fatal("unrelated prompt marked secret")
				}
				return []byte(v), nil
			}}
			got, e := g.selectSetup(base, tc.pending, true)
			if tc.want == nil {
				if !errors.Is(e, errConsoleBack) {
					t.Fatal("cancel not honored", e)
				}
			} else if e != nil || !tc.want(got) {
				t.Fatal("wrong selected action", e)
			}
			if i != len(tc.answers) || strings.Contains(out.String(), code) {
				t.Fatal("prompt count or invitation disclosure", i)
			}
		})
	}
	// Test the actual terminal no-echo behavior through the new guide,
	// not just a synthetic reader. Nothing invokes native setup here.
	master, slave := testCredentialPTY(t)
	original, e := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if e != nil {
		t.Fatal(e)
	}
	ptCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	type response struct {
		s agentSetupSelection
		e error
	}
	done := make(chan response, 1)
	g := agentSetupGuide{ctx: ptCtx, out: slave, lang: "en", read: func(c context.Context, p string, h bool) ([]byte, error) { return setupCredentialLine(c, slave, p, h) }}
	go func() { s, e := g.selectSetup(base, false, false); done <- response{s, e} }()
	_ = readCredentialPTY(t, master, "Select: ")
	if _, e = master.Write([]byte("1\n")); e != nil {
		t.Fatal(e)
	}
	_ = readCredentialPTY(t, master, "invitation (hidden): ")
	mode, e := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if e != nil || mode.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
		t.Fatal("guide invitation echo enabled", e)
	}
	if _, e = master.Write([]byte(code + "\n")); e != nil {
		t.Fatal(e)
	}
	captured := readCredentialPTY(t, master, "Continue with this selection (yes/no): ")
	if bytes.Contains(captured, []byte(code)) {
		t.Fatal("invitation echoed")
	}
	if _, e = master.Write([]byte("yes\n")); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-done:
		if r.e != nil || r.s.Join != code {
			t.Fatal("PTY join selection failed", r.e)
		}
	case <-ptCtx.Done():
		t.Fatal("guide did not complete")
	}
	after, e := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if e != nil || *after != *original {
		t.Fatal("terminal mode not restored", e)
	}
	t.Log("AGENT_SETUP_GUIDE_PASS EN/FA selection, pending recovery, cancel, actual PTY hidden invitation and restoration")
}
