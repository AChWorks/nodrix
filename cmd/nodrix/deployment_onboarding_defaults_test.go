package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/deployment"
	native "github.com/AChWorks/nodrix/packaging/systemd"
)

func TestControllerOnboardingDefaults(t *testing.T) {
	qualifyControllerOnboardingDefaults(t, "", artifact.Identity{})
}
func TestControllerOnboardingDefaultsCandidateCLI(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	obs, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || obs.Disk.State != "observed" || obs.Disk.File == nil || obs.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	qualifyControllerOnboardingDefaults(t, binary, obs.Disk.File.Identity)
}

func qualifyControllerOnboardingDefaults(t *testing.T, binary string, id artifact.Identity) {
	for _, dedicated := range []bool{true, false} {
		t.Run(map[bool]string{true: "dedicated", false: "external"}[dedicated], func(t *testing.T) {
			ctx := context.Background()
			f, fixture := newIdentityFixture(t), newInstallFixture(t)
			source, expected := binary, id
			if source == "" {
				source, expected = fixture.artifactSource, fixture.input.Artifact
			}
			p := localControllerOnboardingPlan{Directory: filepath.Join(f.dir, "onboarding"), ControllerConfig: f.controller, ControllerURL: "https://localhost:8443", ServerCA: f.serverCA, Version: "fixture", BinarySource: source, BinaryIdentity: expected}
			if dedicated {
				p.IssuerCertificate, p.IssuerKey = f.issuerCert, f.issuerKey
			}
			plan := filepath.Join(f.dir, "setup.json")
			run := func(p localControllerOnboardingPlan) (controllerOnboardingPreparation, error) {
				t.Helper()
				f.writeJSON(plan, p)
				var out bytes.Buffer
				var err error
				args := []string{"-action", "controller-onboarding-prepare", "-plan", plan}
				if binary == "" {
					err = runLocalLifecycle(ctx, args, &out)
				} else {
					cmd := exec.Command(binary, append([]string{"deployment-local"}, args...)...)
					cmd.Stdout = &out
					err = cmd.Run()
				}
				var result controllerOnboardingPreparation
				if err != nil {
					if out.Len() != 0 {
						t.Fatal("failed preparation emitted success")
					}
					return result, err
				}
				if strings.Contains(out.String(), "PRIVATE KEY") || strings.Contains(out.String(), "unused-fixture-dsn") || strings.Contains(out.String(), f.issuerKey) {
					t.Fatal("private material in preparation result")
				}
				err = json.Unmarshal(out.Bytes(), &result)
				return result, err
			}
			// Reject incompatible bytes, trust/name and selected bad issuer
			// before publishing any local preparation or catalog.
			for _, bad := range []localControllerOnboardingPlan{
				func() localControllerOnboardingPlan { q := p; q.BinaryIdentity.Bytes++; return q }(),
				func() localControllerOnboardingPlan {
					q := p
					q.ControllerURL = "https://wrong.example.invalid:8443"
					return q
				}(),
				func() localControllerOnboardingPlan {
					q := p
					q.IssuerCertificate, q.IssuerKey = f.issuerCert, f.servingKey
					return q
				}(),
			} {
				if _, err := run(bad); err == nil {
					t.Fatal("invalid setup accepted")
				}
				f.absent(p.Directory)
			}
			got, err := run(p)
			if err != nil {
				t.Fatal(err)
			}
			if got.Reused || got.ProfileID != "default" || got.Revision == "" || (got.IssuerSHA256 != "") != dedicated {
				t.Fatalf("unexpected preparation %+v", got)
			}
			runtime, err := loadControllerRuntime(f.controller)
			if err != nil {
				t.Fatal(err)
			}
			g := backupGenerationFor(runtime.config, runtime.material)
			resolved, err := resolveOnboardingProfile(got.Profiles, got.ProfileID, g)
			if err != nil || resolved.Revision != got.Revision {
				t.Fatal("default profile not selectable", err)
			}
			cfg := panelTestConfig(t, t.TempDir())
			cfg.SSHOnboardingProfiles, cfg.SSHOnboardingCatalog = got.Profiles, got.Catalog
			// Real owner session and existing installation catalog. Saved
			// credential storage is optional; no SSH key was provisioned.
			manager := &backupManager{store: &controller.Store{}, current: g}
			web := openPanelTestClient(t, ctx, cfg, manager, "")
			web.login()
			raw := web.get("/node-onboarding/bundles?lang=en", http.StatusOK)
			requirePanelText(t, raw, "value=\"default:"+got.Revision+"\"")
			if strings.Contains(string(raw), "PRIVATE KEY") {
				t.Fatal("secret in catalog")
			}
			var template agentConfig
			if err = decodeConfig(bytes.NewReader(resolved.Template), &template); err != nil {
				t.Fatal(err)
			}
			if template.ControllerURL != p.ControllerURL || template.Epoch != runtime.config.Epoch || template.Journal != "/var/lib/nodrix-agent/journal.db" || template.Socket != "/run/nodrix-agent/api.sock" || template.JoinFile != "" || template.TLS.Key != "" || template.TLS.Cert != "" || !template.ManagedEngineProvisioning || template.Certificates != "/var/lib/nodrix-agent/certificates" {
				t.Fatal("wrong default Agent template")
			}
			telemetry, err := parseTelemetry(template.Telemetry)
			if err != nil || telemetry == nil || telemetry.STLLinks == nil || !*telemetry.STLLinks || !telemetry.BackhaulRuntime || !telemetry.FRPRuntime || telemetry.Reachability != nil {
				t.Fatal("generated profile missing passive engine checks or unexpectedly schedules probes", err)
			}
			for _, line := range []string{"User=root\n", "Group=0\n", "StateDirectory=nodrix-agent\n", " -config " + native.DefaultAgentIdentityDirectory + "/agent.json\n"} {
				if !strings.Contains(string(resolved.Unit), line) {
					t.Fatalf("missing native binding: %s", line)
				}
			}
			peer := deployment.SSHPeer{Address: "127.0.0.1:22", User: "root", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))}
			now := time.Now().UTC()
			in := onboardingProfileInput{Operation: "test-bootstrap", Node: "node-fixture", Target: peer, RegistrationExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339), UseIssuer: dedicated, CertificateNotAfter: now.Add(20 * time.Minute).Format(time.RFC3339)}
			stage := filepath.Join(f.dir, "stage")
			selection, sources, cleanup, err := compileOnboardingProfile(ctx, resolved, in, stage)
			if err != nil {
				t.Fatal(err)
			}
			defer cleanup()
			if err = publishOnboardingSelection(ctx, got.Catalog, "test-bootstrap", selection, sources, io.Discard); err != nil {
				t.Fatal(err)
			}
			saved, _, err := loadOnboardingSelection(got.Catalog, "test-bootstrap")
			if err != nil {
				t.Fatal(err)
			}
			ordinary, err := newSSHOnboarding(ctx, saved)
			if err != nil || !ordinary.install.Activation.EnableOnBoot {
				t.Fatal("generated ordinary profile did not bind boot enablement", err)
			}
			// A custom unit without an explicit policy must retain its existing
			// lifecycle. An explicit false also works with the shipped unit.
			for _, mode := range []string{"custom-omitted", "explicit-false"} {
				q := resolved
				if mode == "custom-omitted" {
					q.Unit = append(bytes.Clone(q.Unit), []byte("\n# custom unit\n")...)
				} else {
					off := false
					q.Profile.EnableOnBoot = &off
				}
				input := in
				input.Operation = mode
				selection, sources, done, e := compileOnboardingProfile(ctx, q, input, filepath.Join(f.dir, mode))
				if e != nil {
					t.Fatal(e)
				}
				defer done()
				if e = publishOnboardingSelection(ctx, got.Catalog, mode, selection, sources, io.Discard); e != nil {
					t.Fatal(e)
				}
				saved, _, e := loadOnboardingSelection(got.Catalog, mode)
				if e != nil {
					t.Fatal(e)
				}
				custom, e := newSSHOnboarding(ctx, saved)
				if e != nil || custom.install.Activation.EnableOnBoot {
					t.Fatal("custom lifecycle changed", mode, e)
				}
			}
			// Preserve already created catalog entries on exact rerun;
			// conflicting selection never replaces the retained profile.
			again, err := run(p)
			if err != nil || !again.Reused || again.Revision != got.Revision {
				t.Fatal("exact setup retry did not reuse", err)
			}
			if _, _, err = loadOnboardingSelection(got.Catalog, "test-bootstrap"); err != nil {
				t.Fatal("retry lost existing catalog", err)
			}
			changed := p
			changed.Version = "another-selection"
			if _, err = run(changed); err == nil {
				t.Fatal("changed setup overwrote existing profile")
			}
			f.absent(filepath.Join(p.Directory, "ssh-key"))
			// The ordinary panel setup consumes the existing preparation
			// without hand-editing paths or provisioning saved credentials.
			panelRoot := t.TempDir()
			panelPath := filepath.Join(panelRoot, "panel.json")
			password := filepath.Join(panelRoot, "password")
			f.write(password, []byte(panelTestPassword))
			p.Directory = ""
			f.writeJSON(plan, p)
			panelRun := func(args ...string) error {
				if binary == "" {
					return panelCommand(ctx, args, strings.NewReader(""), io.Discard)
				}
				return exec.Command(binary, append([]string{"panel"}, args...)...).Run()
			}
			if err = panelRun("init", "-config", panelPath, "-state", filepath.Join(panelRoot, "state"), "-catalog", filepath.Join(panelRoot, "backups"), "-listen", "127.0.0.1:0", "-password-file", password, "-onboarding-plan", plan); err != nil {
				t.Fatal(err)
			}
			installed, err := loadPanelConfig(panelPath)
			if err != nil {
				t.Fatal(err)
			}
			expectedRoot := filepath.Join(installed.State, "onboarding")
			if installed.SSHOnboardingCatalog != filepath.Join(expectedRoot, "catalog") || installed.SSHOnboardingProfiles != filepath.Join(expectedRoot, "profiles") || installed.SSHCredentialKey != "" {
				t.Fatal("ordinary panel setup did not select the ready profile")
			}
			before, err := os.ReadFile(panelPath)
			if err != nil {
				t.Fatal(err)
			}
			if err = panelRun("configure", "-config", panelPath, "-onboarding-plan", plan); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(panelPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("exact configuration replay changed panel settings", err)
			}
			p.Directory = filepath.Dir(got.Catalog)

			custom := p
			custom.Directory = filepath.Join(f.dir, "custom-onboarding")
			custom.AgentTemplate = f.template
			alternative, err := run(custom)
			if err != nil {
				t.Fatal(err)
			}
			customProfile, err := resolveOnboardingProfile(alternative.Profiles, alternative.ProfileID, g)
			if err != nil {
				t.Fatal(err)
			}
			var customConfig agentConfig
			if err = decodeConfig(bytes.NewReader(customProfile.Template), &customConfig); err != nil {
				t.Fatal(err)
			}
			if len(customConfig.ControllerAlternateAddresses) != 1 || !customConfig.RouteBindings || customConfig.LogicalAddressIP != "/usr/sbin/ip" || customConfig.Parallelism != 2 || customConfig.RequestTimeout != duration(5*time.Second) {
				t.Fatal("selected optional runtime settings not preserved")
			}

		})
	}
}
