package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
)

// This is a presentation-only fixture for the actual embedded templates,
// stylesheet, JS and font. No Controller store, login, remote transport or
// POST action is installed. All displayed data are synthetic.
func TestOnboardingBrowserFixture(t *testing.T) {
	if os.Getenv("NODRIX_ONBOARDING_BROWSER") != "1" {
		t.Skip("requires an isolated presentation browser")
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	p := panel{template: tpl}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /assets/panel.css", p.asset("panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /assets/panel.js", p.asset("panel.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /assets/Vazirmatn.woff2", p.asset("Vazirmatn.woff2", "font/woff2"))
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		lang := panelLang(r)
		view := onboardingTemplateFixture(lang, state, state != "onboarding_new" || r.URL.Query().Get("authenticated") == "yes")
		if state == "create" || state == "external" || strings.HasPrefix(state, "onboarding_identity_") {
			view = onboardingIdentityTemplateFixture(lang, state)
		}
		if state == "existing-agent" {
			view.Page = "register"
			view.Onboarding = nil
			view.Ops = &panelOperations{Form: map[string]string{}}
		}
		if state == "independent-ssh" || state == "independent-ssh-live" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_ssh"
			view.Onboarding.Independent = &panelIndependentView{Mode: "ssh", ID: "fixture-install", Node: "fixture-node", Profile: view.Onboarding.Profiles[0].Selection, JumpEnabled: "no"}
			view.Onboarding.TargetChoices, view.Onboarding.JumpChoices = nil, nil
			view.ReadNavigation = state == "independent-ssh-live"
		}
		if state == "independent-ssh-result" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_ssh"
			observed, expected := int64(524288), int64(1048576)
			view.Onboarding.Independent = &panelIndependentView{Mode: "ssh", ID: "fixture-install", Node: "fixture-node", State: "onboarding_new", Invitation: "synthetic-retained-invitation", SSHResult: &independentSSHReceipt{State: "onboarding_ssh_failed", Attempt: 1, StartedAt: "2026-12-14T03:00:00Z", FinishedAt: "2026-12-14T03:00:03Z", ObservedAt: "2026-12-14T03:00:03Z", FailureStage: "deployment.ssh.exit", FailureClass: "native_failure", Progress: deployment.SSHInstallProgress{Stage: "artifact_acquire", Source: "controller_local", UnavailableSource: "mirror", UnavailableStage: "launcher_acquire", AcquisitionExit: 22, ArtifactBytes: &observed, ExpectedArtifactBytes: expected, SSHReadBytes: 1500, SSHWrittenBytes: 1200}}}
			view.Error = "Synthetic installer failure"
		}
		if state == "independent-offline" || state == "independent-offline-issued" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_offline"
			view.Onboarding.Independent = &panelIndependentView{Mode: "offline", ID: "fixture-install", Node: "fixture-node", State: "onboarding_new", OfflineBundleAvailable: true, ProfileJSON: "{\"id\":\"fixture-install\"}"}
			fillIndependentOfflineCommands(view.Onboarding.Independent, "fixture-install", "amd64")
			if state == "independent-offline-issued" {
				view.Onboarding.Independent.ResponseJSON = "{\"id\":\"fixture-install\"}"
				view.Onboarding.Independent.State = "pending"
			}
		}
		if state == "independent-command-pending" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_command"
			view.Onboarding.Independent = &panelIndependentView{Mode: "command", ID: "fixture-install", Node: "fixture-node", State: "pending", Progress: enrollmentProgress{Registered: true, Next: "onboarding_join_step"}}
		}
		if state == "independent-command" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_command"
			profile := independentNodeProfile{Version: "v0.0.0-fixture", Artifact: bundleIdentity([]byte("inert fixture"))}
			command, local, err := independentCommands(profile, "amd64", "fixture-invitation", "")
			if err != nil {
				http.Error(w, "fixture command unavailable", 500)
				return
			}
			i := &panelIndependentView{Mode: "command", ID: "fixture-install", Node: "fixture-node", State: "onboarding_new", OfflineBundleAvailable: true, Command: command, LocalCommand: local}
			fillIndependentOfflineCommands(i, i.ID, "amd64")
			i.LocalBundleJoinCommand = localBundleJoinCommand(i, i.LocalCommand)
			view.Onboarding.Independent = i
		}
		if strings.HasPrefix(state, "independent-recovery-") {
			view = onboardingIdentityTemplateFixture(lang, "create")
			mode := "command"
			if strings.Contains(state, "-ssh") {
				mode = "ssh"
			}
			view.Page = "onboarding_" + mode
			i := &panelIndependentView{Mode: mode, ID: "fixture-install", Node: "fixture-node", State: "onboarding_new", JumpEnabled: "no", OfflineBundleAvailable: true}
			fillIndependentOfflineCommands(i, i.ID, "amd64")
			fillIndependentRecoveryCommands(i, independentNodeProfile{ID: i.ID, Directory: "/var/lib/nodrix-agent-identity"})
			if strings.Contains(state, "-issued") {
				i.RecoveryResponseAvailable = true
				i.State = "pending"
			}
			if strings.Contains(state, "-enrolled-cancelled") {
				i.RecoveryResponseAvailable = true
				i.Cancelled = true
				i.State = "enrolled"
			}
			view.Onboarding.Independent = i
		}
		view.LanguageEN = "?lang=en&state=" + state
		view.LanguageFA = "?lang=fa&state=" + state
		var raw bytes.Buffer
		if err := tpl.ExecuteTemplate(&raw, "panel.html", view); err != nil {
			http.Error(w, "fixture render failed", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; object-src 'none'; form-action 'none'")
		_, _ = w.Write(raw.Bytes())
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	marker := filepath.Join(t.TempDir(), "browser-done")
	t.Logf("ONBOARDING_BROWSER_READY url=%s marker=%s", server.URL, marker)
	deadline := time.NewTimer(4 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("presentation browser fixture expired")
		case <-ticker.C:
			if _, err := os.Stat(marker); err == nil {
				return
			}
		}
	}
}
