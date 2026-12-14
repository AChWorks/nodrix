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
		if state == "independent-ssh" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_ssh"
			view.Onboarding.Independent = &panelIndependentView{Mode: "ssh", ID: "fixture-install", Node: "fixture-node", Profile: view.Onboarding.Profiles[0].Selection, JumpEnabled: "no"}
			view.Onboarding.TargetChoices, view.Onboarding.JumpChoices = nil, nil
		}
		if state == "independent-command" {
			view = onboardingIdentityTemplateFixture(lang, "create")
			view.Page = "onboarding_command"
			view.Onboarding.Independent = &panelIndependentView{Mode: "command", ID: "fixture-install", Node: "fixture-node", State: "onboarding_new", Command: "printf '%s\n' fixture-command", LocalCommand: "printf '%s\n' fixture-local"}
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
