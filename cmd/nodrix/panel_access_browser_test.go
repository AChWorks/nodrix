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

	"github.com/AChWorks/nodrix/internal/controller"
)

// Isolated presentation only: the fixture has no login, database or
// mutation route. Its token and identifiers are synthetic.
func TestAccessBrowserFixture(t *testing.T) {
	if os.Getenv("NODRIX_ACCESS_BROWSER") != "1" {
		t.Skip("requires isolated presentation browser")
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
		lang, state := panelLang(r), r.URL.Query().Get("state")
		dir := "ltr"
		if lang == "fa" {
			dir = "rtl"
		}
		grants := []controller.AccessGrant{{Operation: "nodes", Node: "*", Resource: "*"}, {Operation: "recovery_backup", Node: "*", Resource: "backup_catalog:" + strings.Repeat("a", 64)}}
		client := controller.AccessClient{ID: "fixture-automation", State: "active", Revision: strings.Repeat("b", 64), UpdatedAt: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), UpdatedBy: "panel-owner:fixture", Grants: grants}
		view := &panelAccessView{Operations: []string{"nodes", "recovery_backup", "operation_preview", "creation_pair_preview", "instance_lifecycle_preview"}, Catalogs: []controller.RecoveryCatalogSelection{{ID: strings.Repeat("a", 64), Path: "/fixture/catalog"}}}
		view.Machine = panelMachineStatus{
			Configuration: "access_config_enabled", Restart: "access_config_restart",
			State: "daily_listener_bound", Unit: "nodrix-fixture.service", Listen: "localhost:0", Endpoint: "https://localhost:9443",
			machineListenerObservation: machineListenerObservation{Bound: "127.0.0.1:9443"},
			API:                        &controller.AccessCall{Actor: "api-client:" + client.ID, Operation: "nodes", At: client.UpdatedAt},
		}
		switch state {
		case "list", "empty":
			view.ListObserved = true
			view.Draft = &panelAccessDraft{Action: "issue", Grants: []controller.AccessGrant{{}}}
			if state == "list" {
				view.Clients = []controller.AccessClient{client}
				view.NextCursor = "fixture"
			}
		case "detail":
			view.Selected = &client
			view.Draft = &panelAccessDraft{ID: client.ID, ExpectedRevision: client.Revision, Action: "edit", Grants: grants}
		case "issue", "language":
			view.Prepared = &panelAccessPrepared{Action: "issue", Change: &controller.AccessChange{ID: client.ID, Revision: client.Revision, Grants: grants}}
			if state == "issue" {
				view.Credential = "synthetic-presentation-only"
			}
		case "revoke":
			view.Prepared = &panelAccessPrepared{Action: "revoke", Revoke: &controller.AccessRevocation{ID: client.ID, ExpectedRevision: client.Revision, Revision: strings.Repeat("c", 64)}}
		default:
			http.NotFound(w, r)
			return
		}
		v := panelPage{Page: "settings_access", Lang: lang, Dir: dir, Access: view, CSRF: "fixture"}
		v.LanguageEN = "?lang=en&state=" + state
		v.LanguageFA = "?lang=fa&state=" + state
		var raw bytes.Buffer
		if err := tpl.ExecuteTemplate(&raw, "panel.html", v); err != nil {
			http.Error(w, "fixture render failed", 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; object-src 'none'; form-action 'none'")
		_, _ = w.Write(raw.Bytes())
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	marker := filepath.Join(t.TempDir(), "browser-done")
	t.Logf("ACCESS_BROWSER_READY url=%s marker=%s", server.URL, marker)
	deadline := time.NewTimer(4 * time.Minute)
	defer deadline.Stop()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("presentation fixture expired")
		case <-ticker.C:
			if _, err := os.Stat(marker); err == nil {
				return
			}
		}
	}
}
