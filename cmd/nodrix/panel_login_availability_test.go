package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Use an independent pool so closing it cannot affect the parent fixture.
func testPanelLoginAvailability(t *testing.T, ctx context.Context, c panelConfig, dsn, pass string) {
	t.Helper()
	db, err := controller.Open(ctx, dsn, "human-panel-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	panel := openPanelTestClient(t, ctx, c, &backupManager{store: db}, "")
	login := func(lang, id, password string, status int) {
		t.Helper()
		client := panelClientAt(t, panel.server)
		raw, _ := client.post("/login?lang="+lang, url.Values{"owner": {id}, "password": {password}}, status)
		if status == http.StatusSeeOther {
			return
		}
		key, other := "invalid_login", "login_unavailable"
		if status == http.StatusServiceUnavailable {
			key, other = other, key
		}
		requirePanelText(t, raw, panelText(lang, key))
		requirePanelText(t, raw, `action="/login"`)
		for _, secret := range []string{other, panelText(lang, other), password, id, "$argon2id$", "closed pool", "postgres", "human.read"} {
			if strings.Contains(string(raw), secret) {
				t.Fatal("login error exposed input, internal details or contradictory guidance")
			}
		}
		u, _ := url.Parse(panel.server.URL)
		for _, cookie := range client.client.Jar.Cookies(u) {
			if cookie.Name == "nodrix-session" {
				t.Fatal("failed login established session")
			}
		}
	}
	for _, lang := range []string{"en", "fa"} {
		login(lang, "operator-a", pass, 401) // disabled
		login(lang, "operator-b", "bad-password-fixture", 401)
		login(lang, "unknown-fixture-id", pass, 401)
	}
	login("en", "operator-b", pass, 303)
	db.Close()
	for _, lang := range []string{"en", "fa"} {
		login(lang, "operator-b", pass, 503)
		login(lang, "unknown-fixture-id", pass, 503)
	}
	login("en", c.Owner, panelTestPassword, 303)
}
