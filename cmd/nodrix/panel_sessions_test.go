package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPanelBrowserRestart(t *testing.T) {
	ctx := context.Background()
	cfg := panelTestConfig(t, t.TempDir())
	open := func() *panelTestClient { return openPanelTestClient(t, ctx, cfg, nil, "") }
	a := open()
	a.login()
	u, _ := url.Parse(a.server.URL)
	var token string
	for _, c := range a.client.Jar.Cookies(u) {
		if c.Name == "nodrix-session" {
			token = c.Value
		}
	}
	if token == "" {
		t.Fatal("no session")
	}
	k := sha256.Sum256([]byte(token))
	path := filepath.Join(cfg.State, "web-sessions", hex.EncodeToString(k[:]))
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(a.csrf)) || bytes.Contains(raw, []byte(cfg.PasswordHash)) {
		t.Fatal("unexpected session material", err)
	}
	a.post("/settings/sessions", url.Values{"lifetime": {"0h"}}, 422)
	invalid, _ := a.post("/settings/sessions", url.Values{"lifetime": {"custom"}, "custom_lifetime": {"-2h"}}, 422)
	for _, want := range []string{`value="custom" selected`, `value="-2h" aria-invalid="true"`, `/settings?lang=en#sessions`, `href="/restore"`} {
		requirePanelText(t, invalid, want)
	}
	a.post("/settings/sessions", url.Values{"lifetime": {"8h"}}, 303)
	a.server.Close()
	b := open()
	b.client.Jar = a.client.Jar
	body := b.get("/settings", 200)
	requirePanelText(t, body, `value="8h" selected`)
	b.csrf = a.csrf
	b.post("/settings/sessions", url.Values{"lifetime": {"1h"}}, 403)
	b.csrf = opsValue(t, body, "csrf")
	b.post("/logout", nil, 303)
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("logout did not remove login")
	}
	fresh := open()
	fresh.client.Jar.SetCookies(u, []*http.Cookie{{Name: "nodrix-session", Value: token, Path: "/"}})
	fresh.get("/settings", 303)
	cfg.SessionLifetime = "2h"
	c := open()
	c.login()
	requirePanelText(t, c.get("/settings", 200), `value="2h0m0s"`)
	cfg.SessionLifetime = ""
	d := open()
	d.client.Jar = c.client.Jar
	requirePanelText(t, d.get("/settings", 200), `value="24h" selected`)
	cfg.PasswordHash = "changed"
	e := open()
	e.client.Jar = c.client.Jar
	e.get("/settings", 303)
}

func TestPanelLoginExpiresAcrossRestart(t *testing.T) {
	cfg := panelTestConfig(t, t.TempDir())
	cfg.SessionLifetime = "150ms"
	a := openPanelTestClient(t, context.Background(), cfg, nil, "")
	a.post("/login", url.Values{"owner": {cfg.Owner}, "password": {panelTestPassword}, "remember": {"yes"}}, 303)
	time.Sleep(170 * time.Millisecond)
	b := openPanelTestClient(t, context.Background(), cfg, nil, "")
	b.client.Jar = a.client.Jar
	b.get("/settings", 303)
}
