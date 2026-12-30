package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestPanelOperatingDefaults(t *testing.T) {
	c := panelTestConfig(t, t.TempDir())
	if c.formBytes() != 10<<20 || c.panelTimers.Effective() != (panelTimers{60000, 30000, 15000}) {
		t.Fatal("unexpected form budget or polling cadence")
	}
	for _, setting := range []string{"link_rate_samples", "form_bytes", "overview_refresh_ms", "connection_refresh_ms", "connection_timeout_ms"} {
		bad := c
		if err := decodeConfig(strings.NewReader(fmt.Sprintf(`{"%s":-1}`, setting)), &bad); err != nil {
			t.Fatal(err)
		}
		if bad.validate() == nil {
			t.Fatalf("accepted negative %s", setting)
		}
	}
	c.ConnectionRefreshMS = math.MaxInt32 + 1
	if c.validate() == nil {
		t.Fatal("browser interval would wrap")
	}
	if err := decodeConfig(strings.NewReader(`{"form_bytes":128,"overview_refresh_ms":90000,"connection_refresh_ms":4567,"connection_timeout_ms":1234}`), &c); err != nil {
		t.Fatal(err)
	}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	client := openPanelTestClient(t, context.Background(), c, nil, "")
	const media = "application/x-www-form-urlencoded; charset=UTF-8"
	body := "password=" + strings.Repeat("s", 120)
	raw, _, _ := client.request("POST", "/login?lang=fa", media, strings.NewReader(body), 413)
	requirePanelText(t, raw, fmt.Sprintf(panelText("fa", "form_too_large"), 128))
	if bytes.Contains(raw, []byte(body[9:])) {
		t.Fatal("echoed password")
	}
	client.login()
	raw = client.get("/restore", 200)
	for _, attr := range []string{`data-overview-refresh-ms="90000"`, `data-connection-refresh-ms="4567"`, `data-connection-timeout-ms="1234"`} {
		requirePanelText(t, raw, attr)
	}
	prefix := "csrf=" + client.csrf + "&padding="
	body = prefix + strings.Repeat("a", 128-len(prefix))
	// A form error must not short-circuit the role gate or touch the denied action.
	client.request("POST", "/human/settings/preview", media, strings.NewReader(body+"x"), 403)
	client.request("POST", "/restore/import", media, strings.NewReader(body+"x"), 413)
	// Unknown length and a valid early token must not admit a partial POST.
	raw, _, _ = client.request("POST", "/logout?lang=en", media, io.NopCloser(strings.NewReader(body+"x")), 413)
	requirePanelText(t, raw, fmt.Sprintf(panelText("en", "form_too_large"), 128))
	client.get("/restore", 200)
	client.request("POST", "/logout", media, strings.NewReader(body), 303)
	client.get("/restore", 303)
}

func TestPanelFormAboveGoDefault(t *testing.T) {
	p := panel{cfg: panelConfig{FormBytes: 10<<20 + 1}}
	r := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader("x="+strings.Repeat("y", 10<<20-1)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if !p.readPanelForm(httptest.NewRecorder(), r, panelSession{}, "failed") || len(r.PostForm.Get("x")) != 10<<20-1 {
		t.Fatal("larger configured form was clipped")
	}
}

func TestPanelBrowserOptionsCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.json")
	run := func(command string, args ...string) error {
		return panelCommand(context.Background(), append([]string{command, "-config", path}, args...), strings.NewReader(""), io.Discard)
	}
	if err := run("init", "-state", filepath.Join(dir, "state"), "-catalog", filepath.Join(dir, "catalog"), "-listen", "127.0.0.1:0", "-link-rate-samples", "105", "-form-bytes", "16000000", "-overview-refresh-ms", "126000", "-connection-refresh-ms", "24000", "-connection-timeout-ms", "4000"); err != nil {
		t.Fatal(err)
	}
	if err := run("configure", "-form-bytes", "-1"); err == nil {
		t.Fatal("invalid budget saved")
	}
	if err := run("configure", "-overview-refresh-ms", "0", "-connection-timeout-ms", "8000"); err != nil {
		t.Fatal(err)
	}
	c, err := loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.LinkRateSamples != 105 || c.FormBytes != 16000000 || c.panelTimers.Effective() != (panelTimers{60000, 24000, 8000}) {
		t.Fatal("settings not retained or reset as selected")
	}
}
