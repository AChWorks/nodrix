package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestDailyStatusAndGuidance(t *testing.T) {
	t.Setenv("NODRIX_CONTROLLER_UNIT", "nodrix-audit.service")
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	m := &backupManager{path: "/private/config.json", panelPath: "/private/panel.json"}
	p := &panel{backup: m}
	if p.machineStatus().State != "access_disabled" {
		t.Fatal("nil listener")
	}
	m.current.config.RemoteAccess = &remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0", Key: "/SECRET/key", Cert: "/SECRET/cert"}
	if p.machineStatus().State != "daily_listener_unknown" {
		t.Fatal("assuming ready without evidence")
	}
	for _, test := range []struct {
		obs         machineListenerObservation
		key, detail string
	}{
		{machineListenerObservation{Bound: "127.0.0.1:9651"}, "daily_listener_bound", "127.0.0.1:9651"},
		{machineListenerObservation{Stage: "access.tls", Class: "configuration"}, "daily_listener_failed", "access.tls"},
	} {
		m.observeMachineListener(test.obs)
		v := p.dailySettings(t.Context())
		if v.Machine.State != test.key {
			t.Fatal("listener state", v.Machine)
		}
		for _, lang := range []string{"en", "fa"} {
			for _, page := range []panelPage{
				{Lang: lang, Page: "settings", Daily: v, CSRF: "fixture"},
				{Lang: lang, Page: "settings_access", Access: &panelAccessView{Machine: v.Machine}, CSRF: "fixture"},
			} {
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", page); err != nil {
					t.Fatal(err)
				}
				s := b.String()
				if !strings.Contains(s, "systemctl restart nodrix-audit.service") || strings.Contains(s, "nodrix-controller.service") {
					t.Errorf("wrong unit in %s", page.Page)
				}
				if strings.Contains(s, "SECRET") || !strings.Contains(s, panelText(lang, test.key)) || !strings.Contains(s, "sudoedit --") {
					t.Fatalf("status / private files %s %s", lang, page.Page)
				}
				if page.Access != nil && (!strings.Contains(s, test.detail) || !strings.Contains(s, "/mcp") || !strings.Contains(s, "/v1/api/jobs")) {
					t.Fatal("missing connection details")
				}
			}
		}
	}
	for _, unit := range []string{"nodrix-controller.service", "_custom.service"} {
		t.Setenv("NODRIX_CONTROLLER_UNIT", unit)
		if !strings.Contains(configEditCommand("/file"), "systemctl is-active "+unit) {
			t.Error("missing installed unit", unit)
		}
	}
	for _, unit := range []string{"", "-wrong.service", "evil;cmd.service", "a.service\nx.service", "a.timer"} {
		t.Setenv("NODRIX_CONTROLLER_UNIT", unit)
		if strings.Contains(configEditCommand("/file"), "systemctl") {
			t.Error("ambiguous restart unit", unit)
		}
	}
	t.Setenv("NODRIX_CONTROLLER_UNIT", "")
	if configEditCommand("file") != "" || configEditCommand("/file\n") != "" || configEditCommand("/test'a") != "sudoedit -- '/test'\\''a'" {
		t.Error("invalid local guidance")
	}
	if (&panel{}).dailySettings(t.Context()) != nil {
		t.Error("offline task links")
	}
}

func TestDailyLogFilters(t *testing.T) {
	for _, path := range []string{"/human/jobs", "/operations"} {
		r := httptest.NewRequest("GET", path+"?node=alpha&q=one&state=attention&history_window=date&since=2026-12-01T12:00&until=2026-12-02T12:00", nil)
		q, err := opQuery(r, "jobs")
		if err != nil || q.Since != "2026-12-01T12:00:00Z" || q.Until != "2026-12-02T12:00:00Z" || q.State != "attention" || humanBrowseInput(q)["since"] != q.Since {
			t.Fatal(q, err)
		}
		next, err := opQuery(httptest.NewRequest("GET", path+nextBrowse(q, "next"), nil), "jobs")
		if err != nil || next.Since != q.Since || next.Until != q.Until || next.State != q.State || next.Cursor != "next" {
			t.Fatal(next, err)
		}
	}
	for _, query := range []string{"state=attention&since=bad", "until=2026-12-01T12:00:00Z&since=2026-12-02T12:00:00Z", "history_window=date&since=a&since=b"} {
		if _, err := opQuery(httptest.NewRequest("GET", "/operations?"+query, nil), "jobs"); err == nil {
			t.Errorf("accepted %s", query)
		}
	}
	if _, err := controller.ParseBrowseQuery("connections", "since=2026-12-01T00:00:00Z"); err == nil {
		t.Error("unrelated query extended")
	}
}

func TestMachineRestartEvidence(t *testing.T) {
	t.Setenv("NODRIX_CONTROLLER_UNIT", "nodrix-test.service")
	m := &backupManager{path: filepath.Join(t.TempDir(), "controller.json")}
	p := &panel{backup: m}
	write := func(data string) {
		if err := os.WriteFile(m.path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"remote_access":{"enabled":true,"listen":"localhost:0","cert":"/private/crt","key":"/private/key"}}`)
	if v := p.machineStatus(); v.Restart != "access_config_restart" || v.State != "access_disabled" || v.Unit != "nodrix-test.service" || v.Endpoint != "" {
		t.Fatal(v)
	}
	if err := config(m.path, &m.current.config); err != nil {
		t.Fatal(err)
	}
	m.observeMachineListener(machineListenerObservation{Bound: "127.0.0.1:9443"})
	if v := p.machineStatus(); v.Restart != "access_config_same" || v.Endpoint != "https://localhost:9443" {
		t.Fatal(v)
	}
	write("{}")
	if v := p.machineStatus(); v.Restart != "access_config_restart" || v.Configuration != "access_disabled" || v.State != "daily_listener_bound" {
		t.Fatal(v)
	}
	write("{")
	if v := p.machineStatus(); v.Restart != "" || v.Configuration != "access_config_unknown" || v.State != "daily_listener_bound" {
		t.Fatal(v)
	}
	for input, want := range map[string]string{"[::]:9443": "https://HOST:9443", "[::1]:9443": "https://[::1]:9443", "0.0.0.0:9443": "https://HOST:9443"} {
		if got := machineEndpoint(input, input); got != want {
			t.Fatal(input, got)
		}
	}
}
