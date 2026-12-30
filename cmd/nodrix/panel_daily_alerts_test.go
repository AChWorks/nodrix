package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func dailyAlertPanelFixture(t *testing.T, ctx context.Context, m *backupManager, sel controller.ProbeHealthSelection, calls *atomic.Int64) {
	t.Helper()
	p := openPanelTestClient(t, ctx, panelTestConfig(t, t.TempDir()), m, "")
	p.login()
	p.request("POST", dailyAlertPath, "application/x-www-form-urlencoded", strings.NewReader("action=disable&csrf=wrong"), 403)
	raw := p.get(dailyAlertPath+"?lang=fa", 200)
	for _, v := range []string{"هشدارها و اعلان‌ها", sel.ID, "telegram.accepted"} {
		requirePanelText(t, raw, v)
	}
	for _, v := range []string{"fixture-config-secret", "-123", "/credential"} {
		if bytes.Contains(raw, []byte(v)) {
			t.Fatal("sensitive channel setting in status")
		}
	}
	preview := func(form url.Values) url.Values {
		t.Helper()
		g, _ := m.snapshot()
		before := calls.Load()
		form.Set("revision", g.revision)
		b, _ := p.post(dailyAlertPath, form, 200)
		requirePanelText(t, b, "تأیید و اجرا")
		after, _ := m.snapshot()
		if after.revision != g.revision || calls.Load() != before {
			t.Fatal("preview caused effects")
		}
		return url.Values{"prepared": {opsValue(t, b, "prepared")}, "signature": {opsValue(t, b, "signature")}}
	}
	submit := func(f url.Values) {
		t.Helper()
		if _, loc := p.post(dailyAlertPath+"/confirm", f, 303); loc != dailyAlertPath {
			t.Fatal("unexpected redirect")
		}
	}
	selection, _ := json.Marshal(sel)
	f := preview(url.Values{"action": {"add_policy"}, "policy": {"desk"}, "check": {string(selection)}, "severity": {"warning"}, "interval": {"30s"}, "open_samples": {"2"}, "recovery_samples": {"2"}, "open_for": {"0s"}, "recovery_for": {"0s"}, "max_gap": {"5m"}, "freshness": {"2m"}, "unconfirmed": {"yes"}})
	sig := f.Get("signature")
	f.Set("signature", "changed")
	p.post(dailyAlertPath+"/confirm", f, 422)
	f.Set("signature", sig)
	submit(f)
	p.post(dailyAlertPath+"/confirm", f, 422)
	if initial, _ := m.snapshot(); len(initial.probeHealthPolicies) != 1 || !initial.probeHealthPolicies[0].Paused {
		t.Fatal("new rule must not start incident evaluation")
	}
	submit(preview(url.Values{"action": {"resume_policy"}, "policy": {"desk"}}))
	submit(preview(url.Values{"action": {"pause_policy"}, "policy": {"desk"}}))
	submit(preview(url.Values{"action": {"smtp"}, "channel": {"desk-mail"}, "address": {"localhost:2525"}, "tls_mode": {"plain"}, "from": {"n@example.test"}, "to": {"o@example.test"}, "interval": {"5s"}, "retry_initial": {"10s"}, "retry_maximum": {"1m"}}))
	submit(preview(url.Values{"action": {"route"}, "channel": {"desk-mail"}, "policy": {"desk"}}))
	submit(preview(url.Values{"action": {"pause_channel"}, "channel": {"telegram"}}))
	g, _ := m.snapshot()
	if len(g.probeHealthPolicies) != 1 || !g.probeHealthPolicies[0].Paused || g.probeHealthPolicies[0].Policy.Rule.Selection != sel || !g.alerts.channels[1].paused || len(g.alerts.routing.Routes) != 2 {
		t.Fatal("panel settings not activated")
	}
	f = preview(url.Values{"action": {"test"}, "channel": {"telegram"}})
	_, loc := p.post(dailyAlertPath+"/confirm", f, 303)
	_, again := p.post(dailyAlertPath+"/confirm", f, 303)
	if loc != again || loc == dailyAlertPath {
		t.Fatal("test delivery identity lost")
	}
	requirePanelText(t, p.get(loc, 200), "نتیجهٔ ارسال")
	if calls.Load() != 3 {
		t.Fatal("wrong number of loopback messages", calls.Load())
	}
	// The fixture file is local to this disposable test. A broken
	// credential must not cause a network call or a success notice.
	if err := os.WriteFile(filepath.Join(filepath.Dir(m.path), "credential"), []byte("456:wrong-bot"), 0600); err != nil {
		t.Fatal(err)
	}
	f = preview(url.Values{"action": {"test"}, "channel": {"telegram"}})
	_, loc = p.post(dailyAlertPath+"/confirm", f, 303)
	result := p.get(loc, 200)
	requirePanelText(t, result, "telegram.credential_identity")
	if calls.Load() != 3 || bytes.Contains(result, []byte("456:wrong-bot")) || bytes.Contains(result, []byte("operation-notice")) {
		t.Fatal("credential failure was misreported")
	}
	raw = p.get(dailyAlertPath+"?lang=en", 200)
	for _, v := range []string{"Alerts and notifications", "desk-mail", "telegram.accepted", "Disconnect rule from channel"} {
		requirePanelText(t, raw, v)
	}
	t.Log("ALERT_PANEL_PASS real owner session, FA/EN, exact reported selection, signed review and stale rejection, paused SMTP, routing, targeted Telegram replay")
}

func TestDailyAlertBadInput(t *testing.T) {
	g := backupGeneration{revision: "a"}
	for _, bad := range []url.Values{
		{"action": {"enable", "disable"}},
		{"action": {"telegram"}, "token_file": {"/tmp/fixture"}},
		{"action": {"smtp"}, "password_file": {"/tmp/fixture"}},
		{"action": {"test"}, "channel": {"unknown"}},
	} {
		if _, err := alertPreview(bad, g, ""); err == nil {
			t.Fatal("untrusted fields accepted")
		}
	}
}
