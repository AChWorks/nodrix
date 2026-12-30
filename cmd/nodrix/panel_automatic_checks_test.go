package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func automaticFixture(at time.Time) *panelAutomaticChecks {
	return automaticSummary(controller.AutomaticOverview{AsOf: at, Policy: controller.AutomaticPolicy{WriterGeneration: "fixture-writer", Revision: 4, Enabled: true, IntervalSeconds: 300}, Targets: []controller.AutomaticTarget{
		{Node: "fixture-node", Method: "ping", Address: "192.0.2.11", NextAt: at.Add(time.Minute), Report: &controller.ExternalReport{CompletedAt: at.Add(-4 * time.Minute), Freshness: "recent", Iran: "mixed", Other: "unconfirmed", ExternalMeasurement: evidence.ExternalMeasurement{State: "partial"}}},
		{Service: "example-web", Endpoint: "web-entry", Method: "tcp", Address: "2001:db8::10", Port: 443, Report: &controller.ExternalReport{CompletedAt: at.Add(-time.Hour), Freshness: "stale", Iran: "stale", Other: "unmeasured", ExternalMeasurement: evidence.ExternalMeasurement{State: "complete"}}},
		{Node: "fixture-peer", Method: "ping", Address: "192.0.2.12", Report: &controller.ExternalReport{CompletedAt: at.Add(-3 * time.Minute), Freshness: "recent", Iran: "unmeasured", Other: "unmeasured", ExternalMeasurement: evidence.ExternalMeasurement{State: "rate_limited"}}},
		{Node: "fixture-new", Method: "ping", Address: "192.0.2.13"},
	}})
}

func TestAutomaticForm(t *testing.T) {
	f := url.Values{"action": {"enable"}, "interval_seconds": {"300"}, "revision": {"0"}, "writer_generation": {""}, "confirm_public": {"yes"}}
	c, ok := automaticForm(f)
	if !ok || !c.Enabled || !c.ConfirmPublic || c.IntervalSeconds != 300 || c.ExpectedRevision != 0 {
		t.Fatal(c)
	}
	for _, k := range []string{"action", "interval_seconds", "revision", "writer_generation", "confirm_public"} {
		f.Add(k, "x")
		if _, ok := automaticForm(f); ok {
			t.Fatalf("duplicate %s", k)
		}
		f[k] = f[k][:1]
	}
	f.Del("confirm_public")
	if _, ok := automaticForm(f); ok {
		t.Fatal("enabled without disclosure")
	}
	f.Set("action", "pause")
	f.Set("revision", "2")
	if c, ok = automaticForm(f); !ok || c.Enabled || c.ExpectedRevision != 2 {
		t.Fatal(c)
	}
	for _, bad := range []string{"0", "-1", "0.1", "9223372037", ""} {
		f.Set("interval_seconds", bad)
		if _, ok = automaticForm(f); ok {
			t.Fatal("invalid interval", bad)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/overview/automatic-checks?csrf=secret", nil)
	new(panel).automaticPolicy(w, r, panelSession{CSRF: "secret"})
	if w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted")
	}
}

func TestAutomaticChecksPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	a := automaticFixture(at)
	if !a.Last.Equal(at.Add(-3*time.Minute)) || a.Iran != (automaticRegion{Mixed: 1, Missing: 3}) || a.Other != (automaticRegion{Unconfirmed: 1, Missing: 3}) || a.Minutes() != 5 {
		t.Fatal("incorrect regional attribution", a)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, surface := range []string{"overview", "connection_detail", "monitoring_connection_detail"} {
			v := panelPresentationFixture(lang, surface)
			v.Ops.Automatic = a
			render := func() string {
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				return b.String()
			}
			s := render()
			for _, want := range []string{"data-automatic-targets", "[2001:db8::10]:443", "2026-12-20 11:57:00 UTC", panelText(lang, "external_state_rate_limited"), panelText(lang, "cap_state_stale"), panelText(lang, "auto_missing"), panelText(lang, "path_result_unconfirmed")} {
				if !strings.Contains(s, want) {
					t.Fatalf("%s %s missing %s", lang, surface, want)
				}
			}
			if strings.Contains(s, "data-automatic-policy") != (surface == "overview") {
				t.Fatal("policy scope")
			}
			if surface == "overview" {
				for _, want := range []string{panelText(lang, "auto_disclosure"), `name="interval_seconds"`, `name="revision" value="4"`, `name="writer_generation" value="fixture-writer"`, `name="confirm_public" value="yes" required`, `name="action" value="pause"`} {
					if !strings.Contains(s, want) {
						t.Fatal("missing control", want)
					}
				}
				v.Ops.Automatic = automaticSummary(controller.AutomaticOverview{Policy: controller.AutomaticPolicy{IntervalSeconds: 300}})
				s = render()
				if !strings.Contains(s, panelText(lang, "auto_empty")) || !strings.Contains(s, panelText(lang, "auto_enable")) || strings.Contains(s, `name="action" value="pause"`) {
					t.Fatal("no targets or paused controls")
				}
			} else {
				v.Ops.Connection.CurrentRevision++
				if strings.Contains(render(), "data-automatic-checks") {
					t.Fatal("historical connection leak")
				}
				v.Ops.Connection.CurrentRevision--
				v.Ops.Connection.Retired = true
				if strings.Contains(render(), "data-automatic-checks") {
					t.Fatal("retired connection leak")
				}
				v.Ops.Connection.Retired = false
			}
			v.Human = true
			v.Ops.Automatic = a
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "automatic_checks", map[string]any{"page": v, "overview": true}); err != nil || strings.TrimSpace(b.String()) != "" {
				t.Fatal("restricted disclosure", err)
			}
		}
	}
}
