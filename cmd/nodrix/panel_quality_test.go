package main

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func qualityFixture() *panelQuality {
	t := time.Date(2026, 12, 30, 11, 0, 0, 0, time.UTC)
	end := t.Add(time.Minute)
	frac, bps, ms, seconds, score := 0.875, 97000000.0, 31.12, 60.0, 87.5
	return &panelQuality{
		Window:      "past_day",
		Query:       controller.QualityQuery{Comparable: true, Weights: controller.QualityWeights{Speed: 1}},
		Connections: []qualityOption{{"group:first", "Office → Core", "example-a ↔ example-b", true}, {"workflow:alternate", "Alternate", "Backhaul", false}},
		Runs:        []qualityOption{{"sample", "example-a → example-b", "TCP · sample", true}},
		Report: &controller.QualityReport{From: t.Add(-time.Hour), Until: end.Add(time.Hour),
			CurrentNodes: []controller.QualityNode{{Node: "example-a", RAM: &frac, ObservedAt: t}, {Node: "example-b"}},
			Connections: []controller.QualityStability{{ID: "first", Kind: "group", Name: "Office → Core", Revision: 1, IncidentsAvailable: true, Checks: []controller.QualityCheck{
				{Provider: "agent", HistoryAvailable: true, SuccessFraction: &frac, First: &t, Last: &end, Success: 7, Failed: 1,
					Check:           controller.ConnectionCheck{ID: "web", Node: "example-a", Target: "192.0.2.1:8080", Kind: "http"},
					Hours:           []controller.MonitoringHour{{Hour: t, Probe: &controller.HourProbe{SuccessFraction: &frac, Success: 7, Failed: 1}}},
					Incidents:       []controller.QualityIncident{{ID: "unique-incident", PolicyID: "http", State: "resolved", OpenedAt: t, ResolvedAt: &end, Seconds: &seconds}},
					DowntimeSeconds: &seconds, MeanRecoverySeconds: &seconds},
			}}},
			Measurements: []controller.QualityComparison{{RunID: "sample", Sender: "example-a", Receiver: "example-b", Group: 1, GoodputBPS: &bps, RTTMS: &ms, ReceivedAt: &t, BestSpeed: true, Protocol: "tcp", Score: &score}, {RunID: "unknown", State: "outside_window"}},
		}}
}
func TestPanelQuality(t *testing.T) {
	for _, raw := range []string{"", "&comparable=1", "&speed=1", "&connection=group:prod&run=base&speed=2&comparable=1", "&history_window=date&from=2026-12-29T00:00&until=2026-12-30T00:00&gap=15s&run=test"} {
		var o panelOperations
		if ok, e := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?view=quality"+raw, nil), &o); !ok || e != nil || o.Quality == nil || o.Quality.Automatic != (raw == "") {
			t.Fatal(raw, e)
		}
	}
	for _, raw := range []string{"&connection=x:no", "&run=a&run=a", "&comparable=no", "&report=1", "&gap=-1s", "&history_window=date", "&speed=NaN&run=test", "&stability=-1&run=test", "&x=y", "&connection=group:a&extra_connections=group:a"} {
		if _, e := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?view=quality"+raw, nil), &panelOperations{}); e == nil {
			t.Fatal(raw)
		}
	}
	tpl, e := newPanelTemplate()
	if e != nil {
		t.Fatal(e)
	}
	for _, l := range []string{"en", "fa"} {
		v := panelPresentationFixture(l, "monitoring_quality")
		var b bytes.Buffer
		if e := tpl.ExecuteTemplate(&b, "panel.html", v); e != nil {
			t.Fatal(e)
		}
		if i, j := strings.Index(b.String(), "pulse-summary"), strings.Index(b.String(), "quality-form"); i < 0 || j < i {
			t.Fatal("report should precede filters")
		}
		for _, s := range []string{panelText(l, "qt_sample_scope"), panelText(l, "qt_success"), "unique-incident", "87.50%", "97.00 Mbps", "31.12 ms", "60.00 s", "/connectivity/path-qualification", panelText(l, "qt_outside_window")} {
			if !strings.Contains(b.String(), s) {
				t.Fatalf("missing %s: %s", l, s)
			}
		}
	}
}

func TestPanelQualityMissingHistory(t *testing.T) {
	tpl, e := newPanelTemplate()
	if e != nil {
		t.Fatal(e)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, state := range []string{"unknown", "empty", "denied"} {
			v := panelPresentationFixture(lang, "monitoring_quality")
			c := controller.QualityCheck{HistoryAvailable: state != "denied"}
			if state == "unknown" {
				c.Hours = []controller.MonitoringHour{{Probe: &controller.HourProbe{Unknown: 1}}}
				c.Unknown = 1
			}
			v.Ops.Quality.Report.Connections[0].Checks = []controller.QualityCheck{c}
			var b bytes.Buffer
			if e := tpl.ExecuteTemplate(&b, "pulse_report", v); e != nil {
				t.Fatal(e)
			}
			got := b.String()
			if strings.Contains(got, "<meter") || strings.Contains(got, panelText(lang, "qt_no_samples")) != (state == "empty") || strings.Contains(got, panelText(lang, "qt_hidden")) != (state == "denied") || strings.Contains(got, "1 / 0 / 0") != (state == "unknown") {
				t.Fatal(lang, state)
			}
		}
	}
}
