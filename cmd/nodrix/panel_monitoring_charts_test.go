package main

import (
	"bytes"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestMonitoringFleetPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"monitoring_fleet", "human_monitoring_fleet"} {
			v := panelPresentationFixture(lang, kind)
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			for _, want := range []string{"data-monitoring-fleet", "data-fleet-summary", "data-fleet-memory", "fleet-tiles", `data-contact="recent"`, `data-contact="stale"`, panelText(lang, "fleet_summary"), "data-monitoring-page-coverage", panelText(lang, "monitoring_page_coverage_notice"), "Example Tehran", "30.0%", "/fixture-data", "fixture-unknown", panelText(lang, "monitoring_fleet_notice"), panelText(lang, "cap_state_stale"), "cursor=fixture-next", panelText(lang, "monitoring_exact")} {
				if !strings.Contains(raw, want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
			if v.Human && (strings.Contains(raw, "/monitoring?node=fixture-unknown") || !strings.Contains(raw, "/human/monitoring?node=fixture-stale&amp;resource=node%3aresources") && !strings.Contains(raw, "/human/monitoring?node=fixture-stale&amp;resource=node%3Aresources")) {
				t.Fatal("missing exact scoped link or unexpected unauthorized link")
			}
		}
	}
}

func TestMonitoringTimeQueryAndCapacityPoints(t *testing.T) {
	q := url.Values{"node": {"n"}, "from": {"2026-12-14T11:00"}, "until": {"2026-12-14T15:00:00+02:00"}}
	ops := &panelOperations{}
	values, err := monitoringQuery(httptest.NewRequest("GET", "/monitoring?"+q.Encode(), nil), ops)
	if err != nil || values.Get("from") != "2026-12-14T11:00:00Z" || values.Get("until") != "2026-12-14T13:00:00Z" {
		t.Fatal(values, err)
	}
	next, err := url.Parse(monitoringNext("n", "", "history_cursor", "next", values))
	if err != nil || next.Query().Get("from") != values.Get("from") {
		t.Fatal(next, err)
	}
	for _, query := range []string{"node=n&from=invalid", "node=n&from=2026-12-14T11:00&until=2026-12-14T10:00", "node=n&from=&from=", "from=2026-12-14T11:00"} {
		if _, err = monitoringQuery(httptest.NewRequest("GET", "/monitoring?"+query, nil), &panelOperations{}); err == nil {
			t.Fatal("invalid time accepted", query)
		}
	}
	at := time.Date(2026, 12, 14, 11, 0, 0, 0, time.UTC)
	sample := func(offset time.Duration, memory, swap *float64) controller.CapacityObservation {
		return controller.CapacityObservation{ReceivedAt: at.Add(offset), Capacity: evidence.NodeCapacitySnapshot{MemoryUnavailable: evidence.CapacityUsage{UsedFraction: memory}, SwapUsed: evidence.CapacityUsage{UsedFraction: swap}}}
	}
	points := panelCapacityTrends([]controller.CapacityObservation{sample(10*time.Minute, opsPtr(.5), nil), sample(time.Minute, opsPtr(0.0), opsPtr(1.0)), sample(0, nil, nil)})
	if len(points) != 2 || len(points[0].Points) != 2 || len(points[1].Points) != 1 || points[0].Points[0].X != 348 || points[0].Points[0].Y != 62 || points[0].Points[1].X != 67.2 || points[0].Points[1].Y != 112 || points[1].Points[0].Y != 12 || points[0].Samples != 3 {
		t.Fatalf("incorrect time or missing/zero projection: %+v", points)
	}
}

func TestResourceHistoryOnlyPlotsReportedValues(t *testing.T) {
	at := time.Now().UTC()
	sample := controller.CapacityObservation{ReceivedAt: at, Filesystems: []string{"/data", "/"}, Capacity: evidence.NodeCapacitySnapshot{
		Filesystems: []evidence.NodeFilesystemUsage{{Used: evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(.8)}}, {Used: evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(0.0)}}}}}
	old := sample
	old.ReceivedAt = at.Add(-time.Hour)
	trends := panelCapacityTrends([]controller.CapacityObservation{sample, old})
	if len(trends) != 1 || trends[0].Label != "fleet_root" || len(trends[0].Points) != 2 || *trends[0].LastPoint().Fraction != 0 || !trends[0].LastPoint().At.Equal(at) {
		t.Fatalf("zero, time order, absent swap or exact mount lost: %+v", trends)
	}
	sample.Filesystems = []string{"/data", "/var"}
	if len(panelCapacityTrends([]controller.CapacityObservation{sample})) != 0 {
		t.Fatal("non-root sample presented as root")
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err = tpl.ExecuteTemplate(&b, "disk_capacity", map[string]any{"lang": "en", "capacity": sample}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "/data") || !strings.Contains(b.String(), "/var") {
		t.Fatal("multiple mount labels missing")
	}
}

func TestMonitoringStreamDisclosure(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"empty", "single", "paged"} {
		v := panelPresentationFixture("en", "monitoring_runtime")
		v.Ops.Streams = nil
		if mode != "empty" {
			v.Ops.Streams = []controller.TelemetryStreamState{{Stream: "fixture-stream"}}
		}
		if mode == "paged" {
			v.Ops.StreamNext = "/monitoring?streams_cursor=next"
		}
		var b bytes.Buffer
		if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		raw := b.String()
		if strings.Count(raw, "<details") != strings.Count(raw, "</details>") || strings.Contains(raw, `class="stream-list"`) != (mode != "empty") || strings.Contains(raw, `class="stream-list" open`) != (mode == "paged") {
			t.Fatalf("invalid stream disclosure for %s", mode)
		}
	}
}

func TestMonitoringIndependentCursors(t *testing.T) {
	values := url.Values{"capacity_cursor": {"capacity"}, "streams_cursor": {"streams"}, "history_cursor": {"history"}, "rates": {"1"}, "anchor": {"selected"}, "lang": {"fa"}}
	for _, key := range []string{"capacity_cursor", "streams_cursor", "history_cursor"} {
		next, err := url.Parse(monitoringNext("n", "node:resources", key, "next", values))
		if err != nil {
			t.Fatal(err)
		}
		for name := range values {
			want := values.Get(name)
			if name == key {
				want = "next"
			}
			if name == "anchor" && key == "history_cursor" {
				want = ""
			}
			if got := next.Query().Get(name); got != want {
				t.Fatalf("changing %s lost %s: %q, want %q", key, name, got, want)
			}
		}
	}
}

func TestMonitoringRateLinksRespectCursorScope(t *testing.T) {
	v := panelPage{Ops: &panelOperations{MonitoringHistoryCursor: "h", MonitoringStreamCursor: "s", MonitoringCapacityCursor: "c"}}
	v.Ops.Query.Node = "n"
	for _, same := range []bool{false, true} {
		u, err := url.Parse(monitoringRateURL(v, "node:resources", "", same))
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("capacity_cursor") != "c" || q.Get("streams_cursor") != "s" || q.Has("history_cursor") != same || (same && q.Get("history_cursor") != "h") {
			t.Fatal("incorrect analysis cursor scope", q)
		}
	}
}
