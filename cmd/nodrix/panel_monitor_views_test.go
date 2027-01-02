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
	"github.com/AChWorks/nodrix/internal/protocol"
)

func monitorViewFixture(lang, view string) panelPage {
	zero := 0.0
	switch view {
	case "stability", "comparison", "measurements":
		v := panelPresentationFixture(lang, "monitoring_quality")
		x := v.Ops.Quality
		if view != "stability" {
			x.Tab = view
		}
		r := x.Report
		r.Comparable = true
		r.Connections[0].Engines = []string{"frp"}
		c := &r.Connections[0].Checks[0]
		c.Check.State = "delivery_reply"
		c.Recent = []string{"response_observed", "response_unconfirmed", "response_issue_observed"}
		m := &r.Measurements[0]
		m.ConnectionKind, m.ConnectionID, m.State = "group", "first", "qualified"
		m.DurationSeconds, m.Streams, m.Port = 20, 1, 5201
		m.Source, m.Destination = "192.0.2.1", "192.0.2.2"
		other := *m
		other.Source, other.Destination = "192.0.2.3", "192.0.2.4"
		other.RunID, other.GoodputBPS, other.BestSpeed = "other", &zero, false
		r.Measurements = append(r.Measurements, other)
		return v
	case "schedules":
		v := panelPresentationFixture(lang, "path_runs")
		v.Ops.Form["path_tab"] = "schedules"
		v.Ops.PathSchedules = []panelPathScheduleView{{
			ID: "fixture-schedule", PlanID: "fixture-plan", Interval: "1h", Paused: true,
			Status:     controller.PathScheduleStatus{State: "paused"},
			Directions: []protocol.PathDirection{{Direction: "a_to_b", Protocol: "tcp", Sender: protocol.PathEndpoint{Node: "fixture-node"}, Receiver: protocol.PathEndpoint{Node: "fixture-peer"}}},
		}}
		return v
	}
	v := panelPresentationFixture(lang, "monitoring_fleet")
	v.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: view, CanList: true}
	at := v.Ops.AsOf
	switch view {
	case "observers", "targets":
		a := automaticFixture(at)
		for i := range a.Targets {
			target := &a.Targets[i]
			if r := target.Report; r != nil {
				r.Method, r.Address, r.Port, r.Provider = target.Method, target.Address, target.Port, controller.CheckHostProvider
			}
		}
		a.Targets[0].Report.Observations = []evidence.ExternalObservation{{ID: "synthetic-ir", Location: evidence.ProbeLocation{Country: "ir"}, Outcome: "observed", Reason: "ping_reply", LatencyMS: &zero}}
		a.Targets[0].Pending = &controller.ExternalReport{StartedAt: at, ExternalMeasurement: evidence.ExternalMeasurement{State: "running"}}
		v.Ops.Automatic = a
	case "traffic":
		bps := 500000.0
		iface := evidence.NodeInterfaceRates{Name: "eth0", State: "estimated"}
		iface.Ingress.Bytes = evidence.CounterRate{State: "estimated", PerSecond: &zero}
		iface.Egress.Bytes = evidence.CounterRate{State: "estimated", PerSecond: &bps}
		f := v.Ops.MonitoringFleet
		f.NodeRates = map[string]*controller.NodeIntervalRates{
			f.Nodes.Items[0].Node: {Down: &zero, Up: &bps, From: at.Add(-time.Minute), Until: at, Interfaces: []evidence.NodeInterfaceRates{iface}},
		}
	}
	return v
}

func TestMonitorReports(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for view, want := range map[string][]string{
			"stability":    {"data-monitor-stability", "87.50%", "nx-attempts", "response_unconfirmed"},
			"comparison":   {"data-quality-matches", "97.00 Mbps", "0.00 Mbps"},
			"measurements": {"data-quality-coverage", "2 / 2", panelText(lang, "qt_outside_window")},
			"traffic":      {"data-monitor-interfaces", "eth0", "fixture-node"},
			"collection":   {"data-monitor-collection", "fixture-node"},
			"observers":    {"data-monitor-matrix", "synthetic-ir", "fixture-node", "data-monitor-details"},
			"targets":      {"synthetic-ir", "example-web", "2001:db8::10"},
			"schedules":    {"tab=schedules", "fixture-schedule", "nx-schedule-row"},
		} {
			t.Run(lang+"/"+view, func(t *testing.T) {
				v := monitorViewFixture(lang, view)
				var b bytes.Buffer
				if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
					t.Fatal(err)
				}
				text := b.String()
				if strings.Contains(text, "ZgotmplZ") {
					t.Fatal("unsafe template value")
				}
				for _, s := range want {
					if !strings.Contains(text, s) {
						t.Errorf("missing %s", s)
					}
				}
			})
		}
	}
}

func TestMonitorQualitySelection(t *testing.T) {
	x := monitorViewFixture("en", "stability").Ops.Quality
	r := x.Report
	r.Connections = append(r.Connections, r.Connections[0])
	s := x.Stability()
	if s.Visible != 1 || s.Passed != 7 || s.Attempts != 8 || s.Ratio == nil || *s.Ratio != .875 {
		t.Fatalf("shared checks double-counted: %+v", s)
	}
	x.Engine = "other"
	if s = x.Stability(); s.Ratio != nil || s.Visible != 0 || len(s.Connections) != 0 {
		t.Fatal("unmatched engine emitted a result")
	}
	if g := monitorQualityGroups(r); len(g) != 1 || len(g[0].Rows) != 2 || g[0].Peak != 97000000 {
		t.Fatal("lost zero or grouped unqualified run")
	}
	g := monitorQualityGroups(r)[0]
	if diff := g.Difference(); diff == nil || *diff != 97000000 {
		t.Fatal("pair did not preserve zero or bit/s")
	}
	g.Rows = append(g.Rows, g.Rows[0])
	if g.Difference() != nil {
		t.Fatal("displayed an ambiguous pair")
	}
	r.Comparable = false
	if len(monitorQualityGroups(r)) > 0 {
		t.Fatal("compared without attestation")
	}
	v, _ := url.ParseQuery("lang=fa&view=quality&history_window=past_day&connection=group:first&run=sample&run=other&comparable=1&speed=2")
	q, err := qualityQuery(v)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(q.URL(true, "comparison", "frp"))
	if err != nil {
		t.Fatal(err)
	}
	p := u.Query()
	if u.Path != "/human/monitoring" || p.Get("lang") != "fa" || p.Get("history_window") != "past_day" || p.Has("from") || p.Get("connection") != "group:first" || len(p["run"]) != 2 || p.Get("tab") != "comparison" || p.Get("engine") != "frp" || p.Get("speed") != "2" || p.Get("comparable") != "1" {
		t.Fatal(u)
	}
}

func TestMonitorTargets(t *testing.T) {
	v := monitorViewFixture("en", "observers")
	set := monitorTargets(v.Ops)
	if set.Ping != 3 || set.TCP != 1 || set.Missing != 2 || set.Review != 2 || set.Rows[0].Pending == nil || set.Rows[0].Report.State != "partial" {
		t.Fatal("lost pending, stale or partial evidence")
	}
	columns := set.Columns(v.Lang)
	if len(columns) != 4 || columns[0].Iran.Class != "mixed" || columns[0].Other.Class != "unconfirmed" || columns[3].Iran.Class != "unmeasured" {
		t.Fatal("pending or unavailable report replaced received evidence")
	}
	v.Ops.MonitoringCatalog.Method = "tcp"
	v.Ops.Query.Search = "WEB-ENTRY"
	if rows := monitorTargets(v.Ops).Rows; len(rows) != 1 || rows[0].Service != "example-web" {
		t.Fatal("service selection")
	}
	// Even if the last receipt held a success, it cannot be shown as current.
	set.Rows[1].Report.Iran = "observed"
	columns = monitorTargets(v.Ops).Columns(v.Lang)
	if len(columns) != 1 || columns[0].Index != 0 || columns[0].Iran.Class != "stale" || columns[0].Other.Class != "unmeasured" {
		t.Fatal("regional state or filtered row link lost")
	}
	for _, raw := range []string{"observers&method=http", "targets&method=ping&method=tcp", "observers&request_id=id", "quality&tab=a", "quality&tab=comparison&tab=measurements", "traffic&node=test", "collection&resource=node:resources"} {
		var o panelOperations
		if ok, e := monitoringCatalogQuery(httptest.NewRequest("GET", "/monitoring?view="+raw, nil), &o); !ok || e == nil {
			t.Fatal(raw)
		}
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	v.Human = true
	var b bytes.Buffer
	if err = tpl.ExecuteTemplate(&b, "monitor_public", v); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "example-web") || strings.Contains(b.String(), "data-monitor-matrix") {
		t.Fatal("public policy visible on human route")
	}
}

func TestMonitorTraffic(t *testing.T) {
	v := monitorViewFixture("en", "traffic")
	f := v.Ops.MonitoringFleet
	if got := monitorTraffic(f); len(got.Top) != 1 || got.Max != 500000 {
		t.Fatal("lost local traffic")
	}
	rate := f.NodeRates[f.Nodes.Items[0].Node]
	rate.Up = rate.Down
	if got := monitorTraffic(f); len(got.Top) != 1 || got.Max != 0 {
		t.Fatal("lost measured zero")
	}
	rate.Up = nil
	if got := monitorTraffic(f); len(got.Top) != 0 {
		t.Fatal("incomplete interval counted as zero")
	}
	if monitorNodeRatesURL(panelPresentationFixture("en", "human_monitoring_fleet"), "fixture-node") != "" {
		t.Fatal("history link without permission")
	}
}

func TestMonitorRollingWindowSelection(t *testing.T) {
	v, _ := url.ParseQuery("lang=fa&view=quality&history_window=date&from=2026-01-12T00:00&until=2026-01-12T02:00&connection=group:first&run=one&run=two&comparable=1&speed=2&tab=measurements")
	q, err := qualityQuery(v)
	if err != nil {
		t.Fatal(err)
	}
	original := q.selection.Encode()
	u, err := url.Parse(q.WindowURL(true, "past_hour"))
	if err != nil {
		t.Fatal(err)
	}
	p := u.Query()
	if u.Path != "/human/monitoring" || p.Get("lang") != "fa" || p.Get("history_window") != "past_hour" || p.Has("from") || p.Has("until") || p.Get("tab") != "measurements" || p.Get("connection") != "group:first" || strings.Join(p["run"], ",") != "one,two" || p.Get("comparable") != "1" || p.Get("speed") != "2" || original != q.selection.Encode() {
		t.Fatal(u)
	}
	if _, err := qualityQuery(p); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorChartScope(t *testing.T) {
	for _, raw := range []string{"chart_node=fixture-node&node=fixture-node", "chart_node=a&chart_node=b", "chart_node=a/b"} {
		if _, err := monitoringQuery(httptest.NewRequest("GET", "/monitoring?"+raw, nil), &panelOperations{}); err == nil {
			t.Fatal(raw)
		}
	}
	v := panelPresentationFixture("fa", "human_monitoring_fleet")
	if _, err := monitoringQuery(httptest.NewRequest("GET", "/human/monitoring?chart_node=fixture-node&q=fixture&limit=25", nil), v.Ops); err != nil || v.Ops.Query.Node != "" || v.Ops.Query.Search != "fixture" || v.Ops.MonitoringChartNode != "fixture-node" {
		t.Fatal("chart must select within the authorized inventory, independently of history", err)
	}
	f := v.Ops.MonitoringFleet
	if got := monitorHistory(f, "gone"); got.Total != 0 || len(got.Metrics) > 0 {
		t.Fatal("missing node fell back to page aggregate")
	}
	c := monitorHistory(f, v.Ops.MonitoringChartNode)
	if c.Total != 1 || len(c.Metrics) != 3 || c.Metrics[0].Average != nil || c.Metrics[0].Peak != nil {
		t.Fatal("empty samples treated as readings")
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := tpl.ExecuteTemplate(&b, "monitoring_fleet", v); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nx-chart-picker", "value=\"fixture-node\" selected", "name=\"q\" value=\"fixture\"", "nx-exact-history", "value=\"exceptions\"", "/human/monitoring"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %s", want)
		}
	}
}
