package main

import (
	"bytes"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNetworkFiltersPreserved(t *testing.T) {
	raw := "/connectivity/path-qualification?source=a&destination=b&direction=b_to_a&workload=udp&since=2026-01-01T00%3A00%3A00Z&until=2026-02-01T00%3A00%3A00Z"
	q, err := opQuery(httptest.NewRequest("GET", raw, nil), "path_runs")
	if err != nil {
		t.Fatal(err)
	}
	next, err := url.Parse(nextBrowse(q, "cursor-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"source", "destination", "direction", "workload", "since", "until"} {
		if next.Query().Get(key) == "" {
			t.Fatal("missing pagination filter", key, next)
		}
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		page := operationalTemplateFixture(lang, "path_runs")
		page.Ops.Query = q
		page.Ops.Next = next.String()
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "path_runs", page); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`name="source" value="a"`, `name="destination" value="b"`, `value="b_to_a" selected`, `value="udp" selected`, panelText(lang, "path_filter_help"), "cursor-fixture"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s missing %q", lang, want)
			}
		}
	}
}

func TestPathMatchingDirectionsRenderedAcrossPages(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, table := range []string{"path_runs", "monitoring_catalog"} {
			for _, id := range []string{"first-page", "second-page"} {
				t.Run(lang+"/"+table+"/"+id, func(t *testing.T) {
					page := operationalTemplateFixture(lang, "path_runs")
					page.Ops.PathRuns = []controller.PathRunSummary{{
						ID: id, Sender: "a", Receiver: "b",
						Matches: []controller.PathRunDirectionSummary{{Direction: "b_to_a", Sender: "b", Receiver: "a", Workload: "udp"}},
					}}
					page.Ops.PathNodeNames = map[string]string{"a": "Alpha", "b": "Beta"}
					page.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: "paths", CanList: true}
					page.Ops.ReadComplete = true
					page.Ops.Next = "?cursor=next&source=b&destination=a&direction=b_to_a&workload=udp"
					var out bytes.Buffer
					if err := tpl.ExecuteTemplate(&out, table, page); err != nil {
						t.Fatal(err)
					}
					for _, want := range []string{id, "Alpha (a) → Beta (b)", "Beta (b) → Alpha (a)", panelText(lang, "path_matching_direction"), panelText(lang, "path_matching_workload"), panelText(lang, "b_to_a"), "udp", "cursor=next"} {
						if !strings.Contains(out.String(), want) {
							t.Errorf("missing %q", want)
						}
					}
				})
			}
		}
	}
}

func TestPathAllMatchingDirectionsRendered(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, table := range []string{"path_runs", "monitoring_catalog"} {
			page := operationalTemplateFixture(lang, "path_runs")
			page.Ops.PathRuns = []controller.PathRunSummary{{
				ID: "both", Sender: "a", Receiver: "b",
				Matches: []controller.PathRunDirectionSummary{
					{Direction: "a_to_b", Sender: "a", Receiver: "b", Workload: "tcp"},
					{Direction: "b_to_a", Sender: "b", Receiver: "a", Workload: "udp"},
				},
			}}
			page.Ops.MonitoringCatalog = &panelMonitoringCatalog{View: "paths", CanList: true}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, table, page); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"a → b", "b → a", "tcp", "udp"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("%s %s missing %q", lang, table, want)
				}
			}
		}
	}
}

func TestMonitoringPathComparisonQuery(t *testing.T) {
	for _, tc := range []struct {
		query string
		valid bool
	}{
		{"view=paths&id=run-a&compare=run-b", true},
		{"view=paths&compare=run-b", false},
		{"view=services&id=run-a&compare=run-b", false},
		{"view=paths&id=run-a&compare=bad+id", false},
		{"view=paths&id=run-a&compare=a&compare=b", false},
	} {
		ops := &panelOperations{}
		handled, err := monitoringCatalogQuery(httptest.NewRequest("GET", "/human/monitoring?"+tc.query, nil), ops)
		if !handled || (err == nil) != tc.valid {
			t.Errorf("query %q: handled %v, err %v", tc.query, handled, err)
		}
		if tc.valid && ops.MonitoringCatalog.Compare != "run-b" {
			t.Fatal("comparison selection lost")
		}
	}
}

func TestNetworkComparisonRequiresMatchingReceiverParameters(t *testing.T) {
	a := evidence.ReceiverMeasurement{RunID: "a", ReportSHA256: "digest-a", Direction: evidence.AtoB, Source: "192.0.2.1", Destination: "192.0.2.2",
		Service:         &protocol.PathService{Entry: "192.0.2.10:5201", ConnectorRole: "receiver"},
		ServiceProfile:  &protocol.PathServiceProfile{DurationSeconds: 2, Streams: 1, BlockBytes: 1000, Bitrate: 1000000},
		ServiceListener: "192.0.2.1:55211", Workload: evidence.IPerfWorkload{Version: "paired-tcp/1"}, GoodputBPS: 123}
	b := a
	b.RunID, b.ReportSHA256, b.GoodputBPS = "b", "digest-b", 456
	view := func(m *evidence.ReceiverMeasurement) *controller.PathRunView {
		return &controller.PathRunView{Directions: []controller.PathDirectionResult{{Direction: "a_to_b", Receiver: m}}}
	}
	for _, tc := range []struct {
		name   string
		m      evidence.ReceiverMeasurement
		state  string
		values bool
	}{
		{"matching", b, "matching_parameters", true},
		{"same capture", a, "same_capture", false},
		{"different endpoint", func() evidence.ReceiverMeasurement { v := b; v.Destination = "192.0.2.3"; return v }(), "different_endpoints", false},
		{"missing parameter", func() evidence.ReceiverMeasurement { v := b; v.ServiceListener = ""; return v }(), "unknown_parameters", false},
		{"different workload", func() evidence.ReceiverMeasurement {
			v := b
			p := *v.ServiceProfile
			p.Streams++
			v.ServiceProfile = &p
			return v
		}(), "different_parameters", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := pathComparisons(view(&a), view(&tc.m))
			if len(rows) != 1 || rows[0].State != tc.state || (rows[0].First != nil && rows[0].Second != nil) != tc.values {
				t.Fatal(rows)
			}
		})
	}
}

func TestNetworkHistoryWindow(t *testing.T) {
	for _, tc := range []struct {
		query   string
		invalid bool
	}{
		{"history_window=past_hour&source=a&destination=b", false},
		{"history_window=date&since=2026-12-28T23:55&until=2026-12-29T00:55", false},
		{"history_window=date&since=2026-12-28T23:55&until=2026-12-28T22:55", true},
		{"history_window=all&since=x&since=y", true},
		{"history_window=all&from=ignored", true},
	} {
		q, err := opQuery(httptest.NewRequest("GET", "/?"+tc.query, nil), "path_runs")
		if (err != nil) != tc.invalid {
			t.Fatal(tc, err)
		}
		if err == nil {
			a, _ := monitoringTime(q.Since)
			b, _ := monitoringTime(q.Until)
			if b.Sub(a).Hours() != 1 || strings.Contains(nextBrowse(q, "cursor"), "history_window") {
				t.Fatal(q)
			}
		}
	}
}
func TestScopedConnectionLocalChecks(t *testing.T) {
	counts := localChecks([]controller.ConnectionListMember{{State: "local_ready"}, {State: "not_read"}, {State: "unknown"}, {State: "local_not_ready"}, {State: "unknown"}})
	if len(counts) != 4 || counts[1].Key != "net_pending" || counts[1].Count != 2 || len(localChecks(nil)) != 0 {
		t.Fatal(counts)
	}
}

func TestNetworkTimePrecision(t *testing.T) {
	for _, raw := range []string{"2026-12-29T01:02:03.123456789Z", "invalid"} {
		if got := historyFilterDate(raw); !got.Text || got.Value != raw {
			t.Fatal(got)
		}
	}
	if got := historyFilterDate("2026-12-29T01:02:03.123+01:00"); got.Text || got.Value != "2026-12-29T00:02:03.123" {
		t.Fatal(got)
	}
}
