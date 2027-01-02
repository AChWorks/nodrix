package main

import (
	"bytes"
	"math"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func monitoringRatesPresentationFixture(link bool) *controller.MonitoringRates {
	now := time.Date(2026, 12, 15, 1, 0, 0, 0, time.UTC)
	a := controller.CounterObservationRef{Stream: "fixture-rates", Sequence: 1, ReceivedAt: now.Add(-time.Minute), PayloadSHA256: protocol.Digest([]byte("fixture-1"))}
	b := controller.CounterObservationRef{Stream: "fixture-rates", Sequence: 2, ReceivedAt: now, PayloadSHA256: protocol.Digest([]byte("fixture-2"))}
	resource := protocol.TelemetryNodeResource
	if link {
		resource = "stl:lnk_11111111111111111111111111111111"
	}
	out := &controller.MonitoringRates{Resource: resource, State: "historical", AsOf: now, Rows: []controller.MonitoringRateRow{{To: a}, {To: b}}, Page: controller.TelemetryHistoryPage{Node: "fixture-node", Epoch: "fixture-epoch"}}
	for _, ref := range []controller.CounterObservationRef{a, b} {
		out.Page.Observations = append(out.Page.Observations, controller.TelemetryHistoryRow{Stream: ref.Stream, Sequence: ref.Sequence, Resource: resource, ReceivedAt: ref.ReceivedAt, ObservedAt: ref.ReceivedAt, PayloadSHA256: ref.PayloadSHA256, Payload: []byte("{}")})
	}
	out.Anchor = controller.MonitoringRateAnchor(out.Page.Observations[1])
	rate := evidence.CounterRate{State: "estimated", PerSecond: opsPtr(float64(100)), MinPerSecond: opsPtr(float64(90)), MaxPerSecond: opsPtr(float64(110))}
	zero := evidence.CounterRate{State: "estimated", PerSecond: opsPtr(float64(0)), MinPerSecond: opsPtr(float64(0)), MaxPerSecond: opsPtr(float64(0))}
	elapsed := &evidence.ElapsedBounds{MinNS: int64(9 * time.Second), EstimateNS: int64(10 * time.Second), MaxNS: int64(11 * time.Second)}
	if link {
		out.Rows[0].Link = &controller.MonitoringRateInterval[evidence.LinkCounterInterval]{Reason: "baseline"}
		out.Rows[1].Link = &controller.MonitoringRateInterval[evidence.LinkCounterInterval]{From: &a, Elapsed: elapsed, Reading: &evidence.LinkCounterInterval{State: "estimated", Ingress: evidence.DirectionRates{Bytes: rate}, Egress: evidence.DirectionRates{Bytes: zero}}}
	} else {
		out.Rows[0].CPU = &controller.MonitoringRateInterval[evidence.CPUUtilization]{Reason: "baseline"}
		out.Rows[0].Network = &controller.MonitoringRateInterval[[]evidence.NodeInterfaceRates]{Reason: "baseline"}
		out.Rows[1].CPU = &controller.MonitoringRateInterval[evidence.CPUUtilization]{From: &a, Elapsed: elapsed, Reading: &evidence.CPUUtilization{State: "estimated", ExecutionFraction: opsPtr(.625)}}
		out.Rows[1].Network = &controller.MonitoringRateInterval[[]evidence.NodeInterfaceRates]{From: &a, Elapsed: elapsed, Reading: &[]evidence.NodeInterfaceRates{{Name: "eth-fixture", State: "estimated", Ingress: evidence.NodeDirectionRates{DirectionRates: evidence.DirectionRates{Bytes: rate}}, Egress: evidence.NodeDirectionRates{DirectionRates: evidence.DirectionRates{Bytes: zero}}}}}
	}
	return out
}

func TestMonitoringRatesPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"monitoring_rates", "human_monitoring_rates", "monitoring_link_rates"} {
			v := panelPresentationFixture(lang, kind)
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"data-monitoring-rates", "800 bit/s", "0 bit/s", "720 bit/s", "880 bit/s", "9s", "11s", panelText(lang, "monitoring_rate_baseline"), panelText(lang, "monitoring_rate_anchor"), panelText(lang, "monitoring_rate_bounds")} {
				if !strings.Contains(b.String(), want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
			if kind == "monitoring_link_rates" && (!strings.Contains(b.String(), "data-link-rate-chart") || !strings.Contains(b.String(), "rate-point-ingress") || !strings.Contains(b.String(), "rate-point-egress")) {
				t.Fatal("missing link chart")
			}
			if kind != "monitoring_link_rates" && (!strings.Contains(b.String(), "62.5%") || !strings.Contains(b.String(), "capacity-trend-point")) {
				t.Fatal("missing CPU chart")
			}
			if kind == "human_monitoring_rates" && strings.Contains(b.String(), "href=\"/monitoring?") {
				t.Fatal("owner URL in human view")
			}
		}
	}
	for _, q := range []string{"node=n&rates=1", "node=n&resource=node:resources&rates=2", "node=n&resource=node:resources&anchor=x", "node=n&resource=probe:x&rates=1", "node=n&resource=node:resources&rates=1&rates=1"} {
		if _, err = monitoringQuery(httptest.NewRequest("GET", "/monitoring?"+q, nil), &panelOperations{}); err == nil {
			t.Fatal("invalid rate query", q)
		}
	}
}

func TestMonitoringRateReason(t *testing.T) {
	if panelMonitoringReason("fa", "overlapping_intervals") != panelText("fa", "monitoring_rate_overlapping_intervals") || panelMonitoringReason("en", "future_reason") != "future_reason" {
		t.Fatal("reason localization or diagnostic fallback lost")
	}
}

func TestMonitoringLinkChartMissingAndZero(t *testing.T) {
	r := monitoringRatesPresentationFixture(true)
	ch := panelMonitoringLinkSeries(r)
	if ch.Max == nil || *ch.Max != 100 || len(ch.Ingress) != 1 || len(ch.Egress) != 1 || ch.Egress[0].Y != 112 || *ch.Egress[0].Rate != 0 || ch.Ingress[0].Y != 12 {
		t.Fatalf("unexpected chart: %+v", ch)
	}
	r.Rows[1].Link.Reading.Ingress.Bytes.PerSecond = nil
	ch = panelMonitoringLinkSeries(r)
	if ch.Max == nil || *ch.Max != 0 || len(ch.Ingress) != 0 || len(ch.Egress) != 1 {
		t.Fatalf("zero lost or missing rate invented: %+v", ch)
	}
	r.Rows[1].Link.Reading.Egress.Bytes.PerSecond = opsPtr(math.NaN())
	ch = panelMonitoringLinkSeries(r)
	if ch.Max != nil || len(ch.Ingress)+len(ch.Egress) != 0 {
		t.Fatal("nonfinite reading plotted")
	}
}

func TestOverviewTrafficSummary(t *testing.T) {
	if got := panelOverviewTrafficSummary(nil); got.Ingress != nil || got.Egress != nil || got.Samples != 0 || got.Intervals != 0 {
		t.Fatalf("missing report became a measurement: %+v", got)
	}
	r := monitoringRatesPresentationFixture(true)
	got := panelOverviewTrafficSummary(r)
	if got.Samples != 2 || got.Intervals != 1 || got.IngressSamples != 1 || got.EgressSamples != 1 || got.Ingress == nil || *got.Ingress != 100 || got.Egress == nil || *got.Egress != 0 {
		t.Fatalf("qualified and zero readings: %+v", got)
	}
	r.Rows[1].Link.Reading.Ingress.Bytes.PerSecond = nil
	got = panelOverviewTrafficSummary(r)
	if got.Ingress != nil || got.IngressSamples != 0 || got.Egress == nil || *got.Egress != 0 {
		t.Fatalf("missing direction became zero: %+v", got)
	}
	r.Rows = append(r.Rows, controller.MonitoringRateRow{Link: &controller.MonitoringRateInterval[evidence.LinkCounterInterval]{From: &r.Rows[0].To, Reason: "counter_decreased"}})
	got = panelOverviewTrafficSummary(r)
	if got.Samples != 3 || got.Intervals != 2 || got.IngressSamples != 0 || got.EgressSamples != 1 {
		t.Fatalf("unqualified interval and baseline coverage: %+v", got)
	}
	// A rate without an in-range predecessor cannot contribute to interval
	// coverage, even if a malformed projection happens to include a reading.
	baseline := *r.Rows[1].Link.Reading
	baseline.Ingress.Bytes.PerSecond = opsPtr(float64(999))
	r.Rows[0].Link.Reading = &baseline
	got = panelOverviewTrafficSummary(r)
	if got.Samples != 3 || got.Intervals != 2 || got.IngressSamples != 0 || got.EgressSamples != 1 || got.Ingress != nil {
		t.Fatalf("sample counted as an interval: %+v", got)
	}
}

func TestOverviewSeparatesObservedFailureFromRecordedLifecycle(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		// The last action receipt can outlive both management contact and delivery.
		v.Ops.MonitoringOverview.Contacts = []controller.OperationalCount{{State: "stale", Count: 2}}
		v.Ops.MonitoringOverview.Connections = []controller.OperationalCount{{State: "group", Count: 1}}
		v.Ops.MonitoringOverview.ConnectionLifecycle = []controller.OperationalCount{{State: "running", Count: 1}}
		v.Ops.MonitoringOverview.ConnectionPreview = []controller.OverviewConnectionTile{
			{State: "running", Delivery: "issue", NativeEvidence: []controller.ConnectionListMember{{State: "local_not_ready"}}},
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		label := map[string]string{"en": "Tunnels last recorded as running", "fa": "تونل‌های فعال در آخرین ثبت"}[lang]
		for _, want := range []string{label, panelText(lang, "ov_issues"), panelText(lang, "ov_recorded"), panelText(lang, "net_failed"), panelText(lang, "ov_on"), `data-local-ready="false"`} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("missing %q", want)
			}
		}
	}
}

func TestOverviewSummaryPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		domain := controller.IncidentDomainReport{PolicyID: "finding-policy", Revision: "r1", DomainKey: protocol.Digest([]byte("finding")), Checkpoint: controller.IncidentCheckpoint{ActiveID: "finding", ActiveState: "unresolved"}}
		domain.Definition.Node, domain.Definition.Resource = "finding-node", "node:resources"
		v.Ops.MonitoringOverview.RecordedFindings = 1
		v.Ops.MonitoringOverview.Findings = []controller.IncidentDomainReport{domain}
		v.Ops.MonitoringOverview.ConnectionLifecycle = []controller.OperationalCount{{State: "running", Count: 1}, {State: "inactive", Count: 2}, {State: "mixed", Count: 3}, {State: "unknown", Count: 4}}
		var b bytes.Buffer
		if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), `href="/monitoring?view=connections">`+panelText(lang, "external_select")) || strings.Contains(b.String(), "data-external-check") {
			t.Fatalf("%s overview should only link to the public check context", lang)
		}
		recent := strings.Index(b.String(), panelText(lang, "recent_operations"))
		if recent < 0 || !strings.Contains(b.String()[recent:], `href="/operations"`) || !strings.Contains(b.String()[recent:], `href="/operations/new?node="`) {
			t.Fatalf("%s missing recent operations navigation", lang)
		}
		for _, want := range []string{`data-overview-management`, `3 / 6`, `contact=recent`, `state=active`, `data-overview-connections`, `data-overview-selected-traffic`, `800 bit/s`, `0 bit/s`, `1 / 1`, `data-overview-findings`, "finding-node", "finding-policy", "view=incidents&amp;state=active", panelText(lang, "overview_recorded_findings_notice")} {
			if !strings.Contains(b.String(), want) {
				t.Fatalf("%s missing %s", lang, want)
			}
		}
		for _, state := range []string{"running", "inactive", "mixed", "unknown"} {
			if !strings.Contains(b.String(), `data-lifecycle-bucket="`+state+`"`) || !strings.Contains(b.String(), panelText(lang, "overview_lifecycle_"+state)) {
				t.Fatalf("%s missing lifecycle bucket %s", lang, state)
			}
		}
		if !strings.Contains(b.String(), panelText(lang, "overview_connection_lifecycle_notice")) {
			t.Fatalf("%s missing recorded lifecycle qualification", lang)
		}
		v.Ops.MonitoringRates = nil
		b.Reset()
		if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), panelText(lang, "overview_traffic_select")) {
			t.Fatalf("%s missing unselected traffic state", lang)
		}
	}
}

func TestIncidentActiveFilterURLs(t *testing.T) {
	v, err := monitoringIncidentQuery(url.Values{"view": {"incidents"}, "state": {"active"}, "limit": {"3"}})
	if err != nil || v.Query.State != "active" {
		t.Fatalf("active query: %+v %v", v, err)
	}
	v.Query.Cursor = "cursor"
	values := incidentBrowseValues(v.Query)
	if values.Get("state") != "active" || values.Get("cursor") != "cursor" {
		t.Fatalf("pagination dropped filter: %v", values)
	}
	if _, err = monitoringIncidentQuery(url.Values{"view": {"incidents"}, "state": {"resolved"}}); err == nil {
		t.Fatal("unsupported state accepted")
	}
}

func TestRecentLinkRatesQuery(t *testing.T) {
	r := monitoringRatesPresentationFixture(true)
	window := url.Values{"from": {"2026-12-14T11:00:00Z"}, "until": {"2026-12-15T12:00:00Z"}, "cursor": {"old"}, "order": {"asc"}}
	for _, values := range []url.Values{nil, window} {
		q, err := url.ParseQuery(panelConfig{}.recentLinkRatesQuery(r.Resource, values))
		custom, _ := url.ParseQuery(panelConfig{LinkRateSamples: 150}.recentLinkRatesQuery(r.Resource, values))
		if custom.Get("limit") != "150" {
			t.Fatal(custom)
		}
		if err != nil || q.Get("limit") != "25" || q.Get("order") != "desc" || q.Get("resource") != r.Resource || q.Has("cursor") || q.Get("from") != values.Get("from") || q.Get("until") != values.Get("until") {
			t.Fatalf("unexpected recent link query %v: %v", q, err)
		}
	}
	r.Rows[0] = r.Rows[1]
	r.Rows[0].To.ReceivedAt = r.AsOf.Add(time.Minute)
	summary := panelOverviewTrafficSummary(r)
	if !summary.IngressAt.Equal(r.Rows[0].To.ReceivedAt) || !summary.EgressAt.Equal(r.Rows[0].To.ReceivedAt) {
		t.Fatal("descending page did not select the newest qualified reading")
	}
}

func TestOverviewLinkQuery(t *testing.T) {
	const resource = "stl:lnk_11111111111111111111111111111111"
	for _, tc := range []struct {
		query             string
		selected, invalid bool
	}{
		{"", false, false},
		{"link=", false, false},
		{"link=fixture-node/" + resource, true, false},
		{"link=fixture-node/" + resource + "&link=", false, true},
		{"link=fixture-node/stl:bad", false, true},
		{"link=fixture-node/backhaul:x", false, true},
		{"link=/" + resource, false, true},
	} {
		node, key, selected, err := overviewLinkQuery(httptest.NewRequest("GET", "/overview?"+tc.query, nil))
		if selected != tc.selected || (err != nil) != tc.invalid || selected && (node != "fixture-node" || key != resource) {
			t.Fatalf("%s: %s %s %v %v", tc.query, node, key, selected, err)
		}
	}
}

func TestOverviewTimeQuery(t *testing.T) {
	q := url.Values{"from": {"2026-12-14T11:00"}, "until": {"2026-12-14T15:00:00+02:00"}}
	values, from, until, err := overviewTimeQuery(httptest.NewRequest("GET", "/overview?"+q.Encode(), nil))
	if err != nil || values.Get("from") != "2026-12-14T11:00:00Z" || values.Get("until") != "2026-12-14T13:00:00Z" || from != "2026-12-14T11:00:00" || until != "2026-12-14T13:00:00" {
		t.Fatal(values, from, until, err)
	}
	for _, query := range []string{"from=invalid", "from=2026-12-14T11:00&until=2026-12-14T10:00", "from=&from="} {
		if _, _, _, err = overviewTimeQuery(httptest.NewRequest("GET", "/overview?"+query, nil)); err == nil {
			t.Fatal("invalid time accepted", query)
		}
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		v.Ops.MonitoringFrom, v.Ops.MonitoringUntil = from, until
		tpl, e := newPanelTemplate()
		if e != nil {
			t.Fatal(e)
		}
		var b bytes.Buffer
		if e = tpl.ExecuteTemplate(&b, "panel.html", v); e != nil {
			t.Fatal(e)
		}
		for _, want := range []string{"data-monitoring-page-coverage", `name="from"`, `name="until"`, "from=2026-12-14T11%3A00%3A00Z", "until=2026-12-14T13%3A00%3A00Z"} {
			if !strings.Contains(b.String(), want) {
				t.Fatalf("%s missing %s", lang, want)
			}
		}
	}
}
