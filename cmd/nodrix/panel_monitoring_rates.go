package main

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Overview and connection detail show the newest receipt page. Scope the
// window before limiting, leaving the public history default unchanged.
func (p panelConfig) recentLinkRatesQuery(resource string, window url.Values) string {
	n := p.LinkRateSamples
	if n == 0 {
		n = 25
	}
	q := url.Values{"resource": {resource}, "limit": {fmt.Sprint(n)}, "order": {"desc"}}
	monitoringTimeValues(q, window)
	return q.Encode()
}

func monitoringRateResource(resource string) bool {
	kind := protocol.TelemetryKind(resource)
	return kind == protocol.TelemetryNode || kind == protocol.TelemetrySTL
}

// Reuse receipt filters and history position when selecting another domain
// on the exact page. A link from a mixed resource page starts a new
// exact-resource browse; it cannot reuse an incompatible cursor.
func monitoringRateURL(v panelPage, resource, anchor string, samePage bool) string {
	base := "/monitoring"
	if v.Human {
		base = "/human/monitoring"
	}
	q := url.Values{"node": {v.Ops.Query.Node}, "resource": {resource}, "rates": {"1"}}
	for k, raw := range map[string]string{"from": v.Ops.MonitoringFrom, "until": v.Ops.MonitoringUntil} {
		if t, err := monitoringTime(raw); err == nil && !t.IsZero() {
			q.Set(k, t.Format(time.RFC3339Nano))
		}
	}
	// Streams and capacity are scoped to this node, independently of
	// which resource is selected for analysis.
	if v.Ops.MonitoringCapacityCursor != "" {
		q.Set("capacity_cursor", v.Ops.MonitoringCapacityCursor)
	}
	if v.Ops.MonitoringStreamCursor != "" {
		q.Set("streams_cursor", v.Ops.MonitoringStreamCursor)
	}
	if samePage && v.Ops.MonitoringHistoryCursor != "" {
		q.Set("history_cursor", v.Ops.MonitoringHistoryCursor)
	}
	if anchor != "" {
		q.Set("anchor", anchor)
	}
	return base + "?" + q.Encode() + "#monitoring-rates"
}

func panelCountTotal(counts []controller.OperationalCount) int64 {
	var total int64
	for _, c := range counts {
		total += c.Count
	}
	return total
}

func panelCountState(counts []controller.OperationalCount, state string) int64 {
	for _, c := range counts {
		if c.State == state {
			return c.Count
		}
	}
	return 0
}

type panelOverviewTraffic struct {
	Ingress, Egress                        *float64
	IngressAt, EgressAt                    time.Time
	IngressSamples, EgressSamples, Samples int
	Intervals                              int
}

// Each direction can have a different latest qualified interval. Do not
// substitute zero for a missing direction or combine separate boundaries.
func panelOverviewTrafficSummary(report *controller.MonitoringRates) panelOverviewTraffic {
	var out panelOverviewTraffic
	if report == nil {
		return out
	}
	out.Samples = len(report.Rows)
	for _, row := range report.Rows {
		if row.Link != nil && row.Link.From != nil {
			out.Intervals++
		}
	}
	series := panelMonitoringLinkSeries(report)
	out.IngressSamples, out.EgressSamples = len(series.Ingress), len(series.Egress)
	for _, point := range series.Ingress {
		if out.Ingress == nil || point.At.After(out.IngressAt) {
			out.Ingress, out.IngressAt = point.Rate, point.At
		}
	}
	for _, point := range series.Egress {
		if out.Egress == nil || point.At.After(out.EgressAt) {
			out.Egress, out.EgressAt = point.Rate, point.At
		}
	}
	return out
}

func panelMonitoringBitrate(v *float64) string {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return "—"
	}
	return panelBitrate(*v * 8)
}

func panelBitrate(value float64) string {
	units := []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"}
	unit := 0
	for value >= 1000 && unit < len(units)-1 {
		value /= 1000
		unit++
	}
	// Three significant digits round 999.5 to 1000. Carry to the next
	// SI unit before formatting so rates never read as 1e+03 kbit/s.
	if value >= 999.5 && value < 1000 && unit < len(units)-1 {
		value = 1
		unit++
	}
	return fmt.Sprintf("%.3g %s", value, units[unit])
}

// Use the existing gauge chart projection with nil points for excluded
// intervals. Keep receipt-axis presentation separate from derivation.
func panelMonitoringCPUSeries(report *controller.MonitoringRates) panelCapacityTrend {
	if report == nil {
		return panelCapacityTrend{}
	}
	var samples []panelPercentSample
	for _, row := range report.Rows {
		v := panelPercentSample{At: row.To.ReceivedAt}
		if row.CPU != nil && row.CPU.Reading != nil {
			v.Fraction = row.CPU.Reading.ExecutionFraction
		}
		samples = append(samples, v)
	}
	return panelPercentSeries("monitoring_rate_cpu", samples)
}

// Both directions share one rate axis. The retained interval projection
// provides the rate; receipt time merely locates each observation.
// Missing or invalid intervals are omitted, including across clock
// discontinuities. A measured zero remains a real point.
type panelLinkRatePoint struct {
	X, Y float64
	Rate *float64
	At   time.Time
}
type panelLinkRateTrend struct {
	From, Until     time.Time
	Max             *float64
	Ingress, Egress []panelLinkRatePoint
}

func panelMonitoringLinkSeries(report *controller.MonitoringRates) panelLinkRateTrend {
	var out panelLinkRateTrend
	if report == nil || protocol.TelemetryKind(report.Resource) != protocol.TelemetrySTL {
		return out
	}
	valid := func(v *float64) bool { return v != nil && !math.IsNaN(*v) && !math.IsInf(*v, 0) && *v >= 0 }
	max := 0.0
	for _, row := range report.Rows {
		at := row.To.ReceivedAt
		if at.IsZero() {
			continue
		}
		if out.From.IsZero() || at.Before(out.From) {
			out.From = at
		}
		if at.After(out.Until) {
			out.Until = at
		}
		if row.Link == nil || row.Link.From == nil || row.Link.Reading == nil {
			continue
		}
		for _, v := range []*float64{row.Link.Reading.Ingress.Bytes.PerSecond, row.Link.Reading.Egress.Bytes.PerSecond} {
			if valid(v) && *v > max {
				max = *v
			}
		}
	}
	for _, row := range report.Rows {
		at := row.To.ReceivedAt
		if at.IsZero() || row.Link == nil || row.Link.From == nil || row.Link.Reading == nil {
			continue
		}
		x := 204.0
		if out.Until.After(out.From) {
			x = 60 + 288*float64(at.Sub(out.From))/float64(out.Until.Sub(out.From))
		}
		for i, v := range []*float64{row.Link.Reading.Ingress.Bytes.PerSecond, row.Link.Reading.Egress.Bytes.PerSecond} {
			if !valid(v) {
				continue
			}
			y := 112.0
			if max > 0 {
				y -= 100 * (*v / max)
			}
			point := panelLinkRatePoint{X: x, Y: y, Rate: v, At: at}
			if i == 0 {
				out.Ingress = append(out.Ingress, point)
			} else {
				out.Egress = append(out.Egress, point)
			}
		}
	}
	if len(out.Ingress)+len(out.Egress) > 0 {
		out.Max = &max
	}
	return out
}

// Overview selects an exact STL history identity, not a catalog mutation
// or a requirement that the selected key remain on the preview page.
func overviewLinkQuery(r *http.Request) (node, resource string, selected bool, err error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", "", false, controller.ErrBrowseQuery
	}
	if !q.Has("link") || len(q["link"]) == 1 && q.Get("link") == "" {
		return "", "", false, nil
	}
	if len(q["link"]) != 1 {
		return "", "", false, controller.ErrBrowseQuery
	}
	node, resource, ok := strings.Cut(q.Get("link"), "/")
	if !ok || !protocol.ValidID(node) || protocol.TelemetryKind(resource) != protocol.TelemetrySTL {
		return "", "", false, controller.ErrBrowseQuery
	}
	return node, resource, true, nil
}

// Overview uses the same receipt-time interval semantics as exact
// Monitoring history. No interval is inferred when the fields are empty.
func overviewTimeQuery(r *http.Request) (url.Values, string, string, error) {
	raw, err := url.ParseQuery(r.URL.RawQuery)
	if err == nil {
		err = applyHistoryWindow(raw)
	}
	if err != nil {
		return nil, "", "", controller.ErrBrowseQuery
	}
	values := url.Values{}
	display := map[string]string{}
	var from, until time.Time
	for _, key := range []string{"from", "until"} {
		v, ok := raw[key]
		if !ok {
			continue
		}
		if len(v) != 1 {
			return nil, "", "", controller.ErrBrowseQuery
		}
		t, e := monitoringTime(v[0])
		if e != nil {
			return nil, "", "", controller.ErrBrowseQuery
		}
		if t.IsZero() {
			continue
		}
		values.Set(key, t.Format(time.RFC3339Nano))
		display[key] = t.Format("2006-01-02T15:04:05.999999999")
		if key == "from" {
			from = t
		} else {
			until = t
		}
	}
	if !from.IsZero() && !until.IsZero() && !from.Before(until) {
		return nil, "", "", controller.ErrBrowseQuery
	}
	return values, display["from"], display["until"], nil
}

func panelOverviewLinkChoices(v panelPage) []string {
	var out []string
	if v.Ops.MonitoringOverview != nil {
		for _, link := range v.Ops.MonitoringOverview.Links.Items {
			out = append(out, link.Node+"/"+link.Resource)
		}
	}
	if v.Ops.OverviewLink != "" {
		for _, id := range out {
			if id == v.Ops.OverviewLink {
				return out
			}
		}
		out = append(out, v.Ops.OverviewLink)
	}
	return out
}
