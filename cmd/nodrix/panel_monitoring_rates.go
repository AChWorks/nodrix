package main

import (
	"fmt"
	"math"
	"net/url"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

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
	if samePage && v.Ops.MonitoringHistoryCursor != "" {
		q.Set("history_cursor", v.Ops.MonitoringHistoryCursor)
	}
	if anchor != "" {
		q.Set("anchor", anchor)
	}
	return base + "?" + q.Encode() + "#monitoring-rates"
}

func panelMonitoringBitrate(v *float64) string {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || *v < 0 {
		return "—"
	}
	value := *v * 8
	units := []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"}
	unit := 0
	for value >= 1000 && unit < len(units)-1 {
		value /= 1000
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
