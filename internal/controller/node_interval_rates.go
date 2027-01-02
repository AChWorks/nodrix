package controller

import (
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
)

// Keep only the last complete interface reading per node and receipt minute.
// These are local interface counters, never proof of tunnel delivery.
type NodeIntervalRates struct {
	// Expose only the latest eligible interface interval on Monitoring.
	// Keep individual estimates even if other interfaces prevent a total.
	Interfaces  []evidence.NodeInterfaceRates `json:"-"`
	From, Until time.Time                     `json:"-"`

	trend         fleetTrend
	window        time.Duration
	At            time.Time
	CPU, Down, Up *float64
	History       map[int64]OverviewMinute
}
type OverviewMinute struct {
	At       time.Time
	Down, Up float64
}

func sumInterfaces(rows []evidence.NodeInterfaceRates) (float64, float64, bool) {
	var rx, tx float64
	found := false
	for _, r := range rows {
		if r.Name == "lo" {
			continue
		}
		a, b := r.Ingress.Bytes, r.Egress.Bytes
		if a.State != "estimated" || b.State != "estimated" || a.PerSecond == nil || b.PerSecond == nil {
			return 0, 0, false
		}
		rx += *a.PerSecond
		tx += *b.PerSecond
		found = true
	}
	return rx, tx, found
}
func (r *NodeIntervalRates) collect(src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], head int, intervals []evidence.NodeCounterInterval[[]evidence.NodeInterfaceRates]) {
	// Overview and Monitoring opt into a minute series. Inventory needs the head only.
	window := r.window
	if window == 0 {
		window = 24 * time.Hour
	}
	for _, v := range intervals {
		if (r.History == nil && v.To != head) || v.Exclusion != "" || v.Reading == nil || v.WallClockRegressed {
			continue
		}
		from, _ := src.Reference(v.From)
		to, _ := src.Reference(v.To)
		if from.ReceivedAt.Before(r.At.Add(-window)) || to.ReceivedAt.After(r.At) || !to.ReceivedAt.After(from.ReceivedAt) {
			continue
		}
		if v.To == head && r.trend != nil {
			r.Interfaces = *v.Reading
			r.From, r.Until = from.ReceivedAt, to.ReceivedAt
		}
		down, up, ok := sumInterfaces(*v.Reading)
		if !ok {
			continue
		}
		if v.To == head {
			r.Down = &down
			r.Up = &up
		}
		if r.History == nil {
			continue
		}
		k := to.ReceivedAt.Unix() / 60
		if to.ReceivedAt.After(r.History[k].At) {
			r.History[k] = OverviewMinute{to.ReceivedAt, down, up}
		}
	}
}
