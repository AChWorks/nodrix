package controller

import (
	"github.com/AChWorks/nodrix/internal/evidence"
	"time"
)

// Keep only the last complete interface reading per node and receipt minute.
// These are local interface counters, never proof of tunnel delivery.
type OverviewNodeRates struct {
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
func (r *OverviewNodeRates) collect(src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], head int, intervals []evidence.NodeCounterInterval[[]evidence.NodeInterfaceRates]) {
	r.History = make(map[int64]OverviewMinute)
	for _, v := range intervals {
		if v.Exclusion != "" || v.Reading == nil || v.WallClockRegressed {
			continue
		}
		from, _ := src.Reference(v.From)
		to, _ := src.Reference(v.To)
		if from.ReceivedAt.Before(r.At.Add(-24*time.Hour)) || to.ReceivedAt.After(r.At) || !to.ReceivedAt.After(from.ReceivedAt) {
			continue
		}
		down, up, ok := sumInterfaces(*v.Reading)
		if !ok {
			continue
		}
		if v.To == head {
			r.Down = &down
			r.Up = &up
		}
		k := to.ReceivedAt.Unix() / 60
		if to.ReceivedAt.After(r.History[k].At) {
			r.History[k] = OverviewMinute{to.ReceivedAt, down, up}
		}
	}
}

type OverviewTraffic struct {
	Down, Up *float64
	Count    int
	Points   []OverviewPoint
}
type OverviewPoint struct {
	Minute   int64
	Down, Up float64
	Count    int
}

// Receipt-minute sums use one reading per node. Coverage accompanies
// each point because gaps must not be filled with zero traffic.
func (o MonitoringOverview) Traffic() OverviewTraffic {
	var out OverviewTraffic
	sums := map[int64]OverviewPoint{}
	var down, up float64
	for _, r := range o.NodeRates {
		if r.Down != nil && r.Up != nil {
			out.Count++
			down += *r.Down
			up += *r.Up
		}
		for k, v := range r.History {
			p := sums[k]
			p.Minute = k
			p.Down += v.Down
			p.Up += v.Up
			p.Count++
			sums[k] = p
		}
	}
	if out.Count > 0 {
		out.Down = &down
		out.Up = &up
	}
	for k := o.AsOf.Unix()/60 - 1439; k <= o.AsOf.Unix()/60; k++ {
		if p, ok := sums[k]; ok {
			out.Points = append(out.Points, p)
		}
	}
	return out
}
