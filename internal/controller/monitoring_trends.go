package controller

import (
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
)

// Per-node values are fractions. A missing gauge must not dilute a mean.
type resourceMinute struct {
	at     [3]time.Time
	values [3]*float64
}
type FleetMetric struct {
	Label  string
	Mean   *float64
	Count  int
	Points []FleetMetricPoint
}
type FleetMetricPoint struct {
	Minute int64
	Mean   float64
	Count  int
}

func gaugeFraction(g evidence.CapacityUsage) *float64 {
	if g.State != "observed" {
		return nil
	}
	return g.UsedFraction
}

// Only the exact root mount is comparable here. Keep all other paths in row details.
func (c CapacityObservation) RootUsage() *float64 {
	var root *float64
	found := false
	for i, path := range c.Filesystems {
		if path != "/" {
			continue
		}
		if found || i >= len(c.Capacity.Filesystems) {
			return nil
		}
		root = gaugeFraction(c.Capacity.Filesystems[i].Used)
		found = true
	}
	return root
}

func (p FleetMetricPoint) Time() time.Time { return time.Unix(p.Minute*60, 0).UTC() }

// Keep each metric's last valid observation independently.
type fleetTrend map[int64]resourceMinute

func (trend fleetTrend) add(now, at time.Time, metric int, value *float64) {
	k := at.Unix() / 60
	if value == nil || k < now.Unix()/60-59 || at.After(now) {
		return
	}
	m := trend[k]
	if !at.After(m.at[metric]) {
		return
	}
	m.at[metric], m.values[metric] = at, value
	trend[k] = m
}
func (trend fleetTrend) gauges(now time.Time, c CapacityObservation) {
	trend.add(now, c.ReceivedAt, 1, gaugeFraction(c.Capacity.MemoryUnavailable))
	trend.add(now, c.ReceivedAt, 2, c.RootUsage())
}

func (r *NodeIntervalRates) collectTrend(src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], a evidence.NodeResourceHistory) {
	for _, v := range a.CPU.Intervals {
		if v.Exclusion != "" || v.Reading == nil || v.Reading.State != "estimated" || v.WallClockRegressed {
			continue
		}
		from, _ := src.Reference(v.From)
		to, _ := src.Reference(v.To)
		if to.ReceivedAt.After(from.ReceivedAt) {
			r.trend.add(r.At, to.ReceivedAt, 0, v.Reading.ExecutionFraction)
		}
	}
}

func (f MonitoringFleetPage) Metrics() [3]FleetMetric {
	out := [3]FleetMetric{{Label: "fleet_cpu_mean"}, {Label: "fleet_ram_mean"}, {Label: "fleet_disk_mean"}}
	var sums [3]float64
	var minutes [60][3]FleetMetricPoint
	start := f.Nodes.AsOf.Unix()/60 - 59
	for _, node := range f.Nodes.Items {
		if node.Revoked || !node.Enrolled {
			continue
		}
		var current [3]*float64
		if rate := f.NodeRates[node.Node]; rate != nil {
			current[0] = rate.CPU
		}
		for k, row := range f.trends[node.Node] {
			if k < start || k >= start+60 {
				continue
			}
			for i, v := range row.values {
				if v == nil {
					continue
				}
				pt := &minutes[k-start][i]
				pt.Minute = k
				pt.Mean += *v
				pt.Count++
			}
		}
		if r := f.Resources[node.Node]; r != nil && r.Capacity != nil && r.Fresh() && !r.ObservedAt.IsZero() {
			current[1] = gaugeFraction(r.Capacity.Capacity.MemoryUnavailable)
			current[2] = r.Capacity.RootUsage()
		}
		for i, v := range current {
			if v != nil {
				sums[i] += *v
				out[i].Count++
			}
		}
	}
	for i := range out {
		m := &out[i]
		if m.Count > 0 {
			mean := sums[i] / float64(m.Count)
			m.Mean = &mean
		}
		for _, row := range minutes {
			pt := row[i]
			if pt.Count > 0 {
				pt.Mean /= float64(pt.Count)
				m.Points = append(m.Points, pt)
			}
		}
	}
	return out
}
