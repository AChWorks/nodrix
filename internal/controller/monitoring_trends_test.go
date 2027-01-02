package controller

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFleetTrendIndependentGauges(t *testing.T) {
	now := time.Unix(6030, 0).UTC()
	g := func(f float64) evidence.CapacityUsage {
		return evidence.CapacityUsage{State: "observed", UsedFraction: &f}
	}
	r := fleetTrend{}
	c := CapacityObservation{ReceivedAt: now.Add(-time.Second), Filesystems: []string{"/data", "/"}, Capacity: evidence.NodeCapacitySnapshot{MemoryUnavailable: g(.1), Filesystems: []evidence.NodeFilesystemUsage{{Used: g(.99)}, {Used: g(0)}}}}
	r.gauges(now, c)
	c.ReceivedAt = now
	c.Capacity.MemoryUnavailable = g(.2)
	c.Filesystems = nil
	r.gauges(now, c)
	v := r[100].values
	if v[0] != nil || *v[1] != .2 || *v[2] != 0 {
		t.Fatal("gauge lost or fabricated CPU")
	}
	c.ReceivedAt = now.Add(-time.Hour)
	r.gauges(now, c)
	c.ReceivedAt = now.Add(time.Minute)
	r.gauges(now, c)
	if len(r) != 1 {
		t.Fatal("receipt outside window")
	}
	c.Filesystems = []string{"/", "/"}
	if c.RootUsage() != nil {
		t.Fatal("ambiguous root")
	}
}

func TestFleetTrendSelectionAndSwap(t *testing.T) {
	now := time.Unix(6030, 0).UTC()
	f := MonitoringFleetPage{trends: map[string]fleetTrend{}, NodeRates: map[string]*NodeIntervalRates{}}
	f.Nodes.AsOf = now
	f.Nodes.Items = []protocol.NodeInventory{
		{Node: "a", Enrolled: true},
		{Node: "b", Enrolled: true},
		{Node: "inactive"},
		{Node: "revoked", Enrolled: true, Revoked: true},
	}
	for node, fraction := range map[string]float64{"a": 0, "b": .5, "inactive": .9, "revoked": .9, "elsewhere": .9} {
		f.NodeRates[node] = &NodeIntervalRates{CPU: &fraction}
		trend := fleetTrend{}
		c := CapacityObservation{ReceivedAt: now.Add(-2 * time.Minute), Capacity: evidence.NodeCapacitySnapshot{SwapUsed: evidence.CapacityUsage{State: "observed", UsedFraction: &fraction}}}
		trend.gauges(now, c)
		c.ReceivedAt = now
		c.Capacity.SwapUsed.State = "missing"
		trend.gauges(now, c)
		f.trends[node] = trend
	}
	all := f.Metrics()
	if len(all) != 4 || all[0].Count != 2 || all[0].Mean == nil || *all[0].Mean != .25 || all[3].Mean != nil || len(all[3].Points) != 1 || all[3].Points[0].Count != 2 || all[3].Points[0].Mean != .25 {
		t.Fatalf("scope, current value or missing minute lost: %+v", all)
	}
	a := f.MetricsFor("a")
	if len(a) != 4 || a[0].Count != 1 || a[0].Mean == nil || *a[0].Mean != 0 || a[3].Label != "fleet_swap_mean" || len(a[3].Points) != 1 || a[3].Points[0].Count != 1 || a[3].Points[0].Mean != 0 || a[3].Points[0].Minute != 98 {
		t.Fatalf("measured zero lost: %+v", a)
	}
	for _, id := range []string{"inactive", "revoked", "elsewhere", "nonexistent"} {
		if got := f.MetricsFor(id); len(got) != 3 || got[0].Mean != nil || got[0].Count != 0 {
			t.Fatalf("%s: unexpected fallback to aggregate or unreported swap", id)
		}
	}
}
