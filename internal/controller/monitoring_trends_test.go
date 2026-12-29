package controller

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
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
