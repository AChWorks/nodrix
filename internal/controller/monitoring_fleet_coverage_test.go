package controller

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitoringFleetCoverage(t *testing.T) {
	nodes := []protocol.NodeInventory{
		{Node: "recent"}, {Node: "stale-source"}, {Node: "stale-receipt"},
		{Node: "missing"}, {Node: "partial"}, {Node: "unknown"}, {Node: "restricted"},
	}
	sample := func(selection, source, receipt string) *NodeFleetResources {
		return &NodeFleetResources{NodeFleetObservation: NodeFleetObservation{
			Selection: RetainedSelection{State: selection},
			Source:    &evidence.SourceFreshness{State: source},
			Receipt:   &evidence.ReceiptFreshness{State: receipt},
		}}
	}
	resources := map[string]*NodeFleetResources{
		"recent":        sample("unique_retained", "recent", "recent"),
		"stale-source":  sample("unique_retained", "stale", "recent"),
		"stale-receipt": sample("unique_retained", "recent", "stale"),
		"missing":       {NodeFleetObservation: NodeFleetObservation{Selection: RetainedSelection{State: "unobserved"}}},
		"partial":       sample("partial_retained", "recent", "recent"),
		"unknown":       sample("unique_retained", "unknown", "recent"),
		"foreign":       sample("unique_retained", "recent", "recent"),
	}
	got := monitoringFleetCoverage(nodes, resources)
	want := (MonitoringFleetCoverage{Total: 7, Recent: 1, Stale: 2, Unqualified: 3, OutsideScope: 1})
	if got != want {
		t.Fatalf("coverage = %+v, want %+v", got, want)
	}
	if empty := monitoringFleetCoverage(nil, nil); empty != (MonitoringFleetCoverage{}) {
		t.Fatalf("empty page: %+v", empty)
	}
}

func TestMonitoringFleetSummary(t *testing.T) {
	at := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	sample := func(used, total uint64) *NodeFleetResources {
		r := &NodeFleetResources{NodeFleetObservation: NodeFleetObservation{
			Selection: RetainedSelection{State: "unique_retained"},
			Source:    &evidence.SourceFreshness{State: "recent"}, Receipt: &evidence.ReceiptFreshness{State: "recent"},
		}, CapacityAllowed: true, ObservedAt: at, Capacity: &CapacityObservation{}}
		r.Capacity.Capacity.MemoryUnavailable = evidence.CapacityUsage{State: "observed", UsedBytes: &used, TotalBytes: &total}
		return r
	}
	var s MonitoringFleetSummary
	stale := sample(30, 30)
	stale.Receipt.State = "stale"
	s.include([]protocol.NodeInventory{{Node: "missing"}, {Node: "revoked", Revoked: true}, {Node: "stale"}, {Node: "restricted"}},
		map[string]*NodeFleetResources{"missing": {}, "revoked": sample(11, 11), "foreign": sample(25, 25), "stale": stale}, false)
	if s.MemoryFraction() != nil || s.Total != 3 || s.Stale != 1 || s.OutsideScope != 1 || s.Unqualified != 1 || len(s.Preview) != 0 {
		t.Fatal(s)
	}
	s.include([]protocol.NodeInventory{{Node: "zero"}}, map[string]*NodeFleetResources{"zero": sample(0, 100)}, false)
	if s.MemoryFraction() == nil || *s.MemoryFraction() != 0 || s.MemoryNodes != 1 {
		t.Fatal(s)
	}
	r := sample(100, 300)
	r.ObservedAt = at.Add(time.Second)
	s.include([]protocol.NodeInventory{{Node: "full"}, {Node: "no-gauge"}}, map[string]*NodeFleetResources{"full": r, "no-gauge": sample(0, 0)}, false)
	if *s.MemoryFraction() != 0.25 || s.MemoryNodes != 2 || s.Recent != 3 || s.Total != 6 || s.OldestMemory != at || s.LatestMemory != r.ObservedAt {
		t.Fatal(s)
	}
}
