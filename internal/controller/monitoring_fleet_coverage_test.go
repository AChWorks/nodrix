package controller

import (
	"testing"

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
