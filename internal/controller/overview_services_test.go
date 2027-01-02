package controller

import (
	"slices"
	"testing"
)

func TestOverviewServiceExactBindings(t *testing.T) {
	selection := InspectSelection{Node: "edge", Resource: "frp:gate", Epoch: "epoch", WriterGeneration: "writer", Source: "central", OperationID: "record", Fence: 9}
	shared := selection
	shared.ID, shared.Lifecycle = "display", true
	old := selection
	old.Fence--
	other := selection
	other.OperationID = "other"
	a := OverviewServiceTunnel{"group", "one", "Shared"}
	b := OverviewServiceTunnel{"workflow", "one", "Shared"}
	index := overviewBindings{
		{Node: selection.Node, Resource: selection.Resource}: {
			{selection, a}, {shared, a}, {shared, b},
			{old, OverviewServiceTunnel{ID: "older"}}, {other, OverviewServiceTunnel{ID: "different"}},
		},
	}
	edge := ServiceEndpoint{ID: "edge", Address: "192.0.2.1", Protocol: "udp", Port: 53, Role: "ingress"}
	binding := ServiceBinding{ServiceBindingSelection: ServiceBindingSelection{Selection: selection}}
	s := ServiceSummary{ID: "dns", Detail: &ServiceSummaryDetail{Endpoints: []ServiceEndpoint{edge}, Bindings: []ServiceBinding{binding, binding}}}
	if row := index.service(s); len(row.Endpoints) != 0 || len(row.Tunnels) != 0 {
		t.Fatal("detail without an independent grant")
	}
	s.CanDetail = true
	if row := index.service(s); !slices.Equal(row.Endpoints, []ServiceEndpoint{edge}) || !slices.Equal(row.Tunnels, []OverviewServiceTunnel{a, b}) {
		t.Fatalf("endpoint or exact shared memberships lost: %#v", row)
	}
	s.Detail.Bindings = nil
	if row := index.service(s); len(row.Tunnels) != 0 {
		t.Fatal("inferred membership from the endpoint alone")
	}
}
