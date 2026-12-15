package main

import (
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the latest authenticated current-writer runtime report is
// eligible. The UI always labels it as historical contact evidence.
func panelTelemetryRuntime(n protocol.NodeInventory, at time.Time) *protocol.AgentRuntimeObservation {
	r := n.LastRuntime
	if r == nil || r.Telemetry == nil || r.Telemetry.Validate() != nil || !n.Enrolled || n.Revoked ||
		n.WriterGeneration != n.ControllerWriterGeneration || r.WriterGeneration != n.WriterGeneration ||
		n.LastSeen == nil || !r.ReceivedAt.Equal(*n.LastSeen) || r.ReceivedAt.IsZero() || at.IsZero() || r.ReceivedAt.After(at) {
		return nil
	}
	return r
}

type panelTelemetrySourceRow struct{ Label, State string }

func panelTelemetrySourceRows(s protocol.TelemetryRuntimeSources) []panelTelemetrySourceRow {
	return []panelTelemetrySourceRow{
		{"telemetry_source_node", s.NodeResources},
		{"telemetry_source_stl", s.STLLinks},
		{"telemetry_source_backhaul", s.BackhaulRuntime},
		{"telemetry_source_frp", s.FRPRuntime},
		{"telemetry_source_route", s.RouteSelection},
		{"telemetry_source_capabilities", s.EngineCapabilities},
		{"telemetry_source_probes", s.Reachability},
	}
}
