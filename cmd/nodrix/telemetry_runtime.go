package main

import (
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Report the exact effective loaded selection, using the same decoder
// that configures the existing worker. Never forward raw configuration,
// probe definitions/targets, local paths, or parser/driver error text.
func loadedTelemetryRuntime(tc *telemetryConfig, err error) protocol.TelemetryRuntimeReport {
	r := protocol.TelemetryRuntimeReport{Configuration: "disabled", Collector: "disabled", Delivery: "disabled", LastCollection: "none"}
	if err != nil {
		r.Configuration = "invalid"
		return r
	}
	if tc == nil {
		return r
	}
	state := func(enabled bool) string {
		if enabled {
			return "enabled"
		}
		return "disabled"
	}
	r.Configuration, r.Collector, r.Delivery = "configured", "starting", "not_started"
	s := &protocol.TelemetryRuntimeSettings{
		SampleDelay: time.Duration(tc.SampleDelay).String(), SampleTimeout: time.Duration(tc.SampleTimeout).String(), BufferBytes: tc.BufferBytes,
		Sources: protocol.TelemetryRuntimeSources{
			NodeResources: state(tc.NodeResources != nil), STLLinks: state(tc.STLLinks == nil || *tc.STLLinks),
			BackhaulRuntime: state(tc.BackhaulRuntime), FRPRuntime: state(tc.FRPRuntime), RouteSelection: state(tc.RouteSelection),
			EngineCapabilities: state(tc.EngineCapabilities != nil),
			// Omission still permits centrally managed scheduled definitions
			// when the common worker is enabled and the local catalog known.
			Reachability: state(tc.ReachabilityKnown),
		},
	}
	if tc.EngineCapabilities != nil {
		d, _ := tc.TelemetrySources.CapabilityInterval()
		s.CapabilityInterval = d.String()
	}
	for _, issue := range tc.SourceIssues {
		r.Configuration = "partial"
		switch issue.Source {
		case "node_resources":
			s.Sources.NodeResources = "invalid"
		case "stl_links":
			s.Sources.STLLinks = "invalid"
		case "backhaul_runtime":
			s.Sources.BackhaulRuntime = "invalid"
		case "frp_runtime":
			s.Sources.FRPRuntime = "invalid"
		case "route_selection":
			s.Sources.RouteSelection = "invalid"
		case "engine_capabilities":
			s.Sources.EngineCapabilities = "invalid"
			s.CapabilityInterval = ""
		case "reachability":
			if tc.ReachabilityKnown {
				s.Sources.Reachability = "partial"
			} else {
				s.Sources.Reachability = "invalid"
			}
		}
	}
	r.Settings = s
	return r
}
