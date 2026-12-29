package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A diagnostic names the affected configured source without retaining
// undecoded field values. Configuration issues never masquerade as probe
// results, and the typed collector still validates its own inputs.
type telemetryConfigIssue struct {
	Source string
	Detail string
}

// Common settings are a shared prerequisite; optional sources own their
// own decode and validation boundary. Unknown envelope fields remain an
// error rather than silently accepting a misspelled common setting.
type telemetryConfigWire struct {
	Intervals          json.RawMessage `json:"source_intervals"`
	SampleDelay        duration        `json:"sample_delay"`
	SampleTimeout      duration        `json:"sample_timeout"`
	BufferBytes        int64           `json:"buffer_bytes"`
	Reachability       json.RawMessage `json:"reachability"`
	EngineCapabilities json.RawMessage `json:"engine_capabilities"`
	STLLinks           json.RawMessage `json:"stl_links"`
	BackhaulRuntime    json.RawMessage `json:"backhaul_runtime"`
	FRPRuntime         json.RawMessage `json:"frp_runtime"`
	RouteSelection     json.RawMessage `json:"route_selection"`
	NodeResources      json.RawMessage `json:"node_resources"`
}

func omittedJSON(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeTelemetrySource[T any](raw json.RawMessage, name string, issues *[]telemetryConfigIssue) (out T, valid bool) {
	if omittedJSON(raw) {
		return out, true
	}
	if err := decodeConfig(bytes.NewReader(raw), &out); err != nil {
		// An unknown key or parser error can contain arbitrary input.
		*issues = append(*issues, telemetryConfigIssue{name, "invalid source configuration shape or field"})
		var zero T
		return zero, false
	}
	return out, true
}

func probeConfigIdentity(raw json.RawMessage) string {
	var id struct {
		Spec struct {
			ID string `json:"id"`
		} `json:"spec"`
	}
	if json.Unmarshal(raw, &id) != nil || !protocol.ValidID(id.Spec.ID) {
		return ""
	}
	return id.Spec.ID
}

func decodeReachability(raw json.RawMessage, issues *[]telemetryConfigIssue) *agent.ReachabilitySelection {
	if omittedJSON(raw) {
		return nil
	}
	var wire struct {
		PingBinary  string            `json:"ping_binary"`
		Parallelism int               `json:"parallelism"`
		Probes      []json.RawMessage `json:"probes"`
	}
	if err := decodeConfig(bytes.NewReader(raw), &wire); err != nil {
		*issues = append(*issues, telemetryConfigIssue{"reachability", "invalid source configuration shape or field"})
		return nil
	}
	out := &agent.ReachabilitySelection{PingBinary: wire.PingBinary, Parallelism: wire.Parallelism}
	if err := out.ValidateSettings(); err != nil {
		*issues = append(*issues, telemetryConfigIssue{"reachability", err.Error()})
		return nil
	}
	// A malformed definition may still declare an ID. Do not silently
	// choose a valid-looking duplicate of that same identity.
	counts := make(map[string]int)
	ids := make([]string, len(wire.Probes))
	for i, raw := range wire.Probes {
		ids[i] = probeConfigIdentity(raw)
		if ids[i] != "" {
			if counts[ids[i]] == 0 {
				out.DeclaredIDs = append(out.DeclaredIDs, ids[i])
			}
			counts[ids[i]]++
		}
	}
	for i, raw := range wire.Probes {
		scope := fmt.Sprintf("reachability.probes[%d]", i)
		if id := ids[i]; id != "" {
			scope += " (" + id + ")"
			if counts[id] > 1 {
				*issues = append(*issues, telemetryConfigIssue{"reachability", scope + ".spec.id: duplicate probe identity"})
				continue
			}
		}
		var probe agent.ProbeSchedule
		if err := decodeConfig(bytes.NewReader(raw), &probe); err != nil {
			*issues = append(*issues, telemetryConfigIssue{"reachability", scope + ": invalid probe configuration shape or field"})
			continue
		}
		if err := probe.Validate(); err != nil {
			*issues = append(*issues, telemetryConfigIssue{"reachability", scope + "." + err.Error()})
			continue
		}
		out.Probes = append(out.Probes, probe)
	}
	return out
}

func decodeTelemetrySources(w telemetryConfigWire, tc *telemetryConfig) {
	periods, validPeriods := decodeTelemetrySource[map[string]json.RawMessage](w.Intervals, "source_intervals", &tc.SourceIssues)
	if validPeriods && len(periods) > 0 {
		tc.Intervals = make(agent.SourceIntervals)
		for name, value := range periods {
			var v duration
			if json.Unmarshal(value, &v) != nil || !agent.ValidSourcePeriod(name, time.Duration(v)) {
				tc.SourceIssues = append(tc.SourceIssues, telemetryConfigIssue{"source_intervals", "unknown source or non-positive interval; using sample_delay for that source"})
				continue
			}
			tc.Intervals[name] = time.Duration(v)
		}
	}
	tc.Reachability = decodeReachability(w.Reachability, &tc.SourceIssues)
	tc.ReachabilityKnown = omittedJSON(w.Reachability) || tc.Reachability != nil
	tc.EngineCapabilities, _ = decodeTelemetrySource[*agent.EngineCapabilitySelection](w.EngineCapabilities, "engine_capabilities", &tc.SourceIssues)
	if _, err := tc.TelemetrySources.CapabilityInterval(); err != nil {
		tc.SourceIssues = append(tc.SourceIssues, telemetryConfigIssue{"engine_capabilities", err.Error()})
		tc.EngineCapabilities = nil
	}
	var valid bool
	tc.STLLinks, valid = decodeTelemetrySource[*bool](w.STLLinks, "stl_links", &tc.SourceIssues)
	if !valid {
		// Omitted STL selection defaults to enabled. An explicit invalid
		// selection is not omission or a request to enable sampling.
		disabled := false
		tc.STLLinks = &disabled
	}
	tc.BackhaulRuntime, _ = decodeTelemetrySource[bool](w.BackhaulRuntime, "backhaul_runtime", &tc.SourceIssues)
	tc.FRPRuntime, _ = decodeTelemetrySource[bool](w.FRPRuntime, "frp_runtime", &tc.SourceIssues)
	tc.RouteSelection, _ = decodeTelemetrySource[bool](w.RouteSelection, "route_selection", &tc.SourceIssues)
	tc.NodeResources, _ = decodeTelemetrySource[*agent.NodeResourceSelection](w.NodeResources, "node_resources", &tc.SourceIssues)
}
