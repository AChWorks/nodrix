package protocol

import (
	"errors"
	"slices"
	"time"
)

// TelemetryRuntimeReport describes the loaded optional collection settings
// and process-local worker observations at an authenticated management poll.
// No file paths, probe identities/targets, credentials, arbitrary errors or
// sample payloads are included. It is not a data-plane health assertion.
type TelemetryRuntimeReport struct {
	Configuration  string                    `json:"configuration"`
	Settings       *TelemetryRuntimeSettings `json:"settings,omitempty"`
	Collector      string                    `json:"collector"`
	LastCollection string                    `json:"last_collection"`
	Delivery       string                    `json:"delivery"`
}

type TelemetryRuntimeSettings struct {
	SampleDelay        string                  `json:"sample_delay"`
	SampleTimeout      string                  `json:"sample_timeout"`
	BufferBytes        int64                   `json:"buffer_bytes"`
	CapabilityInterval string                  `json:"capability_interval,omitempty"`
	Sources            TelemetryRuntimeSources `json:"sources"`
}

// Each state describes the effective startup selection, not the presence
// of native resources, successful samples, or current scheduled definitions.
type TelemetryRuntimeSources struct {
	NodeResources      string `json:"node_resources"`
	STLLinks           string `json:"stl_links"`
	BackhaulRuntime    string `json:"backhaul_runtime"`
	FRPRuntime         string `json:"frp_runtime"`
	RouteSelection     string `json:"route_selection"`
	EngineCapabilities string `json:"engine_capabilities"`
	Reachability       string `json:"reachability"`
}

func (s TelemetryRuntimeSources) States() []string {
	return []string{s.NodeResources, s.STLLinks, s.BackhaulRuntime, s.FRPRuntime, s.RouteSelection, s.EngineCapabilities, s.Reachability}
}

func (r TelemetryRuntimeReport) Validate() error {
	invalid := errors.New("invalid optional telemetry runtime report")
	if !slices.Contains([]string{"none", "buffered", "budget_loss", "failed"}, r.LastCollection) {
		return invalid
	}
	switch r.Configuration {
	case "disabled", "invalid":
		if r.Settings != nil || r.Collector != "disabled" || r.Delivery != "disabled" || r.LastCollection != "none" {
			return invalid
		}
		return nil
	case "configured", "partial":
		if r.Settings == nil {
			return invalid
		}
	default:
		return invalid
	}
	if !slices.Contains([]string{"starting", "spool_unavailable", "collector_unavailable", "running", "stopped"}, r.Collector) ||
		!slices.Contains([]string{"not_started", "not_applicable", "waiting", "acknowledged", "retrying", "reconciliation_required", "stopped"}, r.Delivery) {
		return invalid
	}
	s := r.Settings
	positive := func(raw string) bool { d, e := time.ParseDuration(raw); return e == nil && d > 0 }
	if !positive(s.SampleDelay) || !positive(s.SampleTimeout) || s.BufferBytes <= 0 {
		return invalid
	}
	partial := false
	for _, v := range s.Sources.States() {
		if !slices.Contains([]string{"enabled", "disabled", "invalid", "partial"}, v) {
			return invalid
		}
		partial = partial || v == "invalid" || v == "partial"
	}
	if (r.Configuration == "partial") != partial {
		return invalid
	}
	if s.Sources.EngineCapabilities == "enabled" {
		if !positive(s.CapabilityInterval) {
			return invalid
		}
	} else if s.CapabilityInterval != "" {
		return invalid
	}
	return nil
}

func (r TelemetryRuntimeReport) Clone() TelemetryRuntimeReport {
	if r.Settings != nil {
		s := *r.Settings
		r.Settings = &s
	}
	return r
}
