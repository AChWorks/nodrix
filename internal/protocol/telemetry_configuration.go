package protocol

import (
	"encoding/json"
	"errors"
	"time"
)

// TelemetryConfiguration selects only typed optional collection settings.
// Local file declarations (filesystem paths, probe targets and settings)
// remain in the Agent configuration and never enter a remote request.
// BaseSHA256 binds that private input without disclosing it.
type TelemetryConfiguration struct {
	Node       string             `json:"node"`
	Epoch      string             `json:"epoch"`
	BaseSHA256 string             `json:"base_sha256"`
	Override   *TelemetryOverride `json:"override,omitempty"`
}

type TelemetryOverride struct {
	Enabled         bool   `json:"enabled"`
	SampleDelay     string `json:"sample_delay,omitempty"`
	SampleTimeout   string `json:"sample_timeout,omitempty"`
	BufferBytes     int64  `json:"buffer_bytes,omitempty"`
	NodeResources   *bool  `json:"node_resources,omitempty"`
	STLLinks        *bool  `json:"stl_links,omitempty"`
	BackhaulRuntime *bool  `json:"backhaul_runtime,omitempty"`
	FRPRuntime      *bool  `json:"frp_runtime,omitempty"`
	RouteSelection  *bool  `json:"route_selection,omitempty"`
	// nil inherits; empty explicitly disables capability acquisition.
	CapabilityInterval *string `json:"capability_interval,omitempty"`
}

func (o TelemetryOverride) Validate() error {
	positive := func(s string) bool { d, e := time.ParseDuration(s); return e == nil && d > 0 }
	if o.Enabled || o.SampleDelay != "" || o.SampleTimeout != "" || o.BufferBytes != 0 {
		if !positive(o.SampleDelay) || !positive(o.SampleTimeout) || o.BufferBytes <= 0 {
			return errors.New("positive collection delay, timeout and buffer budget required")
		}
	}
	if o.SampleDelay == "" && (o.NodeResources != nil || o.STLLinks != nil || o.BackhaulRuntime != nil || o.FRPRuntime != nil || o.RouteSelection != nil || o.CapabilityInterval != nil) {
		return errors.New("retained source settings require complete common settings")
	}
	if o.CapabilityInterval != nil && *o.CapabilityInterval != "" && !positive(*o.CapabilityInterval) {
		return errors.New("positive capability discovery interval required")
	}
	return nil
}
func (c TelemetryConfiguration) Validate() error {
	if !ValidID(c.Node) || !ValidID(c.Epoch) || !ValidDigest(c.BaseSHA256) {
		return errors.New("exact local telemetry configuration identity required")
	}
	if c.Override != nil {
		return c.Override.Validate()
	}
	return nil
}
func (c TelemetryConfiguration) Fingerprint() string {
	raw, _ := json.Marshal(c)
	return Digest(raw)
}
func (c TelemetryConfiguration) Clone() TelemetryConfiguration {
	// Clone the bounded typed selection, not private local configuration.
	raw, _ := json.Marshal(c)
	var out TelemetryConfiguration
	_ = json.Unmarshal(raw, &out)
	return out
}

type TelemetryConfigurationChange struct {
	Previous TelemetryConfiguration `json:"previous"`
	Desired  TelemetryConfiguration `json:"desired"`
}

func (c TelemetryConfigurationChange) Validate() error {
	if c.Previous.Validate() != nil || c.Desired.Validate() != nil ||
		c.Previous.Node != c.Desired.Node || c.Previous.Epoch != c.Desired.Epoch ||
		c.Previous.BaseSHA256 != c.Desired.BaseSHA256 {
		return errors.New("select telemetry changes for the same reviewed local configuration")
	}
	return nil
}
