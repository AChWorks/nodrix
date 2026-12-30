package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// Configured sampled policies share the loaded Controller generation.
// Interval and pause are scheduling choices, not the immutable rule.
type probeHealthScheduleConfig struct {
	Policy   controller.ProbeHealthPolicy `json:"policy"`
	Interval time.Duration                `json:"-"`
	Paused   bool                         `json:"paused,omitempty"`
}

type probeHealthScheduleWire struct {
	Policy   controller.ProbeHealthPolicy `json:"policy"`
	Interval string                       `json:"interval"`
	Paused   bool                         `json:"paused,omitempty"`
}

func parseProbeHealthPolicies(raw json.RawMessage) ([]probeHealthScheduleConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var configs []probeHealthScheduleWire
	if err := decodeConfig(bytes.NewReader(raw), &configs); err != nil {
		return nil, errors.New("invalid probe_health_policies section")
	}
	out := make([]probeHealthScheduleConfig, 0, len(configs))
	seen := map[string]bool{}
	for _, c := range configs {
		interval, err := time.ParseDuration(c.Interval)
		if err != nil || interval <= 0 {
			return nil, errors.New("positive sampled health policy interval required")
		}
		if err = c.Policy.Validate(); err != nil {
			return nil, err
		}
		if seen[c.Policy.ID] {
			return nil, errors.New("duplicate configured sampled health policy ID")
		}
		seen[c.Policy.ID] = true
		out = append(out, probeHealthScheduleConfig{Policy: c.Policy, Interval: interval, Paused: c.Paused})
	}
	return out, nil
}
