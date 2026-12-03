package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type pathScheduleConfig struct {
	ID                    string           `json:"id"`
	Interval              string           `json:"interval"`
	Paused                bool             `json:"paused,omitempty"`
	Run                   protocol.PathRun `json:"run"`
	MaxOfferedBytesPerRun *uint64          `json:"max_offered_bytes_per_run,omitempty"`
	TotalOfferedBytes     *uint64          `json:"total_offered_bytes,omitempty"`
}

func (c pathScheduleConfig) policy() (controller.PathSchedule, error) {
	interval, err := time.ParseDuration(c.Interval)
	if err != nil {
		return controller.PathSchedule{}, errors.New("positive path schedule interval required")
	}
	p := controller.PathSchedule{ID: c.ID, Interval: interval, Paused: c.Paused, Run: c.Run, MaxOfferedBytesPerRun: c.MaxOfferedBytesPerRun, TotalOfferedBytes: c.TotalOfferedBytes}
	return p, p.Validate()
}

func decodePathScheduleDefinitions(raw json.RawMessage) ([]pathScheduleConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var configs []pathScheduleConfig
	if err := decodeConfig(bytes.NewReader(raw), &configs); err != nil {
		return nil, errors.New("invalid path_schedules section")
	}
	return configs, nil
}

// Optional, explicitly configured heavy workloads share the Controller's
// existing loaded configuration/generation workers. An absent section
// starts no workload worker.
func parsePathSchedules(raw json.RawMessage) ([]controller.PathSchedule, error) {
	configs, err := decodePathScheduleDefinitions(raw)
	if err != nil {
		return nil, err
	}
	out := make([]controller.PathSchedule, 0, len(configs))
	seen := map[string]bool{}
	for _, c := range configs {
		p, err := c.policy()
		if err != nil {
			return nil, err
		}
		if seen[p.ID] {
			return nil, errors.New("duplicate configured path schedule ID")
		}
		seen[p.ID] = true
		out = append(out, p)
	}
	return out, nil
}
