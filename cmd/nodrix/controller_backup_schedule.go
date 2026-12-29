package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// The optional section is separate from readiness, like telemetry
// retention. Do not expose raw decoder errors (which may quote secrets).
func parseBackupSchedules(raw json.RawMessage) ([]controller.BackupSchedule, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var configs []struct {
		AtUTC        string                      `json:"at_utc,omitempty"`
		Weekday      *time.Weekday               `json:"weekday,omitempty"`
		Name         string                      `json:"name,omitempty"`
		Paused       bool                        `json:"paused,omitempty"`
		ID           string                      `json:"id"`
		Catalog      string                      `json:"catalog"`
		Interval     duration                    `json:"interval"`
		Timeout      duration                    `json:"timeout,omitempty"`
		HistoryScope recovery.BackupHistoryScope `json:"history_scope,omitempty"`
		Native       struct {
			Executable  string `json:"executable,omitempty"`
			Service     string `json:"service,omitempty"`
			ServiceFile string `json:"service_file,omitempty"`
		} `json:"native,omitempty"`
		References []recovery.ExternalReference `json:"references,omitempty"`
	}
	if err := decodeConfig(bytes.NewReader(raw), &configs); err != nil {
		return nil, errors.New("invalid backup_schedules section")
	}
	out := make([]controller.BackupSchedule, 0, len(configs))
	ids := make(map[string]bool, len(configs))
	for _, c := range configs {
		p := controller.BackupSchedule{Name: c.Name, AtUTC: c.AtUTC, Weekday: c.Weekday, Paused: c.Paused, ID: c.ID, Catalog: c.Catalog, Interval: time.Duration(c.Interval), Timeout: time.Duration(c.Timeout), HistoryScope: c.HistoryScope,
			Native: controller.NativeDumpProfile{Executable: c.Native.Executable, Service: c.Native.Service, ServiceFile: c.Native.ServiceFile}, References: c.References}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if ids[p.ID] {
			return nil, errors.New("backup schedule IDs must identify distinct configured schedules")
		}
		ids[p.ID] = true
		out = append(out, p)
	}
	return out, nil
}
