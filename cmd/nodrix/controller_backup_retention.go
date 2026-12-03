package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

// No automatic deletion without an explicit valid private policy. Like
// other optional workers, configuration errors do not block readiness.
func parseBackupRetention(raw json.RawMessage) ([]controller.BackupRetentionPolicy, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var configs []struct {
		Paused        bool      `json:"paused,omitempty"`
		ID            string    `json:"id"`
		Catalog       string    `json:"catalog"`
		SweepInterval duration  `json:"sweep_interval"`
		Timeout       duration  `json:"timeout,omitempty"`
		MaxAge        *duration `json:"max_age,omitempty"`
		MaxArtifacts  *int      `json:"max_artifacts,omitempty"`
	}
	if err := decodeConfig(bytes.NewReader(raw), &configs); err != nil {
		return nil, errors.New("invalid backup_retention section")
	}
	out := make([]controller.BackupRetentionPolicy, 0, len(configs))
	ids := make(map[string]bool, len(configs))
	for _, c := range configs {
		p := controller.BackupRetentionPolicy{Paused: c.Paused, ID: c.ID, Catalog: c.Catalog, SweepInterval: time.Duration(c.SweepInterval), Timeout: time.Duration(c.Timeout), MaxArtifacts: c.MaxArtifacts}
		if c.MaxAge != nil {
			age := time.Duration(*c.MaxAge)
			p.MaxAge = &age
		}
		if err := p.Validate(); err != nil {
			return nil, err
		}
		if ids[p.ID] {
			return nil, errors.New("backup retention IDs must identify distinct configured policies")
		}
		ids[p.ID] = true
		out = append(out, p)
	}
	return out, nil
}
