package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestOptionalBackupRetentionConfig(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		count     int
		invalid   bool
	}{
		{"absent", "", 0, false},
		{"null", "null", 0, false},
		{"empty", "[]", 0, false},
		{"valid", `[{"id":"age","catalog":"/fixture/age","sweep_interval":"5m","max_age":"0s"},{"id":"count","catalog":"/fixture/count","sweep_interval":"1h","timeout":"10m","max_artifacts":0},{"id":"combined","catalog":"/fixture/both","sweep_interval":"15m","max_age":"720h","max_artifacts":8}]`, 3, false},
		{"missing_selection", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h"}]`, 0, true},
		{"negative_age", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","max_age":"-1s"}]`, 0, true},
		{"negative_count", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","max_artifacts":-1}]`, 0, true},
		{"zero_interval", `[{"id":"a","catalog":"/fixture","sweep_interval":"0s","max_artifacts":1}]`, 0, true},
		{"negative_timeout", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","timeout":"-1s","max_artifacts":1}]`, 0, true},
		{"unknown", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","max_artifacts":1,"typo":"private-sentinel"}]`, 0, true},
		{"bad_duration", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","max_age":"private-sentinel"}]`, 0, true},
		{"duplicate", `[{"id":"a","catalog":"/fixture","sweep_interval":"1h","max_artifacts":1},{"id":"a","catalog":"/fixture/b","sweep_interval":"2h","max_artifacts":2}]`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s"}`
			if tc.raw != "" {
				raw = strings.TrimSuffix(raw, "}") + `,"backup_retention":` + tc.raw + "}"
			}
			cfg, err := decodeControllerRuntimeConfig([]byte(raw))
			if err != nil {
				t.Fatal("optional policy prevented config load", err)
			}
			policies, err := parseBackupRetention(cfg.BackupRetention)
			if (err != nil) != tc.invalid || len(policies) != tc.count {
				t.Fatal(len(policies), err)
			}
			if err != nil && strings.Contains(err.Error(), "private-sentinel") {
				t.Fatal("private input disclosed")
			}
			if tc.name == "valid" {
				a, b, c := policies[0], policies[1], policies[2]
				if a.MaxAge == nil || *a.MaxAge != 0 || a.MaxArtifacts != nil ||
					b.MaxArtifacts == nil || *b.MaxArtifacts != 0 || b.MaxAge != nil || b.Timeout != 10*time.Minute ||
					c.MaxAge == nil || *c.MaxAge != 720*time.Hour || c.MaxArtifacts == nil || *c.MaxArtifacts != 8 {
					t.Fatal("policy selection changed")
				}
			}
		})
	}
}

func TestRecoveryBackupRetentionRebinding(t *testing.T) {
	original := []byte(`{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s","backup_retention":[{"id":"source","catalog":"/source/private","sweep_interval":"1h","max_artifacts":0}]}`)
	raw := append([]byte(nil), original...)
	binding := controllerRestoreBinding{DSN: "target", Listen: "127.0.0.1:0", Socket: "/target/socket"}
	proposed, err := prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil || bytes.Contains(proposed, []byte("/source/")) || !bytes.Equal(raw, original) {
		t.Fatal("source deletion policy carried into replacement", err)
	}
	cfg, err := decodeControllerRuntimeConfig(proposed)
	if err != nil || len(cfg.BackupRetention) != 0 {
		t.Fatal("replacement inherited retention", err)
	}
	binding.BackupRetention = json.RawMessage(`[{"id":"target","catalog":"/target/backups","sweep_interval":"2h","max_age":"24h"}]`)
	proposed, err = prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = decodeControllerRuntimeConfig(proposed)
	if err != nil {
		t.Fatal(err)
	}
	policies, err := parseBackupRetention(cfg.BackupRetention)
	if err != nil || len(policies) != 1 || policies[0].Catalog != "/target/backups" || policies[0].MaxAge == nil || *policies[0].MaxAge != 24*time.Hour {
		t.Fatal("target policy changed", err)
	}
}
