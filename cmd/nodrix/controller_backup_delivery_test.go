package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestOptionalBackupDeliveryConfig(t *testing.T) {
	schedules := []controller.BackupSchedule{{ID: "nightly", Catalog: "/private/backup", Interval: time.Hour}}
	valid := `{"id":"telegram-v1","schedule_id":"nightly","check_interval":"1m","retry_interval":"2m","timeout":"3m","telegram":{"bot_token":"123:fixture-secret","chat_id":"-100","message_thread_id":7}}`
	for _, tc := range []struct {
		name, raw string
		count     int
		invalid   bool
	}{
		{"omitted", "", 0, false}, {"null", "null", 0, false}, {"empty", "[]", 0, false},
		{"valid", "[" + valid + "]", 1, false},
		{"duplicate", "[" + valid + "," + valid + "]", 0, true},
		{"unknown schedule", "[" + strings.Replace(valid, "nightly", "unknown", 1) + "]", 0, true},
		{"invalid token", "[" + strings.Replace(valid, "123:fixture-secret", "", 1) + "]", 0, true},
		{"invalid retry", "[" + strings.Replace(valid, "2m", "-1m", 1) + "]", 0, true},
		{"invalid field", "[" + strings.Replace(valid, "bot_token", "private-fixture-secret", 1) + "]", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policies, err := parseBackupDeliveryPolicies(json.RawMessage(tc.raw), schedules)
			if (err != nil) != tc.invalid || len(policies) != tc.count {
				t.Fatal("parse outcome", err)
			}
			if err != nil && strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal("private config leaked")
			}
			if tc.count == 1 {
				p := policies[0]
				if p.Catalog != schedules[0].Catalog || p.CheckInterval != time.Minute || p.RetryInterval != 2*time.Minute ||
					p.Timeout != 3*time.Minute || p.Destination.MessageThreadID == nil || *p.Destination.MessageThreadID != 7 {
					t.Fatal("configuration changed")
				}
			}
		})
	}
}

func TestRecoveryBackupDeliveryRebinding(t *testing.T) {
	raw := []byte(`{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s","backup_schedules":[{"id":"old","catalog":"/source/private","interval":"1h"}],"backup_deliveries":[{"id":"source","schedule_id":"old","check_interval":"1m","telegram":{"bot_token":"1:source-secret","chat_id":"-1"}}]}`)
	binding := controllerRestoreBinding{DSN: "target", Listen: "127.0.0.1:0", Socket: "/target/socket"}
	proposed, err := prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil || bytes.Contains(proposed, []byte("source-secret")) {
		t.Fatal("archived delivery inherited", err)
	}
	c, err := decodeControllerRuntimeConfig(proposed)
	if err != nil || len(c.BackupDeliveries) != 0 {
		t.Fatal("default rebound delivery was not omitted", err)
	}
	binding.BackupSchedules = json.RawMessage(`[{"id":"new","catalog":"/target/private","interval":"1h"}]`)
	binding.BackupDeliveries = json.RawMessage(`[{"id":"target","schedule_id":"new","check_interval":"1m","telegram":{"bot_token":"2:target-secret","chat_id":"-2"}}]`)
	proposed, err = prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil || bytes.Contains(proposed, []byte("source-secret")) {
		t.Fatal("source delivery inherited", err)
	}
	c, err = decodeControllerRuntimeConfig(proposed)
	if err != nil {
		t.Fatal(err)
	}
	schedules, err := parseBackupSchedules(c.BackupSchedules)
	if err != nil {
		t.Fatal(err)
	}
	policies, err := parseBackupDeliveryPolicies(c.BackupDeliveries, schedules)
	if err != nil || len(policies) != 1 || policies[0].ID != "target" || policies[0].Destination.ChatID != "-2" || policies[0].Catalog != "/target/private" {
		t.Fatal("independent target selection lost", err)
	}
}
