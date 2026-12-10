package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestPanelPolicyDurationSyntax(t *testing.T) {
	for _, field := range []string{"interval", "timeout", "check_interval", "retry_interval", "age"} {
		t.Run(field, func(t *testing.T) {
			row := map[string]json.RawMessage{}
			err := setPolicyDuration(row, "value", field, "private-invalid-input", false)
			d := diagnostic.Describe(err)
			if d.Class != "validation" || d.Stage != "panel.settings.duration."+field || strings.Contains(d.String(), "private-invalid-input") || len(row) != 0 {
				t.Fatal("invalid duration did not yield a safe field diagnostic")
			}
			for _, lang := range []string{"en", "fa"} {
				want := panelText(lang, field) + ": " + panelText(lang, "guidance_policy_duration")
				if panelFailureGuidance(lang, "panel.settings/"+d.Stage, d.Class) != want {
					t.Fatal("localized correction guidance missing", lang, field)
				}
			}
			for _, value := range []string{"24h", "1h30m", "0", "-1s", "1.5s", "0.25ms"} {
				if err := setPolicyDuration(row, "value", field, value, false); err != nil {
					t.Fatal("native syntax rejected", value)
				}
				var native duration
				if err := json.Unmarshal(row["value"], &native); err != nil {
					t.Fatal("native decoder disagrees", value)
				}
			}
			if err := setPolicyDuration(row, "value", field, "", false); err == nil {
				t.Fatal("required duration accepted empty")
			}
			if err := setPolicyDuration(row, "value", field, "", true); err != nil || len(row) != 0 {
				t.Fatal("optional duration not removed")
			}
		})
	}
}
