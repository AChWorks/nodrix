package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func monitoringTelemetryFixture() protocol.TelemetryRuntimeReport {
	tc, err := parseTelemetry(json.RawMessage(`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"node_resources":{},"stl_links":false,"engine_capabilities":{"interval":"10m"}}`))
	r := loadedTelemetryRuntime(tc, err)
	r.Collector, r.Delivery, r.LastCollection = "running", "acknowledged", "buffered"
	return r
}

func TestLoadedTelemetryRuntime(t *testing.T) {
	for _, f := range []struct{ raw, config, stl, node, probes string }{
		{"", "disabled", "", "", ""},
		{"null", "disabled", "", "", ""},
		{`{"sample_delay":"SECRET"}`, "invalid", "", "", ""},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576}`, "configured", "enabled", "disabled", "enabled"},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"node_resources":{"filesystem_paths":["/PRIVATE_PATH"]},"stl_links":"PRIVATE_INVALID","reachability":{"ping_binary":"PRIVATE_PATH"}}`, "partial", "invalid", "enabled", "invalid"},
		{`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"reachability":{"probes":[{"spec":{"id":"PRIVATE_ID"}}]}}`, "partial", "enabled", "disabled", "partial"},
	} {
		tc, err := parseTelemetry(json.RawMessage(f.raw))
		r := loadedTelemetryRuntime(tc, err)
		if r.Validate() != nil || r.Configuration != f.config {
			t.Fatal(r, err)
		}
		if r.Settings != nil && (r.Settings.Sources.STLLinks != f.stl || r.Settings.Sources.NodeResources != f.node || r.Settings.Sources.Reachability != f.probes) {
			t.Fatal(r.Settings.Sources)
		}
		raw, _ := json.Marshal(r)
		if strings.Contains(string(raw), "PRIVATE_") || strings.Contains(string(raw), "SECRET") {
			t.Fatal("raw inputs leaked")
		}
	}
}

func TestMonitoringRuntimePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"monitoring_runtime", "human_monitoring_runtime", "monitoring_fleet", "human_monitoring_fleet"} {
			v := panelPresentationFixture(lang, kind)
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{panelText(lang, "telemetry_config_configured"), panelText(lang, "telemetry_collector_running"), panelText(lang, "telemetry_delivery_acknowledged")} {
				if !strings.Contains(b.String(), want) {
					t.Fatalf("%s/%s missing %s", lang, kind, want)
				}
			}
			if strings.HasSuffix(kind, "_runtime") {
				if !strings.Contains(b.String(), "1048576 B") || !strings.Contains(b.String(), "10m0s") || !strings.Contains(b.String(), "data-telemetry-detail") {
					t.Fatal("missing loaded settings")
				}
			} else if !strings.Contains(b.String(), panelText(lang, "telemetry_config_disabled")) || !strings.Contains(b.String(), panelText(lang, "telemetry_report_unknown")) {
				t.Fatal("disabled or unknown collapsed")
			}
		}
	}
	at, nodes := inventoryPresentationFixture()
	r := monitoringTelemetryFixture()
	n := nodes[0]
	n.LastRuntime.Telemetry = &r
	if panelTelemetryRuntime(n, at) == nil {
		t.Fatal("valid report not displayed")
	}
	later := n.LastSeen.Add(time.Second)
	n.LastSeen = &later
	if panelTelemetryRuntime(n, at) != nil {
		t.Fatal("previous contact treated as latest")
	}
}
