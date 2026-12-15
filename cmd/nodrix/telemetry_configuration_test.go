package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestLocalTelemetrySelection(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "agent.json")
	writeConfig(t, path, map[string]any{"node": "fixture", "epoch": "test-epoch", "telemetry": json.RawMessage(`{"sample_delay":"2s","sample_timeout":"5s","buffer_bytes":1048576,"node_resources":{"filesystem_paths":["/PRIVATE_PATH"]},"reachability":{"probes":[{"interval":"1h","spec":{"id":"private-probe","kind":"tcp","layer":"endpoint","address":"127.0.0.1","port":12345}}]},"backhaul_runtime":true,"stl_links":false}`)})
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var c agentConfig
	if e = config(path, &c); e != nil {
		t.Fatal(e)
	}
	base := baseTelemetryConfiguration(c)
	desired := base.Clone()
	enabled := true
	desired.Override = &protocol.TelemetryOverride{Enabled: true, SampleDelay: "1s", SampleTimeout: "3s", BufferBytes: 2097152, NodeResources: &enabled}
	tc, active, e := selectedTelemetry(c, desired)
	if e != nil || !active || tc == nil || tc.NodeResources == nil || len(tc.NodeResources.FilesystemPaths) != 1 || tc.NodeResources.FilesystemPaths[0] != "/PRIVATE_PATH" || tc.Reachability == nil || len(tc.Reachability.Probes) != 1 || tc.Reachability.Probes[0].Spec.ID != "private-probe" || !tc.BackhaulRuntime {
		t.Fatal("local sources lost", tc, e)
	}
	r := loadedTelemetryRuntime(tc, e)
	r.Selection = &desired
	if !r.MatchesSelection(desired) {
		t.Fatal("effective values did not match")
	}
	raw, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(raw), "PRIVATE_PATH") || strings.Contains(string(raw), "private-probe") {
		t.Fatal("private local definitions disclosed")
	}
	wrong := r.Clone()
	wrong.Settings.BufferBytes++
	if wrong.MatchesSelection(desired) {
		t.Fatal("incorrect budget accepted")
	}
	wrong = r.Clone()
	wrong.Settings.Sources.NodeResources = "disabled"
	if wrong.MatchesSelection(desired) {
		t.Fatal("incorrect source accepted")
	}
	save := func(s protocol.TelemetryConfiguration, expect string) error {
		l, e := lockManagementPaths(ctx, path, syscall.LOCK_EX)
		if e != nil {
			return e
		}
		defer l.Close()
		return saveTelemetryConfigurationLocked(ctx, path, s, expect, l)
	}
	if e = save(desired, base.Fingerprint()); e != nil {
		t.Fatal(e)
	}
	if e = save(desired, base.Fingerprint()); e != nil {
		t.Fatal("exact retry", e)
	}
	got, e := readTelemetryConfiguration(path, c)
	if e != nil || got.Fingerprint() != desired.Fingerprint() {
		t.Fatal("selection readback", got, e)
	}
	disabled := desired.Clone()
	disabled.Override.Enabled = false
	tc, active, e = selectedTelemetry(c, disabled)
	if e != nil || active || tc.Reachability == nil || tc.NodeResources == nil {
		t.Fatal("disable destroyed local definitions", e)
	}
	if e = save(disabled, base.Fingerprint()); e == nil {
		t.Fatal("stale writer accepted")
	}
	if e = save(disabled, desired.Fingerprint()); e != nil {
		t.Fatal(e)
	}
	wrongSelection := desired.Clone()
	wrongSelection.BaseSHA256 = protocol.Digest([]byte("foreign"))
	if e = save(wrongSelection, ""); e == nil {
		t.Fatal("foreign base accepted")
	}
	if e = save(base, disabled.Fingerprint()); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(telemetryConfigurationFilename(path)); !os.IsNotExist(e) {
		t.Fatal("inherit did not remove override", e)
	}
	writeConfig(t, telemetryConfigurationFilename(path), wrongSelection)
	if _, e = readTelemetryConfiguration(path, c); e == nil {
		t.Fatal("foreign sidecar accepted")
	}
	var out bytes.Buffer
	if e = runLocalTelemetryConfiguration(ctx, []string{"inherit", "-config", path}, &out, &out); e != nil {
		t.Fatal("local recovery", e)
	}
	var recovered localTelemetryConfigurationResult
	if e = json.Unmarshal(out.Bytes(), &recovered); e != nil || recovered.Selection.Fingerprint() != base.Fingerprint() || recovered.State != "saved_for_next_start" {
		t.Fatal("bad recovery evidence", out.String(), e)
	}
	retained, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(retained, original) {
		t.Fatal("original changed", e)
	}
}

func TestTelemetryCollectionPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"monitoring_collection", "monitoring_collection_review", "monitoring_collection_pending", "monitoring_collection_unavailable"} {
			v := panelPresentationFixture(lang, page)
			if v.Ops == nil || v.Ops.TelemetryConfiguration == nil {
				t.Fatal("missing fixture", page)
			}
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			raw := b.String()
			// Collection reviews must not describe a management route transition.
			for _, key := range []string{"management_previous", "management_desired", "management_operation"} {
				if strings.Contains(raw, panelText(lang, key)) {
					t.Fatal(lang, page, "misleading route label", key)
				}
			}
			if page == "monitoring_collection_review" || page == "monitoring_collection_pending" {
				for _, key := range []string{"telemetry_configuration_reviewed_previous", "telemetry_configuration_reviewed_desired"} {
					if !strings.Contains(raw, panelText(lang, key)) {
						t.Fatal(lang, page, "missing collection label", key)
					}
				}
			}
			if page == "monitoring_collection_pending" && !strings.Contains(raw, panelText(lang, "telemetry_configuration_operation")) {
				t.Fatal(lang, page, "missing collection operation heading")
			}
			switch page {
			case "monitoring_collection":
				if !strings.Contains(raw, `name="action" value="review"`) {
					t.Fatal(lang, page, "no review form")
				}
			case "monitoring_collection_review":
				if !strings.Contains(raw, `name="action" value="apply"`) {
					t.Fatal(lang, page, "no exact apply")
				}
			case "monitoring_collection_pending":
				if !strings.Contains(raw, `data-telemetry-change-state="queued"`) || !strings.Contains(raw, `name="action" value="cancel"`) {
					t.Fatal(lang, page, "no queued/cancel readback")
				}
			case "monitoring_collection_unavailable":
				if strings.Contains(raw, `name="action" value="review"`) {
					t.Fatal(lang, page, "unavailable selection editable")
				}
			}
		}
	}
}
