package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestPanelRecoveryCatalogSearchPreservesSummary(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	id := strings.Repeat("a", 32)
	dir := filepath.Join(c.Catalog, "backup-"+id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 14, 1, 20, 0, 0, time.UTC)
	events := map[string]any{
		"operation.json": controller.RecoveryOperationStart{Version: 1, ID: id, CreatedAt: at},
		"result.json": controller.BackupCompletion{ID: id, At: at, State: controller.BackupCompleted, Artifact: &controller.BackupArtifact{
			FormatVersion: 1, DatabaseScope: "full_database", SnapshotAt: at, SchemaVersion: 1, Bytes: 123, SHA256: strings.Repeat("b", 64),
		}},
	}
	for name, event := range events {
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := openPanelTestClient(t, context.Background(), c, nil, "")
	p.login()
	for _, lang := range []string{"en", "fa"} {
		query := `no match " <tag>`
		raw := p.get("/backups?lang="+lang+"&q="+url.QueryEscape(query), 200)
		for _, text := range []string{
			`value="no match &#34; &lt;tag&gt;"`, id, panelText(lang, "no_backups"),
			panelText(lang, "archive_missing") + ": 1", panelText(lang, "archive_coverage") + ": 0",
			panelText(lang, "missing"), "2026-12-14",
		} {
			requirePanelText(t, raw, text)
		}
		if bytes.Contains(raw, []byte("<tag>")) {
			t.Fatal("search value was not escaped")
		}
	}
}

func TestPanelRecoveryPresentationEvidence(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	render := func(v panelPage) string {
		t.Helper()
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang, func(t *testing.T) {
			v := panelReviewFixture(lang, "backups")
			v.CatalogObserved = true
			v.Overview.ArchiveUsage.UnobservedArchives = 2
			raw := render(v)
			for _, text := range []string{panelText(lang, "unknown"), panelText(lang, "archive_unobserved") + ": 2"} {
				if !strings.Contains(raw, text) {
					t.Errorf("backup summary missing %q", text)
				}
			}

			v = panelReviewFixture(lang, "schedules")
			v.Schedules = []panelScheduleView{{ID: "test-schedule", Interval: "24h"}}
			raw = render(v)
			if strings.Contains(raw, panelText(lang, "next_due")) {
				t.Error("zero due time was presented as an observation")
			}
			if !strings.Contains(raw, panelText(lang, "no_destinations_shown")) {
				t.Error("missing empty destination state")
			}
			v.Schedules = nil
			if !strings.Contains(render(v), panelText(lang, "no_schedules_shown")) {
				t.Error("missing empty schedule state")
			}

			v = panelReviewFixture(lang, "restore")
			v.Offline = true
			raw = render(v)
			for _, text := range []string{panelText(lang, "restore_sequence"), panelText(lang, "restore_step_review"), `name="csrf" value="fixture"`, `enctype="multipart/form-data"`, `name="paths"`} {
				if !strings.Contains(raw, text) {
					t.Errorf("restore missing %q", text)
				}
			}

			v = panelReviewFixture(lang, "storage")
			v.RetentionPreview = &controller.BackupRetentionPreview{CandidateBytes: 42, RemainingCompleted: 3, Candidates: []controller.BackupRetentionCandidate{{ID: "candidate-a"}, {ID: "candidate-b"}}}
			v.RetentionDigest = "fixture-digest"
			raw = render(v)
			for _, text := range []string{panelText(lang, "candidate_count") + ": 2", panelText(lang, "remaining_completed") + ": 3", "candidate-a", `name="digest" value="fixture-digest"`, `name="csrf" value="fixture"`} {
				if !strings.Contains(raw, text) {
					t.Errorf("storage preview missing %q", text)
				}
			}
			v.RetentionPreview.Candidates = nil
			if raw = render(v); !strings.Contains(raw, panelText(lang, "candidate_count")+": 0") || strings.Contains(raw, `action="/storage/apply"`) {
				t.Error("empty cleanup preview exposed an apply form or omitted its count")
			}
		})
	}
}
