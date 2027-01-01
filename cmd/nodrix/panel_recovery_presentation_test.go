package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
			v.Schedules = []panelScheduleView{{ID: "test-schedule", Interval: "24h", Scope: "without_telemetry_history", Catalog: "/fixture/catalog"}}
			raw = render(v)
			if strings.Contains(raw, panelText(lang, "next_due")) {
				t.Error("zero due time was presented as an observation")
			}
			if !strings.Contains(raw, panelText(lang, "no_destinations_shown")) {
				t.Error("missing empty destination state")
			}
			if !strings.Contains(raw, panelText(lang, "compact")) || !strings.Contains(raw, "/fixture/catalog") {
				t.Error("schedule summary omitted its actual scope or catalog")
			}
			v.Schedules = nil
			if !strings.Contains(render(v), panelText(lang, "no_schedules_shown")) {
				t.Error("missing empty schedule state")
			}

			v = panelReviewFixture(lang, "import")
			v.Import = nil
			v.Error = "Import unavailable"
			raw = render(v)
			if !strings.Contains(raw, v.Error) || strings.Contains(raw, "network-columns bk-detail") || strings.Contains(raw, `name="target"`) {
				t.Error("unavailable import must show the error without a detail grid or plan controls")
			}

			v = panelReviewFixture(lang, "restore")
			v.Offline = true
			raw = render(v)
			for _, text := range []string{panelText(lang, "restore_sequence"), panelText(lang, "restore_step_review"), panelText(lang, "choose_catalog_backup"), `href="/backups"`, `name="csrf" value="fixture"`, `enctype="multipart/form-data"`, `name="paths"`} {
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

func TestPanelFailedImportCleanup(t *testing.T) {
	for _, tc := range []struct {
		name, retained string
		wantDir        bool
	}{
		{"empty", "", false},
		{"uncertain publication", "archive.zip", true},
		{"other retained evidence", "other", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "restore-fixture")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if tc.retained != "" {
				if err := os.WriteFile(filepath.Join(dir, tc.retained), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cleanupFailedImport(dir, filepath.Join(dir, "archive.zip"))
			_, err := os.Stat(dir)
			if (tc.wantDir && err != nil) || (!tc.wantDir && !os.IsNotExist(err)) {
				t.Fatalf("unexpected directory state: %v", err)
			}
			if tc.retained != "" {
				if data, err := os.ReadFile(filepath.Join(dir, tc.retained)); err != nil || string(data) != "fixture" {
					t.Fatalf("retained evidence changed: %v", err)
				}
			}
		})
	}
}

func writePanelCatalogFixture(t *testing.T, catalog string, at time.Time, size int, id, checksum string, body []byte) {
	t.Helper()
	dir := filepath.Join(catalog, "backup-"+id)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	events := map[string]any{
		"operation.json": controller.RecoveryOperationStart{Version: 1, ID: id, CreatedAt: at},
		"result.json": controller.BackupCompletion{ID: id, At: at, State: controller.BackupCompleted, Artifact: &controller.BackupArtifact{
			FormatVersion: 1, DatabaseScope: "full_database", SnapshotAt: at, SchemaVersion: 1, Bytes: uint64(size), SHA256: checksum,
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
	if body != nil {
		if err := os.WriteFile(filepath.Join(dir, "backup.zip"), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPanelSelectedCatalogBackupImport(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	archive := writeReconciliationFixture(t, root, recoveryRuntimeMaterial(t, root, "reconciliation-fixture", "synthetic-private-connection"))
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	catalogDigest := sha256.Sum256([]byte(c.Catalog))
	catalog := hex.EncodeToString(catalogDigest[:])
	at := time.Date(2026, 12, 14, 1, 20, 0, 0, time.UTC)
	makeBackup := func(id, checksum string, body []byte) {
		t.Helper()
		writePanelCatalogFixture(t, c.Catalog, at, len(data), id, checksum, body)
	}
	good, changed, missing, invalid := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	makeBackup(good, hex.EncodeToString(digest[:]), data)
	makeBackup(changed, strings.Repeat("0", 64), data)
	makeBackup(missing, hex.EncodeToString(digest[:]), nil)
	invalidData := make([]byte, len(data))
	invalidDigest := sha256.Sum256(invalidData)
	makeBackup(invalid, hex.EncodeToString(invalidDigest[:]), invalidData)
	legacy := strings.Repeat("f", 32)
	legacyDir := filepath.Join(c.Catalog, "backup-"+legacy)
	if err := os.Mkdir(legacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "backup.zip"), data, 0600); err != nil {
		t.Fatal(err)
	}
	badLegacy := strings.Repeat("8", 32)
	badLegacyDir := filepath.Join(c.Catalog, "backup-"+badLegacy)
	if err := os.Mkdir(badLegacyDir, 0700); err != nil {
		t.Fatal(err)
	}
	var badArchive bytes.Buffer
	badZip := zip.NewWriter(&badArchive)
	if _, err := badZip.Create("unexpected"); err != nil {
		t.Fatal(err)
	}
	if err := badZip.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badLegacyDir, "backup.zip"), badArchive.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	invalidType := strings.Repeat("9", 32)
	makeBackup(invalidType, hex.EncodeToString(digest[:]), nil)
	if err := os.Mkdir(filepath.Join(c.Catalog, "backup-"+invalidType, "backup.zip"), 0700); err != nil {
		t.Fatal(err)
	}
	deliveryID := strings.Repeat("e", 32)
	for _, id := range []string{changed, missing, invalid} {
		dir := filepath.Join(c.Catalog, "backup-"+id, "delivery-"+deliveryID)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		artifact := controller.BackupArtifact{FormatVersion: 1, DatabaseScope: "full_database", SnapshotAt: at, SchemaVersion: 1, Bytes: uint64(len(data)), SHA256: hex.EncodeToString(digest[:])}
		events := map[string]any{
			"operation.json": controller.RecoveryOperationStart{Version: 1, ID: deliveryID, CreatedAt: at},
			"intent.json": controller.BackupDeliveryIntent{ID: deliveryID, BackupID: id, At: at, Artifact: artifact,
				Destination: controller.TelegramDestinationEvidence{Server: "fixture", ChatID: "123"}},
			"result.json": controller.BackupDeliveryCompletion{ID: deliveryID, At: at, State: controller.DeliveryDelivered, HTTPStatus: 200,
				Receipt: &controller.TelegramDeliveryReceipt{MessageID: 1, ChatID: 123, FileID: "fixture-file", FileUniqueID: "fixture-unique"}},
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
		history, err := controller.ListBackupDeliveries(context.Background(), c.Catalog, id)
		if err != nil || len(history.Attempts) != 1 || history.Attempts[0].State != controller.DeliveryDelivered {
			t.Fatalf("expected retained delivery receipt: %+v, %v", history, err)
		}
	}
	p := openPanelTestClient(t, context.Background(), c, nil, "")
	p.post("/backups/"+good+"/restore", url.Values{"catalog": {catalog}}, 401)
	p.login()
	badCSRF := url.Values{"catalog": {catalog}, "csrf": {"wrong"}}
	p.request("POST", "/backups/"+good+"/restore", "application/x-www-form-urlencoded", strings.NewReader(badCSRF.Encode()), 403)
	p.post("/backups/"+good+"/restore", url.Values{"catalog": {"unknown"}}, 422)
	for _, lang := range []string{"en", "fa"} {
		for _, id := range []string{changed, missing} {
			raw := p.get("/backups/"+id+"/download?catalog="+catalog+"&lang="+lang, 422)
			requirePanelText(t, raw, id)
			requirePanelText(t, raw, panelText(lang, "delivery_unobserved"))
			if bytes.Contains(raw, []byte(panelText(lang, "no_delivery"))) {
				t.Fatal("unread delivery history presented as empty")
			}
		}
	}
	download := p.get("/backups/"+good+"/download?catalog="+catalog, 200)
	if !bytes.Equal(download, data) {
		t.Fatal("verified download did not return selected archive")
	}
	for _, lang := range []string{"en", "fa"} {
		for _, id := range []string{changed, missing, invalid} {
			raw, _ := p.post("/backups/"+id+"/restore?lang="+lang, url.Values{"catalog": {catalog}}, 422)
			requirePanelText(t, raw, id)
			requirePanelText(t, raw, panelText(lang, "delivery_unobserved"))
			if bytes.Contains(raw, []byte(panelText(lang, "no_delivery"))) {
				t.Fatal("unread delivery history presented as empty")
			}
		}
	}
	state, err := os.ReadDir(c.State)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range state {
		if strings.HasPrefix(entry.Name(), "restore-") {
			t.Fatalf("definitely failed catalog import left staging directory %s", entry.Name())
		}
	}
	for _, lang := range []string{"en", "fa"} {
		raw := p.get("/backups/"+good+"?catalog="+catalog+"&lang="+lang, 200)
		requirePanelText(t, raw, panelText(lang, "no_delivery"))
		for _, text := range []string{panelText(lang, "archive_verify_on_use"), panelText(lang, "observed_archive_size"), panelText(lang, "recorded_archive_size"), `action="/backups/` + good + `/restore"`, `name="catalog" value="` + catalog + `"`, `name="csrf"`} {
			requirePanelText(t, raw, text)
		}
		raw = p.get("/backups/"+missing+"?catalog="+catalog+"&lang="+lang, 200)
		requirePanelText(t, raw, deliveryID)
		requirePanelText(t, raw, panelText(lang, "archive_not_observed"))
		requirePanelText(t, raw, `href="/restore"`)
		for _, action := range []string{"/backups/" + missing + "/download", "/backups/" + missing + "/restore"} {
			if bytes.Contains(raw, []byte(action)) {
				t.Fatalf("missing artifact offered %s", action)
			}
		}
		raw = p.get("/backups/"+invalidType+"?catalog="+catalog+"&lang="+lang, 200)
		requirePanelText(t, raw, `href="/restore"`)
		for _, action := range []string{"/backups/" + invalidType + "/download", "/backups/" + invalidType + "/restore"} {
			if bytes.Contains(raw, []byte(action)) {
				t.Fatalf("invalid artifact offered %s", action)
			}
		}
		raw = p.get("/backups/"+legacy+"?catalog="+catalog+"&lang="+lang, 200)
		for _, action := range []string{"/backups/" + legacy + "/download", "/backups/" + legacy + "/restore", panelText(lang, "archive_verify_on_use")} {
			requirePanelText(t, raw, action)
		}
		raw, _ = p.post("/backups/"+badLegacy+"/restore?lang="+lang, url.Values{"catalog": {catalog}}, 422)
		requirePanelText(t, raw, `href="/restore"`)
		for _, action := range []string{"/backups/" + badLegacy + "/download", "/backups/" + badLegacy + "/restore"} {
			if bytes.Contains(raw, []byte(action)) {
				t.Fatalf("verified-invalid archive offered %s", action)
			}
		}
	}
	p.post("/backups/"+legacy+"/restore", url.Values{"catalog": {catalog}}, 303)
	_, loc := p.post("/backups/"+good+"/restore", url.Values{"catalog": {catalog}}, 303)
	importID := strings.TrimPrefix(loc, "/restore/")
	dir := filepath.Join(c.State, "restore-"+importID)
	var record panelImport
	raw, err := os.ReadFile(filepath.Join(dir, "import.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	staged, err := os.ReadFile(filepath.Join(dir, "archive.zip"))
	if err != nil || !bytes.Equal(staged, data) || record.SourceBackupID != good || record.SourceCatalogID != catalog || record.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("selected source or verified import identity changed", err)
	}
	for _, lang := range []string{"en", "fa"} {
		raw = p.get(loc+"?lang="+lang, 200)
		requirePanelText(t, raw, panelText(lang, "source_backup"))
		requirePanelText(t, raw, `/backups/`+good+`?catalog=`+catalog)
	}
}

func TestPanelRestorePlanShowsSelectedSource(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelReviewFixture(lang, "plan")
		v.Offline = true
		v.Import.SourceBackupID = strings.Repeat("b", 32)
		v.Import.SourceCatalogID = strings.Repeat("c", 64)
		v.Import.Bytes = 123
		var b bytes.Buffer
		if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		raw := b.String()
		for _, text := range []string{panelText(lang, "source_backup"), v.Import.SourceBackupID, panelText(lang, "full"), `name="csrf" value="fixture"`, `/apply"`, `/admit"`} {
			if !strings.Contains(raw, text) {
				t.Errorf("%s: restore plan missing %q", lang, text)
			}
		}
	}
}

func TestPanelRecoveryScheduleControls(t *testing.T) {
	fields := map[string]json.RawMessage{}
	form := url.Values{"frequency": {"weekly"}, "at_utc": {"03:15"}, "weekday": {"6"}, "interval": {"wrong"}}
	if err := setBackupFrequency(fields, form); err != nil {
		t.Fatal(err)
	}
	setPolicy(fields, "name", "Night <east>")
	setPolicy(fields, "catalog", "/private")
	setPolicy(fields, "id", "retained")
	raw, _ := json.Marshal([]any{fields})
	sched, err := parseBackupSchedules(raw)
	if err != nil || len(sched) != 1 || sched[0].AtUTC != "03:15" || sched[0].Weekday == nil || *sched[0].Weekday != time.Saturday || sched[0].Name != "Night <east>" {
		t.Fatal(err)
	}
	v := panelReviewFixture("en", "schedules")
	v.ConfigWritable = true
	other := sched[0]
	other.ID = "other"
	manager := &backupManager{current: backupGeneration{schedules: append(sched, other)}}
	pp := panel{backup: manager}
	pp.fillPolicies(&v)
	v.ConfigWritable = true
	v.Destinations = []panelDestinationView{{ID: "visible-delivery", Schedule: "retained"}, {ID: "disabled-delivery", Schedule: "retained", Paused: true}}
	now := time.Date(2026, 12, 26, 2, 15, 0, 0, time.UTC)
	history := []controller.BackupEntry{{Schedule: &controller.BackupScheduleAttempt{ScheduleID: "retained", At: now.Add(time.Hour)}}}
	if v.Schedules[0].Clock.NextScheduledTime(history, now).Sub(now) != 169*time.Hour || v.Schedules[1].Clock.NextScheduledTime(history, now).Sub(now) != time.Hour {
		t.Fatal("displayed clock lost schedule identity")
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Night &lt;east&gt;", "Saturday", `value="6" selected`, `value="03:15"`} {
		requirePanelText(t, b.Bytes(), expected)
	}
	reviews := strings.Split(b.String(), `<details class="bk-review">`)
	if len(reviews) < 3 {
		t.Fatal("missing review")
	}
	for i, id := range []string{"retained", "other"} {
		block, _, _ := strings.Cut(reviews[i+1], "</details>")
		if !strings.Contains(block, id) || strings.Contains(block, "disabled-delivery") || strings.Contains(block, "visible-delivery") != (i == 0) {
			t.Fatal("review must identify exact active deliveries", id)
		}
	}
	form.Set("weekday", "7")
	if setBackupFrequency(fields, form) == nil {
		t.Fatal("bad day accepted")
	}
	form.Set("frequency", "interval")
	form.Set("interval", "3h")
	if err := setBackupFrequency(fields, form); err != nil || fields["weekday"] != nil || fields["at_utc"] != nil {
		t.Fatal("stale calendar", err)
	}
}

func TestPanelRecoveryCleanupIdentityAndMissing(t *testing.T) {
	c := panelTestConfig(t, t.TempDir())
	at := time.Now().UTC().Add(-time.Hour)
	body := []byte("fixture")
	sum := sha256.Sum256(body)
	id, unknown := strings.Repeat("a", 32), strings.Repeat("b", 32)
	writePanelCatalogFixture(t, c.Catalog, at, len(body), id, hex.EncodeToString(sum[:]), body)
	writePanelCatalogFixture(t, c.Catalog, at, len(body), unknown, hex.EncodeToString(sum[:]), nil)
	zero := 0
	preview, err := controller.PreviewBackupRetention(t.Context(), c.Catalog, controller.BackupRetentionSelection{MaxArtifacts: &zero})
	if err != nil {
		t.Fatal(err)
	}
	op, err := controller.ExecuteBackupRetention(t.Context(), c.Catalog, preview)
	if err != nil || len(op.Items) != 1 || op.Items[0].BackupID != id {
		t.Fatalf("cleanup fixture %v, %v", op.Items, err)
	}
	p := openPanelTestClient(t, t.Context(), c, nil, "")
	p.login()
	for _, lang := range []string{"en", "fa"} {
		raw := p.get("/backups?lang="+lang+"&q="+url.QueryEscape(panelText(lang, "bk_removed")), 200)
		for _, text := range []string{id, "#cleanup-" + op.ID, panelText(lang, "bk_removed") + ": 1", panelText(lang, "archive_missing") + ": 1", op.Items[0].At.Format("2006-01-02 15:04:05 UTC")} {
			requirePanelText(t, raw, text)
		}
		if bytes.Contains(raw, []byte(`class="button" href="/backups/`+unknown+"?")) {
			t.Fatal("missing archive matched cleanup search")
		}
		known := p.get("/backups/"+id+"?lang="+lang, 200)
		requirePanelText(t, known, panelText(lang, "bk_removed_help"))
		missing := p.get("/backups/"+unknown+"?lang="+lang, 200)
		requirePanelText(t, missing, panelStatus(lang, "missing"))
		if bytes.Contains(missing, []byte(op.ID)) {
			t.Fatal("unrelated history promoted to proof")
		}
	}
	// The item publication survives an interrupted cleanup. A different
	// completion under the same ID or an invalid record cannot prove removal.
	if err := os.Remove(filepath.Join(c.Catalog, "retention-"+op.ID, "result.json")); err != nil {
		t.Fatal(err)
	}
	check := func(want bool) {
		t.Helper()
		got := p.get("/backups/"+id+"?lang=en", 200)
		if bytes.Contains(got, []byte("#cleanup-"+op.ID)) != want {
			t.Fatalf("unexpected removal proof, want %v", want)
		}
	}
	check(true)
	completion := filepath.Join(c.Catalog, "backup-"+id, "result.json")
	original, err := os.ReadFile(completion)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(completion, bytes.ReplaceAll(original, []byte(hex.EncodeToString(sum[:])), []byte(strings.Repeat("0", 64))), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err = os.WriteFile(completion, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(c.Catalog, "retention-"+op.ID, "item-"+id+".json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
}

func TestPanelRecoveryPreflightAndHandover(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelReviewFixture(lang, "plan")
		at := time.Date(2026, 12, 14, 9, 35, 1, 0, time.UTC)
		v.SourceRunning = true
		v.Report.ObservedAt = at
		v.Report.Target.Connection.EffectiveRole = "destination_role"
		v.Report.Target.ControllerIdentityRelation = true
		zero := int64(0)
		v.Report.Source.Snapshot.OmittedTelemetryObservations = &zero
		v.Report.Source.DatabaseScope = "without_telemetry_history"
		v.Writer.Nodes = append(v.Writer.Nodes, controller.RecoveryNodeStatus{Node: "stopped", State: "not_admitted"}, controller.RecoveryNodeStatus{Node: "node-a", Name: "east<script>", State: "contact_observed", Handover: true, AcceptedAt: &at, LastContact: &at, Payload: []controller.RecoveryPayload{{RunID: "run-fresh", Sender: "node-a", Receiver: "node-b", Bytes: 350, CapturedAt: at}}})
		render := func() string {
			t.Helper()
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			return b.String()
		}
		raw := render()
		for _, key := range []string{"bk_running", "bk_fate", "bk_service_check", "bk_missing_role", "bk_occupied", "bk_payload", "bk_admit", "bk_prepare", "bk_receipt", "bk_routes"} {
			if !strings.Contains(raw, panelText(lang, key)) {
				t.Errorf("%s: missing %s", lang, key)
			}
		}
		for _, want := range []string{panelText(lang, "bk_omitted") + " · 0", "missing_role", "destination_role", "source_role", "2026-12-14 09:35:01 UTC", "node-a → node-b", "run-fresh", "east&lt;script&gt;", "#agent-routes", "#agent-prepare"} {
			if !strings.Contains(raw, want) {
				t.Errorf("%s: missing %s", lang, want)
			}
		}
		if strings.Contains(raw, "/connectivity/path-qualification/run-fresh") {
			t.Fatal("destination evidence linked to other Controller")
		}
		v.LocalSuccessor = true
		raw = render()
		if !strings.Contains(raw, "/connectivity/path-qualification/run-fresh") || strings.Contains(raw, panelText(lang, "bk_running")) {
			t.Fatal("selected successor context lost")
		}
	}
}
