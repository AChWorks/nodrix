package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestOptionalBackupSchedulesConfig(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		count     int
		invalid   bool
	}{
		{"omitted", "", 0, false},
		{"null", "null", 0, false},
		{"empty", "[]", 0, false},
		{"valid", `[{"id":"nightly","catalog":"/fixture/a","interval":"1h","timeout":"20m","native":{"service":"fixture","service_file":"/fixture/service"},"references":[{"scope":"database_connection","locator":"private-fixture"}]},{"id":"weekly","catalog":"/fixture/b","interval":"168h","history_scope":"without_telemetry_history","references":[]}]`, 2, false},
		{"duplicate", `[{"id":"same","catalog":"/fixture/a","interval":"1h"},{"id":"same","catalog":"/fixture/b","interval":"1h"}]`, 0, true},
		{"zero", `[{"id":"a","catalog":"/fixture/a","interval":"0s"}]`, 0, true},
		{"timeout", `[{"id":"a","catalog":"/fixture/a","interval":"1h","timeout":"-1s"}]`, 0, true},
		{"unknown", `[{"id":"a","catalog":"/fixture/a","interval":"1h","typo":"private-fixture"}]`, 0, true},
		{"invalid-history-scope", `[{"id":"a","catalog":"/fixture/a","interval":"1h","history_scope":"private-fixture"}]`, 0, true},
		{"invalid-duration", `[{"id":"a","catalog":"/fixture/a","interval":"private-fixture"}]`, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s"}`
			if tc.raw != "" {
				raw = strings.TrimSuffix(raw, "}") + `,"backup_schedules":` + tc.raw + "}"
			}
			c, err := decodeControllerRuntimeConfig([]byte(raw))
			if err != nil {
				t.Fatal("optional section prevented critical config decode", err)
			}
			schedules, err := parseBackupSchedules(c.BackupSchedules)
			if (err != nil) != tc.invalid || len(schedules) != tc.count {
				t.Fatal("schedule parsing", len(schedules), err)
			}
			if err != nil && strings.Contains(err.Error(), "private-fixture") {
				t.Fatal("private configuration leaked")
			}
			if tc.name == "valid" {
				a, b := schedules[0], schedules[1]
				if a.Interval != time.Hour || a.Timeout != 20*time.Minute || a.Native.Service != "fixture" ||
					a.Native.ServiceFile != "/fixture/service" || len(a.References) != 1 ||
					b.Interval != 168*time.Hour || b.Timeout != 0 || b.HistoryScope != recovery.WithoutTelemetryHistory || a.HistoryScope != "" || b.References == nil || len(b.References) != 0 {
					t.Fatal("schedule configuration changed")
				}
			}
		})
	}
}

func TestRecoveryBackupScheduleRebinding(t *testing.T) {
	raw := []byte(`{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s","backup_schedules":[{"id":"source","catalog":"/source/private","interval":"1h","native":{"service_file":"/source/secret"}}]}`)
	original := append([]byte(nil), raw...)
	binding := controllerRestoreBinding{DSN: "target", Listen: "127.0.0.1:0", Socket: "/target/socket"}
	proposed, err := prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil || bytes.Contains(proposed, []byte("/source/")) || !bytes.Equal(raw, original) {
		t.Fatal("source schedule paths carried into replacement or source changed", err)
	}
	cfg, err := decodeControllerRuntimeConfig(proposed)
	if err != nil || len(cfg.BackupSchedules) != 0 {
		t.Fatal("replacement inherited schedules", err)
	}
	binding.BackupSchedules = json.RawMessage(`[{"id":"target","catalog":"/target/backups","interval":"2h"}]`)
	proposed, err = prepareControllerRestoreConfig(raw, "/target/stage", binding)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = decodeControllerRuntimeConfig(proposed)
	if err != nil {
		t.Fatal(err)
	}
	schedules, err := parseBackupSchedules(cfg.BackupSchedules)
	if err != nil || len(schedules) != 1 || schedules[0].Catalog != "/target/backups" || schedules[0].Interval != 2*time.Hour {
		t.Fatal("independent schedule selection not preserved", err)
	}
}

// This test runs the actual Controller lifecycle and native exporter against
// the dedicated, disposable source cluster from recovery-bundle.py.
func TestNativeControllerBackupSchedule(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_SCHEDULE_DSN")
	if dsn == "" {
		t.Skip("requires recovery-bundle.py --schedule-only")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_schedule" ||
		(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
		t.Fatal("requires dedicated private schedule fixture database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	check, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture source connection failed")
	}
	var count int
	err = check.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&count)
	check.Close(context.Background())
	if err != nil || count != 0 {
		t.Fatal("schedule fixture database must be empty")
	}

	dir, err := os.MkdirTemp("", "nodrix-schedule-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	socket, catalog, failedCatalog := filepath.Join(dir, "controller.sock"), filepath.Join(dir, "backup"), filepath.Join(dir, "failed")
	retentionCatalog := filepath.Join(dir, "retention")
	compactCatalog := filepath.Join(dir, "compact")
	for _, d := range []string{catalog, failedCatalog, retentionCatalog, compactCatalog} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	material := recoveryRuntimeMaterial(t, dir, "schedule-fixture", dsn)
	var config map[string]any
	if err := json.Unmarshal(material.Config, &config); err != nil {
		t.Fatal(err)
	}
	native := map[string]any{}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"); service != "" {
		native["service"] = service
		native["service_file"] = os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")
	}
	config["telemetry_retention"] = map[string]any{"max_age": "720h", "sweep_interval": "1h", "batch_rows": 10}
	var sends atomic.Int64
	var deliveredDigest atomic.Value
	var deliveredBytes atomic.Uint64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot1:fixture-delivery-token/sendDocument" || r.Method != "POST" {
			t.Error("wrong selected backup delivery endpoint")
			w.WriteHeader(400)
			return
		}
		reader, err := r.MultipartReader()
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var chat string
		var count int
		var n int64
		h := sha256.New()
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			switch part.FormName() {
			case "chat_id":
				data, err := io.ReadAll(part)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				chat = string(data)
			case "document":
				count++
				n, err = io.Copy(h, part)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
			}
			part.Close()
		}
		if count != 1 || chat != "-100123" || n <= 0 {
			t.Error("invalid fixture document")
			w.WriteHeader(400)
			return
		}
		switch sends.Add(1) {
		case 1:
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":1}}`)
		case 2:
			deliveredDigest.Store(hex.EncodeToString(h.Sum(nil)))
			deliveredBytes.Store(uint64(n))
			fmt.Fprintf(w, `{"ok":true,"result":{"message_id":17,"chat":{"id":-100123},"document":{"file_id":"fixture-document","file_unique_id":"fixture-unique","file_size":%d}}}`, n)
		default:
			t.Error("unexpected automatic resend")
			w.WriteHeader(500)
		}
	}))
	defer provider.Close()
	config["backup_deliveries"] = []any{
		map[string]any{"id": "fixture-telegram-v1", "schedule_id": "successful", "check_interval": "20ms", "retry_interval": "100ms", "timeout": "5s",
			"telegram": map[string]any{"base_url": provider.URL, "bot_token": "1:fixture-delivery-token", "chat_id": "-100123"}},
	}
	config["backup_schedules"] = []any{
		map[string]any{"id": "successful", "catalog": catalog, "interval": "1h", "timeout": "20s", "native": native,
			"references": []any{map[string]any{"scope": "database_connection", "locator": "fixture-private-reference"}}},
		map[string]any{"id": "failed", "catalog": failedCatalog, "interval": "1h", "native": map[string]any{"executable": filepath.Join(dir, "missing-pg-dump")}},
		map[string]any{"id": "compact", "catalog": compactCatalog, "interval": "1h", "native": native, "history_scope": "without_telemetry_history"},
	}
	// Independently selected fixture-only deletion policy. It must never
	// alter the separate successful schedule's catalog.
	config["backup_retention"] = []any{map[string]any{"id": "fixture-cleanup", "catalog": retentionCatalog, "sweep_interval": "1h", "max_artifacts": 0}}
	material.Config, err = json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := installRecoveryRuntimeMaterial(t, dir, material)
	// Seed the cleanup catalog using the actual native backup path. No
	// synthetic archive or external installation is needed.
	runtime, err := openControllerRuntime(ctx, path)
	if err != nil {
		t.Fatal("open private seed runtime", err)
	}
	profile := controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}
	seed, err := runtime.createCatalogBackup(ctx, retentionCatalog, controller.BackupOptions{Native: profile})
	runtime.store.Close()
	if err != nil || seed.State != controller.BackupCompleted {
		t.Fatal("seed native backup", err)
	}
	start := func() func() {
		t.Helper()
		runCtx, stopCtx := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- runController(runCtx, path) }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			stopCtx()
			select {
			case err := <-done:
				if err != nil {
					t.Error("controller stop failed", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("controller worker did not stop")
			}
		}
		t.Cleanup(stop)
		for {
			conn, err := net.DialTimeout("unix", socket, 50*time.Millisecond)
			if err == nil {
				conn.Close()
				break
			}
			select {
			case err := <-done:
				stopped = true
				stopCtx()
				t.Fatal("controller stopped before serving", err)
			case <-ctx.Done():
				t.Fatal("controller readiness timeout")
			case <-time.After(10 * time.Millisecond):
			}
		}
		return stop
	}
	register := func(node, char string) {
		t.Helper()
		tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: time.Second}
		raw, err := json.Marshal(protocol.NodeRegistration{Node: node, CertificateSHA256: strings.Repeat(char, 64), JoinSHA256: strings.Repeat("d", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Post("http://local/v1/nodes/register", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatal("management request failed", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatal("management registration unavailable", resp.StatusCode)
		}
	}
	waitEntry := func(catalog, id, state string) controller.BackupEntry {
		t.Helper()
		for {
			c, err := controller.ListBackupCatalog(ctx, catalog)
			if err != nil {
				t.Fatal("catalog observation failed", err)
			}
			for _, e := range c.Entries {
				if e.Schedule != nil && e.Schedule.ScheduleID == id && e.State == state {
					return e
				}
			}
			select {
			case <-ctx.Done():
				t.Fatal("scheduled attempt not observed", id, state)
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	stop := start()
	register("scheduled-before-stop", "a")
	success := waitEntry(catalog, "successful", controller.BackupCompleted)
	if success.DeliveryPlan == nil || len(success.DeliveryPlan.Selections) != 1 || success.DeliveryPlan.Selections[0].ID != "fixture-telegram-v1" {
		t.Fatal("configured delivery not bound to native schedule")
	}
	waitDelivery := func(delivered bool) controller.BackupDeliveries {
		t.Helper()
		for {
			h, err := controller.ListBackupDeliveries(ctx, catalog, success.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(h.Attempts) != 0 && h.Attempts[0].Completion != nil && (!delivered || h.LastDeliveredID != "") {
				return h
			}
			select {
			case <-ctx.Done():
				t.Fatal("scheduled delivery not observed")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	waitDelivery(false)
	failed := waitEntry(failedCatalog, "failed", controller.BackupFailed)
	compact := waitEntry(compactCatalog, "compact", controller.BackupCompleted)
	compactFile, _, compactArtifact, err := controller.OpenCatalogBackup(ctx, compactCatalog, compact.ID)
	if err != nil {
		t.Fatal("compact scheduled artifact", err)
	}
	m, err := recovery.VerifyArchiveFile(ctx, compactFile)
	compactFile.Close()
	if err != nil || compactArtifact.FormatVersion != recovery.HistoryFormatVersion ||
		m.DatabaseScope != string(recovery.WithoutTelemetryHistory) || m.Snapshot.OmittedTelemetryObservations == nil || *m.Snapshot.OmittedTelemetryObservations != 0 {
		t.Fatal("scheduled compact scope did not reach native artifact", err)
	}
	if failed.Completion == nil || failed.Completion.Failure == nil {
		t.Fatal("scheduled native failure missing")
	}
	f, _, a, err := controller.OpenCatalogBackup(ctx, catalog, success.ID)
	if err != nil {
		t.Fatal("scheduled artifact verification", err)
	}
	z, err := zip.NewReader(f, int64(a.Bytes))
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	member, err := z.Open(recovery.ConfigMember)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	got, err := io.ReadAll(member)
	member.Close()
	f.Close()
	if err != nil || !bytes.Equal(got, material.Config) {
		t.Fatal("scheduled backup did not use exact loaded config", err)
	}
	// Observe the real worker's durable operation and archive absence.
	var cleanupID string
	for cleanupID == "" {
		ops, err := controller.ListBackupRetentions(ctx, retentionCatalog)
		if err != nil {
			t.Fatal("retention observation", err)
		}
		for _, op := range ops {
			if op.State == controller.RetentionCompleted && op.Intent != nil && op.Intent.PolicyID == "fixture-cleanup" &&
				len(op.Items) == 1 && op.Items[0].BackupID == seed.ID && op.Items[0].State == controller.RetentionRemoved {
				cleanupID = op.ID
			}
		}
		if cleanupID != "" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("retention worker not observed")
		case <-time.After(20 * time.Millisecond):
		}
	}
	cleaned, err := controller.ListBackupCatalog(ctx, retentionCatalog)
	if err != nil || len(cleaned.Entries) != 1 || cleaned.Entries[0].ArtifactState != controller.BackupArtifactMissing || cleaned.LastCompletedID != seed.ID {
		t.Fatal("retention erased history or did not remove archive", err)
	}
	stop()

	stop = start()
	register("scheduled-after-restart", "b")
	history := waitDelivery(true)
	if len(history.Attempts) != 2 || history.Attempts[0].State != controller.DeliveryDelivered ||
		history.Attempts[1].State != controller.DeliveryRejected || history.Attempts[1].Completion.ErrorCode != 429 ||
		history.Attempts[0].Selection == nil || history.Attempts[0].Selection.ID != "fixture-telegram-v1" ||
		deliveredBytes.Load() != a.Bytes || deliveredDigest.Load() != a.SHA256 || sends.Load() != 2 {
		t.Fatal("native scheduled delivery/retry evidence differs")
	}
	for _, entry := range history.Attempts {
		raw, err := json.Marshal(entry)
		if err != nil || bytes.Contains(raw, []byte("fixture-delivery-token")) {
			t.Fatal("delivery credential leaked", err)
		}
	}
	t.Log("NATIVE_CONFIGURED_BACKUP_DELIVERY_PASS exact_bytes=true rate_limit_retry=true restart=true private_receipt=true")
	// The first run was completed; restarting within an hour should not
	// produce another immediate operation or prevent management startup.
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("restart observation timeout")
	}
	for _, d := range []string{catalog, failedCatalog, compactCatalog} {
		c, err := controller.ListBackupCatalog(ctx, d)
		if err != nil || len(c.Entries) != 1 {
			t.Fatal("schedule retriggered on restart", len(c.Entries), err)
		}
	}
	ops, err := controller.ListBackupRetentions(ctx, retentionCatalog)
	if err != nil || len(ops) != 1 || ops[0].ID != cleanupID || ops[0].State != controller.RetentionCompleted {
		t.Fatal("retention restart replayed or lost history", err)
	}
	if sends.Load() != 2 {
		t.Fatal("acknowledged delivery repeated after restart")
	}
	stop()
	// Inspect the exact native catalog roots after both Controller
	// lifetimes stop. Measure retained archive and record allocation
	// independently from execution/retention status.
	var expectedArchiveBytes uint64
	for _, dir := range []string{catalog, failedCatalog, compactCatalog, retentionCatalog} {
		overview, err := controller.InspectBackupCatalog(ctx, dir)
		if err != nil {
			t.Fatal("native catalog status", err)
		}
		expectedArchiveBytes += overview.ArchiveUsage.ObservedBytes
	}
	storage, err := controller.InspectBackupStorage(ctx, []string{catalog, failedCatalog, compactCatalog, retentionCatalog, catalog})
	if err != nil || storage.Partial || len(storage.Categories) != 4 ||
		storage.Categories[0].Kind != "archives" || storage.Categories[0].ObservedFiles != 2 ||
		storage.Categories[0].ApparentBytes != expectedArchiveBytes ||
		storage.Categories[1].Kind != "records" || storage.Categories[1].ObservedFiles == 0 ||
		storage.Categories[1].ApparentBytes == 0 || storage.Categories[2].ObservedFiles != 0 ||
		storage.Categories[3].ObservedFiles != 0 || storage.ChangedFiles != 0 ||
		len(storage.Catalogs) != 5 {
		t.Fatal("native backup storage evidence differs", storage, err)
	}
	repeated := storage.Catalogs[4]
	if repeated.State == "duplicate" {
		if repeated.DuplicateOf == nil || *repeated.DuplicateOf != 0 {
			t.Fatal("incorrect equivalent mount view", repeated)
		}
	} else if repeated.State != "observed" || repeated.DuplicateOf != nil || repeated.ObservedNames != storage.Catalogs[0].ObservedNames {
		t.Fatal("repeated catalog not independently observed", repeated)
	}
	t.Logf("NATIVE_BACKUP_STORAGE_PASS archives=%d archive_bytes=%d record_files=%d record_bytes=%d repeated_root=%s retention_history=true", storage.Categories[0].ObservedFiles, storage.Categories[0].ApparentBytes, storage.Categories[1].ObservedFiles, storage.Categories[1].ApparentBytes, repeated.State)
	t.Log("NATIVE_CONTROLLER_BACKUP_HISTORY_SCOPE_PASS explicit_scope=true zero_rows=true restart=true")
	t.Log("NATIVE_CONTROLLER_BACKUP_RETENTION_PASS explicit_policy=true durable_removal=true independent_catalog=true restart=true management=true")
	t.Logf("NATIVE_CONTROLLER_BACKUP_SCHEDULE_PASS archive_bytes=%d success_and_failure=true restart=true management=true", a.Bytes)
}
