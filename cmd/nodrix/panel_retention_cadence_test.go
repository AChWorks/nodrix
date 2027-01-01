package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use real catalog files and generation publication. Only time is virtual.
func TestRetentionCadenceAcrossSettings(t *testing.T) {
	root, catalog, other := t.TempDir(), t.TempDir(), t.TempDir()
	mat := recoveryRuntimeMaterial(t, root, "reconciliation-fixture", "synthetic-private-connection")
	path := installRecoveryRuntimeMaterial(t, root, mat)
	data, err := os.ReadFile(writeReconciliationFixture(t, root, mat))
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		must := func(e error) {
			t.Helper()
			if e != nil {
				t.Fatal(e)
			}
		}
		add := func() {
			t.Helper()
			writePanelCatalogFixture(t, catalog, time.Now().UTC(), len(data), diagnostic.NewRequestID(), protocol.Digest(data), data)
		}
		check := func(want int) {
			t.Helper()
			synctest.Wait()
			files, e := filepath.Glob(filepath.Join(catalog, "backup-*", "backup.zip"))
			must(e)
			if len(files) != want {
				t.Fatalf("at %s got %d archives, want %d", time.Now(), len(files), want)
			}
		}
		var m *backupManager
		start := func() func() {
			t.Helper()
			loaded, e := loadControllerRuntime(path)
			must(e)
			m = newBackupManager(&controllerRuntime{loadedController: loaded}, path)
			run, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { defer close(done); m.run(run) }()
			<-m.ready
			return func() { cancel(); <-done }
		}
		apply := func(section string, value any) error {
			g, _ := m.snapshot()
			return m.apply(ctx, g.revision, func(fields map[string]json.RawMessage) error { setPolicy(fields, section, value); return nil })
		}
		stop := start()
		defer func() { stop() }()
		policy := map[string]any{"id": "daily", "catalog": catalog, "sweep_interval": "24h", "max_artifacts": 1}
		add()
		must(apply("backup_retention", []any{policy}))
		check(1) // first sweep has no candidates or operation journal
		time.Sleep(12 * time.Second)
		add()
		add()
		schedule := map[string]any{"id": "manual", "catalog": catalog, "paused": true, "interval": "1h"}
		must(apply("backup_schedules", []any{schedule}))
		check(3)
		g, _ := m.snapshot()
		must(m.changeAlerts(ctx, g.revision, alertChange{Action: "smtp", ID: "relay", Address: "localhost:25", TLSMode: "plain", From: "a@example.test", To: "b@example.test", Interval: "5s", RetryInitial: "1s", RetryMaximum: "10s"}))
		check(3)
		policy["sweep_interval"] = "1440m"
		must(apply("backup_retention", []any{policy}))
		check(3)
		// Enabling an independent deleting policy may run only that policy.
		writePanelCatalogFixture(t, other, time.Now().UTC(), len(data), diagnostic.NewRequestID(), protocol.Digest(data), data)
		second := map[string]any{"id": "other", "catalog": other, "sweep_interval": "1h", "max_artifacts": 0}
		must(apply("backup_retention", []any{second, policy}))
		check(3)
		if files, e := filepath.Glob(filepath.Join(other, "backup-*", "backup.zip")); e != nil || len(files) != 0 {
			t.Fatal("new policy did not start independently", e)
		}
		must(apply("backup_retention", []any{policy}))
		check(3)
		failed := errors.New("fixture pre-publication failure")
		m.publish = func(string, []byte, []byte) error { return failed }
		if !errors.Is(apply("backup_schedules", nil), failed) {
			t.Fatal("failed swap accepted")
		}
		check(3)
		stop()
		stop = start()
		check(3)
		time.Sleep(24*time.Hour - 12*time.Second - time.Nanosecond)
		check(3)
		time.Sleep(time.Nanosecond)
		check(1)
		add()
		stop()
		stop = start()
		check(2)
		policy["max_artifacts"] = 0
		must(apply("backup_retention", []any{policy}))
		check(0)
		add()
		policy["paused"] = true
		must(apply("backup_retention", []any{policy}))
		time.Sleep(time.Hour)
		check(1)
		policy["paused"] = false
		must(apply("backup_retention", []any{policy}))
		check(1) // same selection resumes its remaining delay
		policy["paused"] = true
		must(apply("backup_retention", []any{policy}))
		time.Sleep(24 * time.Hour)
		check(1)
		policy["paused"] = false
		must(apply("backup_retention", []any{policy}))
		check(0)
		add()
		m.publish = func(path string, before, after []byte) error {
			must(replacePanelSettings(path, before, after))
			return errors.New("fixture sync failure")
		}
		if apply("backup_schedules", nil) == nil {
			t.Fatal("uncertain swap accepted")
		}
		time.Sleep(25 * time.Hour)
		check(1)
	})
}
