package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Keep the explicit allowlist in sync in ordinary CI. The native test
// below checks the installed schema and rejects unrelated relations.
func TestControllerStorageOwnedTables(t *testing.T) {
	var want, got []string
	tables := regexp.MustCompile(`(?im)^\s*CREATE\s+TABLE\s+(?:public\.)?(\w+)\s*\(`)
	for _, match := range tables.FindAllStringSubmatch(schema, -1) {
		want = append(want, match[1])
	}
	for _, relation := range controllerStorageRelations() {
		got = append(got, relation.Table)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("storage tables %v differ from owned schema %v", got, want)
	}
}

func TestControllerStorageCategoryPartial(t *testing.T) {
	relations := controllerStorageRelations()
	size := int64(4096)
	for i := range relations {
		if relations[i].Table == "telemetry_observations" || relations[i].Table == "telemetry_streams" {
			relations[i].TotalBytes = &size
		}
	}
	want := []ControllerStorageCategory{
		{Category: storageHistory, ObservedBytes: size, ObservedRelations: 1, UnobservedRelations: 2},
		{Category: storageOperational, ObservedBytes: size, ObservedRelations: 1, UnobservedRelations: len(relations) - 4},
	}
	if got := summarizeControllerStorage(relations); !reflect.DeepEqual(got, want) {
		t.Fatal("partial observations or frontier classification", got)
	}
}

// The disposable native fixture independently measures each owned table
// and checks that unknown objects are not assigned to a managed category.
func TestNativeControllerStorageInspection(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_STORAGE_DSN")
	if dsn == "" {
		t.Skip("requires recovery-bundle.py --storage-only")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_source" ||
		(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
		t.Fatal("requires dedicated private storage fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture connection failed")
	}
	defer conn.Close(ctx)
	var count int
	if err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("storage fixture must be empty")
	}
	s, err := Open(ctx, dsn, "storage-fixture")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := s.InspectStorage(ctx)
	if err != nil || initial.DatabaseBytes == nil || len(initial.Relations) == 0 {
		t.Fatal("initial observation", err, initial)
	}
	// Every table in the owned schema must have one category; this also
	// catches a future schema addition that forgot storage attribution.
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != len(initial.Relations) {
		t.Fatal("owned schema and storage attribution diverged", count, err)
	}
	exec(`INSERT INTO nodes(id,certificate,join_digest,join_expires,enrolled)
VALUES ('storage-node','fixture-cert','fixture-join',now(),true);
INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence)
VALUES ('storage-node','storage-fixture','fixture-stream',128,128);
INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,payload,payload_sha256)
SELECT 'storage-node','storage-fixture','fixture-stream',n,'fixture-resource',now(),now(),
convert_to(string_agg(md5(n::text||':'||k::text),''),'UTF8'),'fixture-digest'
FROM generate_series(1,128) n CROSS JOIN generate_series(1,128) k GROUP BY n;
CREATE TABLE fixture_unclassified(data bytea);
INSERT INTO fixture_unclassified VALUES (convert_to('foreign fixture','UTF8'))`)
	// Stabilize the private fixture's relation metadata; no product
	// VACUUM or CHECKPOINT is part of InspectStorage itself.
	got, err := s.InspectStorage(ctx)
	if err != nil || got.DatabaseBytes == nil || got.StartedAt.IsZero() || got.FinishedAt.Before(got.StartedAt) {
		t.Fatal("native storage inspection", err, got)
	}
	var actual int64
	if err := conn.QueryRow(ctx, "SELECT pg_catalog.pg_database_size(current_database())").Scan(&actual); err != nil || *got.DatabaseBytes != actual {
		t.Fatal("database size differs", actual, err)
	}
	for _, relation := range got.Relations {
		if err := conn.QueryRow(ctx, "SELECT pg_catalog.pg_total_relation_size(to_regclass($1))", "public."+relation.Table).Scan(&actual); err != nil || relation.TotalBytes == nil || *relation.TotalBytes != actual {
			t.Fatal("relation size differs", relation.Table, actual, err)
		}
		if relation.Table == "fixture_unclassified" {
			t.Fatal("unowned relation classified")
		}
	}
	if got.Categories[0].ObservedBytes <= initial.Categories[0].ObservedBytes ||
		got.Categories[0].ObservedRelations != 3 || got.Categories[1].ObservedRelations != len(initial.Relations)-3 ||
		got.Categories[0].UnobservedRelations != 0 || got.Categories[1].UnobservedRelations != 0 {
		t.Fatal("native history growth or categories missing", got.Categories)
	}
	// Inspect while another transaction holds a live management row
	// lock; storage reads must not require its writer lock.
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SELECT * FROM nodes WHERE id='storage-node' FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	inspectCtx, stop := context.WithTimeout(ctx, 3*time.Second)
	_, err = s.InspectStorage(inspectCtx)
	stop()
	if err != nil {
		t.Fatal("storage observation blocked on writer row", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations").Scan(&count); err != nil || count != 128 {
		t.Fatal("history changed during inspection", count, err)
	}
	var accepted int
	if err := conn.QueryRow(ctx, "SELECT accepted_sequence FROM telemetry_streams WHERE stream='fixture-stream'").Scan(&accepted); err != nil || accepted != 128 {
		t.Fatal("stream frontier changed", accepted, err)
	}
	// Only in this disposable DB, simulate missing optional relation
	// evidence. Keep the database observation and other native sizes.
	exec("DROP TABLE alert_delivery_attempts")
	partial, err := s.InspectStorage(ctx)
	if err != nil || partial.DatabaseBytes == nil || partial.Categories[0].UnobservedRelations != 1 || partial.Categories[0].ObservedRelations != 2 {
		t.Fatal("missing table reported as measured zero or erased independent evidence", partial, err)
	}
	cancelled, cancelNow := context.WithCancel(ctx)
	cancelNow()
	unavailable, err := s.InspectStorage(cancelled)
	if !errors.Is(err, context.Canceled) || unavailable.DatabaseBytes != nil || unavailable.Categories[0].UnobservedRelations != 3 || unavailable.Categories[1].UnobservedRelations != len(initial.Relations)-3 {
		t.Fatal("cancellation fabricated measurements", unavailable, err)
	}
	t.Logf("NATIVE_CONTROLLER_STORAGE_PASS database_bytes=%d history_bytes=%d operational_bytes=%d partial=true writer_row_lock=true", *got.DatabaseBytes, got.Categories[0].ObservedBytes, got.Categories[1].ObservedBytes)
}
