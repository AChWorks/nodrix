package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// Both compact and full native restores use separate empty private
// databases. The real SQLite pending delivery is independent of either
// Controller. Direct SQL only creates representative fixture history
// and simulates the legacy schema / controlled source damage.
func testNativeBackupHistoryScope(t *testing.T, ctx context.Context, cert tls.Certificate, ca []byte) {
	t.Helper()
	const epoch = "epoch-a"
	const node = "node-a"
	fixtureConfig := func(suffix string) *pgx.ConnConfig {
		t.Helper()
		cfg, err := pgx.ParseConfig(os.Getenv("NODRIX_TEST_RECOVERY_HISTORY_" + strings.ToUpper(suffix) + "_DSN"))
		if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_history_"+suffix ||
			(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
			t.Fatal("requires dedicated private history fixture")
		}
		return cfg
	}
	sourceCfg, fullCfg, compactCfg, repeatCfg := fixtureConfig("source"), fixtureConfig("full"), fixtureConfig("compact"), fixtureConfig("repeat")
	for _, cfg := range []*pgx.ConnConfig{fullCfg, compactCfg, repeatCfg} {
		if cfg.Host == sourceCfg.Host && cfg.Port == sourceCfg.Port {
			t.Fatal("independent destination cluster required")
		}
	}
	openEmpty := func(cfg *pgx.ConnConfig) *pgx.Conn {
		t.Helper()
		c, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal("fixture connect failed")
		}
		t.Cleanup(func() { c.Close(context.Background()) })
		var n int
		if err := c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&n); err != nil || n != 0 {
			t.Fatal("fixture must be empty", err)
		}
		return c
	}
	source, full, compact, repeated := openEmpty(sourceCfg), openEmpty(fullCfg), openEmpty(compactCfg), openEmpty(repeatCfg)
	s, err := controller.Open(ctx, sourceCfg.ConnString(), epoch)
	if err != nil {
		t.Fatal("source store", err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	secret := strings.Repeat("fixture-join", 4)
	certificate := protocol.Digest([]byte("fixture-certificate"))
	if err = s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: certificate, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Join(ctx, certificate, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, Secret: secret}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	spoolPath := filepath.Join(dir, "journal.db")
	openSpool := func() *TelemetrySpool {
		t.Helper()
		sp, err := OpenTelemetrySpool(ctx, spoolPath, node, epoch, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := openSpool()
	defer func() {
		if sp != nil {
			sp.Close()
		}
	}()
	sample := fixtureObservation()
	publish := func(store *controller.Store, p protocol.TelemetryPublication) {
		t.Helper()
		ack, err := store.AcceptTelemetry(ctx, node, p)
		if err != nil || ack != p.TelemetryPosition {
			t.Fatal("exact publication acknowledgement", err)
		}
	}
	prepare := func(reason string) protocol.TelemetryPublication {
		t.Helper()
		sample.Reason = reason
		if _, _, err := sp.Append(ctx, sample); err != nil {
			t.Fatal(err)
		}
		p, _, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
		if err != nil || !send || p.Sequence == 0 {
			t.Fatal("durable delivery prepare", err)
		}
		return p
	}
	first := prepare("first")
	publish(s, first)
	if err := sp.completeDelivery(ctx, first.TelemetryPosition); err != nil {
		t.Fatal(err)
	}
	pending := prepare("pending-at-snapshot")
	publish(s, pending) // deliberately lose the ACK; keep the durable SQLite delivery.
	sp.Close()
	sp = nil
	pruned := first
	pruned.Stream = "ordinarily-pruned"
	publish(s, pruned)
	execSource := func(q string, args ...any) {
		t.Helper()
		if _, err := source.Exec(ctx, q, args...); err != nil {
			t.Fatal("fixture SQL failed", err)
		}
	}
	execSource("UPDATE telemetry_observations SET received_at=$1 WHERE stream=$2", time.Unix(100, 0), pruned.Stream)
	if n, err := s.PruneTelemetryBatch(ctx, time.Unix(200, 0), 10); err != nil || n != 1 {
		t.Fatal("ordinary prune", n, err)
	}
	conflict := func(store *controller.Store, p protocol.TelemetryPublication) {
		t.Helper()
		if _, err := store.AcceptTelemetry(ctx, node, p); !errors.Is(err, controller.ErrTelemetryConflict) {
			t.Fatal("unexpected replay admission", err)
		}
	}
	conflict(s, pruned)
	// A status-only stream legitimately has no accepted head or proof.
	empty := first
	empty.Stream, empty.Sequence, empty.PayloadSHA256, empty.Observation = "status-only", 0, "", nil
	publish(s, empty)
	material := recoveryFixtureMaterial(t, dir, epoch, sourceCfg.ConnString(), cert, ca)
	material.References = []recovery.ExternalReference{{Scope: recovery.ReferenceDatabaseConnection, Locator: "fixture-private-reference"}}
	native := controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}
	options := controller.BackupOptions{Native: native, HistoryScope: recovery.WithoutTelemetryHistory}
	rejectCompact := func(name string, store *controller.Store, db *pgx.Conn, m recovery.Material, native controller.NativeDumpProfile, fullAvailable bool) {
		t.Helper()
		before := databaseContent(t, ctx, db)
		path := filepath.Join(dir, name+"-rejected.zip")
		_, err := store.CreateRecoveryBundle(ctx, path, m, controller.BackupOptions{Native: native, HistoryScope: recovery.WithoutTelemetryHistory})
		if d := diagnostic.Describe(err); err == nil || d.Stage != "recovery.history.head_proof" || d.Class != "conflict" {
			t.Fatal("compact proof conflict expected", name, d)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid compact archive published", name)
		}
		if fullAvailable {
			path := filepath.Join(dir, name+"-full.zip")
			full, err := store.CreateRecoveryBundle(ctx, path, m, controller.BackupOptions{Native: native})
			if err != nil || full.DatabaseScope != string(recovery.FullDatabase) {
				t.Fatal("full backup unavailable", name, diagnostic.Describe(err))
			}
			if inspected, err := recovery.Inspect(ctx, path); err != nil || !reflect.DeepEqual(full, inspected) {
				t.Fatal("full archive verification", name, diagnostic.Describe(err))
			}
		}
		if !reflect.DeepEqual(before, databaseContent(t, ctx, db)) {
			t.Fatal("proof validation mutated source", name)
		}
	}
	// Inject valid-format but incorrect digest BEFORE the actual legacy
	// migration. Copying metadata alone must never qualify this head.
	wrongDigest := protocol.Digest([]byte("contradictory-fixture-payload"))
	execSource("UPDATE telemetry_observations SET payload_sha256=$1 WHERE stream=$2 AND sequence=$3", wrongDigest, pending.Stream, pending.Sequence)
	// Exercise the actual one-time migration on populated pre-proof data.
	s.Close()
	execSource("ALTER TABLE telemetry_streams DROP COLUMN retained_head_sha256,DROP COLUMN retained_head_sequence")
	s, err = controller.Open(ctx, sourceCfg.ConnString(), epoch)
	if err != nil {
		t.Fatal("legacy populated migration", err)
	}
	var digest *string
	var sequence *int64
	if err := source.QueryRow(ctx, "SELECT retained_head_sha256,retained_head_sequence FROM telemetry_streams WHERE stream=$1", pending.Stream).Scan(&digest, &sequence); err != nil ||
		digest == nil || *digest != wrongDigest || sequence == nil || *sequence != pending.Sequence {
		t.Fatal("legacy migration did not copy stored head metadata", err)
	}
	rejectCompact("legacy-contradiction", s, source, material, native, true)
	// Fixture-only reconciliation; the product must not rewrite either
	// field, fabricate a replacement proof or publish a compact archive.
	execSource("UPDATE telemetry_observations SET payload_sha256=$1 WHERE stream=$2 AND sequence=$3", pending.PayloadSHA256, pending.Stream, pending.Sequence)
	execSource("UPDATE telemetry_streams SET retained_head_sha256=$1 WHERE stream=$2", pending.PayloadSHA256, pending.Stream)
	// A payload change after migration leaves both digest columns equal,
	// but invalidates the same independent byte-integrity obligation.
	execSource("UPDATE telemetry_observations SET payload=$1 WHERE stream=$2 AND sequence=$3", []byte(first.Observation), pending.Stream, pending.Sequence)
	rejectCompact("matching-stored-digests", s, source, material, native, false)
	execSource("UPDATE telemetry_observations SET payload=$1 WHERE stream=$2 AND sequence=$3", []byte(pending.Observation), pending.Stream, pending.Sequence)
	if err := source.QueryRow(ctx, "SELECT retained_head_sha256,retained_head_sequence FROM telemetry_streams WHERE stream=$1", pruned.Stream).Scan(&digest, &sequence); err != nil || digest != nil || sequence != nil {
		t.Fatal("legacy migration invented pruned proof", err)
	}
	// Representative management/fence/receipt/incident state, including
	// active and unresolved evidence, is not an optional history table.
	execSource("INSERT INTO resource_authority(node,resource,fence,local_authority) VALUES($1,'fixture-resource',9,true)", node)
	execSource("INSERT INTO jobs(id,node,resource,command,fingerprint,state,receipt) VALUES('job-1',$1,'fixture-resource','{}','fixture','verified','{}'),('job-2',$1,'fixture-resource','{}','fixture','queued',NULL)", node)
	execSource("INSERT INTO desired(node,resource,spec,present,verified_fence,operation_id) VALUES($1,'fixture-resource','{}',true,9,'job-1')", node)
	execSource("INSERT INTO local_evidence(node,id,command,receipt) VALUES($1,'local-1','{}','{}')", node)
	execSource("INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) VALUES($1,'fixture-resource',9,'{}',true,'local-1')", node)
	execSource("INSERT INTO incident_policy_revisions VALUES('fixture','v1','{}','fixture')")
	execSource(`INSERT INTO incident_domains VALUES('fixture','v1','fixture-domain','{}',1,1,convert_to('{"ActiveID":"fixture-active","ActiveState":"opened","EventSequence":1}','UTF8'))`)
	execSource(`INSERT INTO incident_transitions VALUES('fixture','v1','fixture-domain',1,convert_to('{"IncidentID":"fixture-active","State":"opened"}','UTF8'))`)
	// Real admitted notification/test delivery state is required data,
	// not disposable raw telemetry. Exercise ordinary and compact native
	// recovery with both delivered and outstanding obligations.
	alertProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"ok":true,"result":{"message_id":7,"chat":{"id":-42}}}`)
	}))
	defer alertProvider.Close()
	tokenPath := filepath.Join(dir, "fixture-alert-token")
	if err = os.WriteFile(tokenPath, []byte("42:fixture-recovery-alert-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	channel, err := controller.NewTelegramAlertChannel("fixture-alert", controller.TelegramAlertConfig{BaseURL: alertProvider.URL, BotID: 42, TokenFile: tokenPath, ChatID: "-42"}, alertProvider.Client())
	if err != nil {
		t.Fatal(err)
	}
	routing := controller.AlertRouting{Activation: "fixture-source", Destinations: []controller.AlertDestination{channel.Destination()}}
	delivered, err := s.RunAlertTestOnce(ctx, routing, channel, controller.AlertBackoff{Initial: time.Second, Maximum: time.Minute}, time.Second, "fixture-delivered")
	if err != nil || delivered.State != controller.DeliveryDelivered {
		t.Fatal("fixture alert delivery", delivered.State, err)
	}
	queued, err := s.EnqueueAlertTest(ctx, routing, channel.Destination().ID, "fixture-queued")
	if err != nil || queued.State != controller.AlertQueued {
		t.Fatal("fixture alert admission", queued.State, err)
	}
	// A damaged retained head proof must not silently omit the required
	// retry evidence. Full backup remains supported without that check.
	execSource("UPDATE telemetry_streams SET retained_head_sha256=NULL WHERE stream=$1", pending.Stream)
	rejectCompact("unproven", s, source, material, native, false)
	execSource("UPDATE telemetry_streams SET retained_head_sha256=$1 WHERE stream=$2", pending.PayloadSHA256, pending.Stream)
	before := databaseContent(t, ctx, source)
	schema := databaseSchemaEvidence(t, ctx, source)
	if before["telemetry_observations"].Rows != 2 || before["telemetry_streams"].Rows != 3 {
		t.Fatal("fixture history", before)
	}
	targetNative := controller.NativeDumpProfile{}
	if file := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"); file != "" {
		targetNative.Service = "fixture-target-native"
		targetNative.ServiceFile = file
	}
	restore := func(path string, cfg *pgx.ConnConfig, expected recovery.Manifest) {
		t.Helper()
		preview, err := controller.PreviewRecoveryTarget(ctx, path, cfg)
		if err != nil || !reflect.DeepEqual(preview.Source, expected) || preview.Target == nil {
			t.Fatal("restore preview", err)
		}
		result, err := controller.RestoreRecoveryDatabase(ctx, path, controller.RestoreDatabaseInput{Expected: preview, Target: cfg, ScratchParent: dir, Native: targetNative})
		if err != nil || result.State != controller.RestoreIdentityVerified || !reflect.DeepEqual(result.Source, expected) {
			t.Fatal("native history restore", result.State, err)
		}
	}
	fullPath := filepath.Join(dir, "full.zip")
	fullManifest, err := s.CreateRecoveryBundle(ctx, fullPath, material, controller.BackupOptions{Native: native})
	if err != nil || fullManifest.Version != recovery.ClusterFormatVersion || fullManifest.DatabaseScope != string(recovery.FullDatabase) || fullManifest.Snapshot.OmittedTelemetryObservations != nil {
		t.Fatal("default full scope", err)
	}
	restore(fullPath, fullCfg, fullManifest)
	if !reflect.DeepEqual(before, databaseContent(t, ctx, full)) || !reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, full)) {
		t.Fatal("full backup changed content or schema")
	}
	// After the exporter/count has run, admit a separate later stream
	// before the real pg_dump reads the exported snapshot.
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Fatal(err)
	}
	ready, permit := filepath.Join(dir, "exported"), filepath.Join(dir, "proceed")
	wrapper := filepath.Join(dir, "pg-dump-gate")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nset -eu\n: > "+shellValue(ready)+"\nwhile [ ! -e "+shellValue(permit)+" ]; do sleep .02; done\nexec "+shellValue(pgDump)+" \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	options.Native.Executable = wrapper
	catalog := filepath.Join(dir, "catalog")
	if err := os.Mkdir(catalog, 0700); err != nil {
		t.Fatal(err)
	}
	type backupResult struct {
		entry controller.BackupEntry
		err   error
	}
	backupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan backupResult, 1)
	go func() {
		e, err := s.CreateCatalogBackup(backupCtx, catalog, material, options)
		done <- backupResult{e, err}
	}()
	joined := false
	defer func() {
		if !joined {
			cancel()
			<-done
		}
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case got := <-done:
			joined = true
			t.Fatal("compact exporter did not wait", got.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	late := first
	late.Stream = "post-snapshot"
	publish(s, late)
	if err := os.WriteFile(permit, nil, 0600); err != nil {
		t.Fatal(err)
	}
	result := <-done
	joined = true
	if result.err != nil || result.entry.State != controller.BackupCompleted || result.entry.Completion == nil {
		t.Fatal("compact managed backup", result.err)
	}
	f, _, artifact, err := controller.OpenCatalogBackup(ctx, catalog, result.entry.ID)
	if err != nil || artifact.FormatVersion != recovery.HistoryFormatVersion || artifact.DatabaseScope != string(recovery.WithoutTelemetryHistory) || artifact.OmittedTelemetryObservations != 2 {
		t.Fatal("compact catalog receipt", err)
	}
	compactPath := filepath.Join(dir, "compact.zip")
	out, err := os.OpenFile(compactPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	_, err = io.Copy(out, f)
	if err := errors.Join(err, f.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
	manifest, err := recovery.Inspect(ctx, compactPath)
	if err != nil || manifest.Snapshot.OmittedTelemetryObservations == nil || *manifest.Snapshot.OmittedTelemetryObservations != 2 {
		t.Fatal("snapshot omission count", err)
	}
	restore(compactPath, compactCfg, manifest)
	expected := before
	actual := databaseContent(t, ctx, compact)
	if actual["telemetry_observations"].Rows != 0 {
		t.Fatal("raw history not omitted")
	}
	delete(expected, "telemetry_observations")
	delete(actual, "telemetry_observations")
	if !reflect.DeepEqual(expected, actual) || !reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, compact)) {
		t.Fatal("required management/frontier/history or schema changed")
	}
	var rawCount int
	if err := source.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations").Scan(&rawCount); err != nil || rawCount != 3 {
		t.Fatal("source history mutated", err)
	}
	restored, err := controller.Open(ctx, compactCfg.ConnString(), epoch)
	if err != nil {
		t.Fatal("reopen restored Store", err)
	}
	defer restored.Close()
	for _, expected := range []controller.AlertDelivery{delivered, queued} {
		v, err := restored.ReadAlertDelivery(ctx, expected.ID, 0, 10)
		if err != nil || v.Delivery.State != expected.State || v.Delivery.Attempts != expected.Attempts {
			t.Fatal("restored notification obligation", v.Delivery.State, err)
		}
		if expected.State == controller.DeliveryDelivered && (len(v.Attempts) != 1 || v.Attempts[0].Result == nil || v.Attempts[0].Result.ReceiptID != "7") {
			t.Fatal("restored notification receipt")
		}
	}
	t.Log("ALERT_NATIVE_RECOVERY_PASS full and compact native archive retain exact notification obligations and attempts")
	// Re-export actual compact-restored state. A LEFT JOIN must inspect
	// independent proof even when no raw head remains. Null/null is
	// legitimate for pruned or status-only streams; a proof on an empty
	// accepted frontier is not.
	repeatMaterial := recoveryFixtureMaterial(t, dir, epoch, compactCfg.ConnString(), cert, ca)
	repeatMaterial.References = material.References
	execRestored := func(q string, args ...any) {
		t.Helper()
		if _, err := compact.Exec(ctx, q, args...); err != nil {
			t.Fatal("restored fixture SQL", err)
		}
	}
	setProof := func(stream string, seq any, digest any) {
		t.Helper()
		execRestored("UPDATE telemetry_streams SET retained_head_sequence=$1,retained_head_sha256=$2 WHERE stream=$3", seq, digest, stream)
	}
	for _, tc := range []struct {
		name   string
		seq    any
		digest any
	}{
		{"absent-sequence", nil, pending.PayloadSHA256},
		{"absent-digest", pending.Sequence, nil},
		{"malformed-digest", pending.Sequence, "not-a-digest"},
		{"wrong-sequence", pending.Sequence + 1, pending.PayloadSHA256},
	} {
		setProof(pending.Stream, tc.seq, tc.digest)
		rejectCompact(tc.name, restored, compact, repeatMaterial, targetNative, tc.name == "absent-sequence")
	}
	setProof(pending.Stream, pending.Sequence, pending.PayloadSHA256)
	setProof(empty.Stream, int64(0), pending.PayloadSHA256)
	rejectCompact("zero-frontier-proof", restored, compact, repeatMaterial, targetNative, false)
	setProof(empty.Stream, nil, nil)
	repeatBefore := databaseContent(t, ctx, compact)
	repeatPath := filepath.Join(dir, "repeat-compact.zip")
	repeatManifest, err := restored.CreateRecoveryBundle(ctx, repeatPath, repeatMaterial, controller.BackupOptions{Native: targetNative, HistoryScope: recovery.WithoutTelemetryHistory})
	if err != nil || repeatManifest.Version != recovery.HistoryFormatVersion || repeatManifest.Snapshot.OmittedTelemetryObservations == nil || *repeatManifest.Snapshot.OmittedTelemetryObservations != 0 {
		t.Fatal("valid omitted head re-export", diagnostic.Describe(err))
	}
	restore(repeatPath, repeatCfg, repeatManifest)
	if !reflect.DeepEqual(repeatBefore, databaseContent(t, ctx, repeated)) || !reflect.DeepEqual(repeatBefore, databaseContent(t, ctx, compact)) || !reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, repeated)) {
		t.Fatal("repeat compact restore changed required state")
	}
	repeatedStore, err := controller.Open(ctx, repeatCfg.ConnString(), epoch)
	if err != nil {
		t.Fatal("reopen repeat compact restore", diagnostic.Describe(err))
	}
	defer repeatedStore.Close()
	// Verify the actual pending SQLite publication survives BOTH restores
	// without resurrecting history, then ordinary intake/pruning on the
	// twice-restored Store using the existing assertions below.
	sp = openSpool()
	retry, fresh, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
	if err != nil || fresh || !send || !reflect.DeepEqual(retry, pending) {
		t.Fatal("pending Agent receipt was not recovered", err)
	}
	wrong := retry
	sample.Reason = "different-payload"
	wrong.Observation, err = json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	wrong.PayloadSHA256 = protocol.Digest(wrong.Observation)
	conflict(restored, wrong)
	conflict(restored, first)
	conflict(restored, pruned)
	publish(restored, retry)
	if err := compact.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations").Scan(&rawCount); err != nil || rawCount != 0 {
		t.Fatal("first compact retry resurrected history", err)
	}
	conflict(repeatedStore, wrong)
	conflict(repeatedStore, first)
	conflict(repeatedStore, pruned)
	publish(repeatedStore, retry)
	if err := sp.completeDelivery(ctx, retry.TelemetryPosition); err != nil {
		t.Fatal(err)
	}
	if err := repeated.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations").Scan(&rawCount); err != nil || rawCount != 0 {
		t.Fatal("retry resurrected omitted history", err)
	}
	next := prepare("after-recovery")
	publish(repeatedStore, next)
	if err := sp.completeDelivery(ctx, next.TelemetryPosition); err != nil {
		t.Fatal(err)
	}
	if err := repeated.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations").Scan(&rawCount); err != nil || rawCount != 1 {
		t.Fatal("new history not admitted", err)
	}
	if n, err := repeatedStore.PruneTelemetryBatch(ctx, time.Now().Add(time.Hour), 10); err != nil || n != 1 {
		t.Fatal("post-restore ordinary prune", n, err)
	}
	conflict(repeatedStore, next)
	conflict(repeatedStore, pending)
	var prunedCount int64
	if err := repeated.QueryRow(ctx, "SELECT pruned_count,retained_head_sha256,retained_head_sequence FROM telemetry_streams WHERE stream=$1", pending.Stream).Scan(&prunedCount, &digest, &sequence); err != nil || prunedCount != 1 || digest != nil || sequence != nil {
		t.Fatal("ordinary pruning misaccounted omission or retained pruned head proof", err)
	}
	t.Log("NATIVE_HISTORY_HEAD_PROOF_INTEGRITY_PASS legacy_corruption=true actual_bytes=true absent_proof_structure=true empty_pruned=true full_available=true repeat_compact_restore=true source_unchanged=true")
	t.Logf("NATIVE_HISTORY_SCOPE_PASS omitted=2 full_exact=true compact_required_exact=true snapshot_late_excluded=true source_unchanged=true pending_spool=true pruned_replay_conflict=true new_intake=true full_bytes=%d compact_bytes=%d", fullManifest.Components[4].Bytes, manifest.Components[4].Bytes)
}
