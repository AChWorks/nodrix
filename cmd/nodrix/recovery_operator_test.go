package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func operatorJSON(t *testing.T, ctx context.Context, wantError bool, args ...string) map[string]json.RawMessage {
	t.Helper()
	var out, prompts bytes.Buffer
	err := runRecoveryCommand(ctx, args, strings.NewReader(""), &out, &prompts)
	if (err != nil) != wantError {
		t.Fatalf("action %s: unexpected result: %v", args[0], diagnostic.Describe(err))
	}
	if out.Len() == 0 {
		if wantError {
			return nil
		}
		t.Fatal("missing structured command result")
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal("command did not produce a single JSON document", err)
	}
	return result
}

func operatorField[T any](t *testing.T, value map[string]json.RawMessage, key string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(value[key], &v); err != nil {
		t.Fatal("missing/invalid structured field", key, err)
	}
	return v
}

func TestRecoveryOperatorOfflineAndMenu(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	m := recoveryRuntimeMaterial(t, dir, "reconciliation-fixture", "private-fixture-connection")
	archive := writeReconciliationFixture(t, dir, m)
	out := operatorJSON(t, ctx, false, "plan", "-archive", archive)
	if operatorField[string](t, out, "state") != "source_inspected" ||
		bytes.Contains(out["report"], []byte("private-fixture-connection")) {
		t.Fatal("offline preview failed or exposed source credentials")
	}
	bad := filepath.Join(dir, "bad.zip")
	if err := os.WriteFile(bad, []byte("not an archive"), 0600); err != nil {
		t.Fatal(err)
	}
	operatorJSON(t, ctx, true, "plan", "-archive", bad)
	// The interactive flow delegates to the same command and returns to
	// the menu after an error. Canceling apply makes no record.
	var result, prompts bytes.Buffer
	input := "invalid\n1\n" + archive + "\n\n\n\n2\n" + archive + "\n\n" + filepath.Join(dir, "unused") + "\nno\n0\n"
	if err := runRecoveryCommand(ctx, nil, strings.NewReader(input), &result, &prompts); err != nil ||
		!strings.Contains(prompts.String(), "Canceled; no effect.") || !strings.Contains(result.String(), "source_inspected") {
		t.Fatal("interactive plan/cancel flow", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "unused.restore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("canceled apply left a restore record")
	}
}

func TestRecoveryOperatorPlanPublication(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	m := recoveryRuntimeMaterial(t, dir, "reconciliation-fixture", "private-source")
	archive := writeReconciliationFixture(t, dir, m)
	manifest, err := recovery.Inspect(ctx, archive)
	if err != nil {
		t.Fatal(err)
	}
	next := recoveryRuntimeMaterial(t, dir, "reconciliation-fixture", "private-dest")
	_, leaf, err := publicCertificateChain(next.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	p := operatorRecoveryPlan{Version: 1, Report: recoveryReconciliation{Source: manifest, Target: &controller.RestoreTarget{Database: "fixture"}}, SourceCertificate: m.Certificate, Generation: protocol.WriterKey(leaf)}
	path := filepath.Join(dir, "plan.json")
	if err := publishOperatorPlan(path, p); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("plan permissions", err)
	}
	if _, err := readOperatorPlan(path); err != nil {
		t.Fatal("cannot reopen private plan", err)
	}
	p.Generation = protocol.Digest([]byte("different"))
	if err := publishOperatorPlan(path, p); err == nil {
		t.Fatal("existing plan replaced")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("existing plan changed", err)
	}
	p.SourceCertificate = next.Certificate
	altered := filepath.Join(dir, "altered.json")
	if err := publishOperatorPlan(altered, p); err != nil {
		t.Fatal(err)
	}
	if _, err := readOperatorPlan(altered); err == nil {
		t.Fatal("changed source certificate accepted")
	}
}

func operatorWriteConfig(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil || os.WriteFile(path, raw, 0600) != nil {
		t.Fatal("write fixture config")
	}
}

// Exercise the actual earlier version-1 shape in the disposable native
// source fixture after its ordinary capture. No live/installed database
// or runtime migration is involved. The new full backup is used by the
// socket variant of the existing operator source-unavailable restore test.
func TestNativeRecoveryOperatorLegacyCapture(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_DIR")
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN")
	if dir == "" || dsn == "" {
		t.Skip("private native source fixture required")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Database != "nodrix_stage_b_test_recovery_source" ||
		!filepath.IsAbs(dir) || filepath.Base(dir) != "management" ||
		cfg.ConnConfig.Host != filepath.Join(filepath.Dir(dir), "source", "pgsock") ||
		cfg.ConnConfig.User != "fixture_app" {
		t.Fatal("requires the exact disposable socket source fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	defer conn.Close(context.Background())
	var epoch, generation string
	var version, transitions, handovers int
	if err := conn.QueryRow(ctx, `SELECT epoch,schema_version,writer_generation,
	 (SELECT count(*) FROM public.writer_transitions),
	 (SELECT count(*) FROM public.writer_handover_receipts)
	 FROM public.controller_identity WHERE singleton`).Scan(&epoch, &version, &generation, &transitions, &handovers); err != nil ||
		epoch != "epoch-a" || version != 1 || generation != "" || transitions != 0 || handovers != 0 {
		t.Fatal("fixture is not the ordinary empty writer-metadata source")
	}
	// Only this exact disposable source DB, after all source workers
	// finished. Recreate the observed pre-writer/pre-compact field shape.
	if _, err := conn.Exec(ctx, `DROP TABLE public.writer_handover_receipts;
	DROP TABLE public.writer_transitions;
	ALTER TABLE public.controller_identity DROP COLUMN writer_generation;
	ALTER TABLE public.nodes DROP COLUMN writer_generation, DROP COLUMN contact_generation;
	ALTER TABLE public.telemetry_streams DROP COLUMN retained_head_sha256, DROP COLUMN retained_head_sequence`); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	folder := filepath.Join(dir, "legacy-source")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	material := recoveryRuntimeMaterial(t, folder, epoch, dsn)
	configuration := installRecoveryRuntimeMaterial(t, folder, material)
	archive := filepath.Join(dir, "prewriter-controller.zip")
	args := []string{"backup", "-config", configuration}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"); service != "" {
		args = append(args, "-service", "fixture-native", "-service-file", service)
	}
	compact := append(append([]string{}, args...), "-archive", filepath.Join(folder, "unsupported-compact.zip"), "-history-scope", "without_telemetry_history")
	var out, prompts bytes.Buffer
	err = runRecoveryCommand(ctx, compact, strings.NewReader(""), &out, &prompts)
	if err == nil || !strings.Contains(diagnostic.Describe(err).String(), "use a full backup") {
		t.Fatal("legacy compact backup must give the existing full-backup alternative", diagnostic.Describe(err))
	}
	if _, err := os.Stat(filepath.Join(folder, "unsupported-compact.zip")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed compact backup unexpectedly published an archive")
	}
	full := operatorJSON(t, ctx, false, append(args, "-archive", archive)...)
	snapshot := operatorField[recovery.Snapshot](t, full, "snapshot")
	if snapshot.SchemaVersion != 1 || snapshot.Epoch != epoch {
		t.Fatal("legacy backup did not preserve actual snapshot identity")
	}
	if _, err := recovery.Inspect(ctx, archive); err != nil {
		t.Fatal(err)
	}
	var changed bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.writer_transitions') IS NOT NULL
	 OR EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND
	 ((table_name='controller_identity' AND column_name='writer_generation') OR
	 (table_name='telemetry_streams' AND column_name='retained_head_sha256')))`).Scan(&changed); err != nil || changed {
		t.Fatal("read-only legacy source backup migrated the schema", diagnostic.Describe(err))
	}
	t.Log("RECOVERY_OPERATOR_PREWRITER_SOURCE_PASS")
}

// Reuse the source-unavailable native fixture (actual old PG snapshot
// plus post-snapshot SQLite state). The old fixture cluster has been
// stopped/removed before this test. Exercise the actual CLI dispatch,
// native restore, durable status, exact retry and local Agent runtime.
// Native engine effects remain separately qualified on installed guests.
func TestNativeRecoveryOperator(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_DIR")
	if dir == "" {
		t.Skip("native source-unavailable fixture required")
	}
	if !filepath.IsAbs(dir) || filepath.Base(dir) != "management" ||
		os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN") != "" {
		t.Fatal("requires exact private source-unavailable recovery fixture")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "source")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source cluster not removed")
	}
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_TARGET_DSN")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil || cfg.ConnConfig.Database != "nodrix_stage_b_test_recovery_restore" ||
		(!filepath.IsAbs(cfg.ConnConfig.Host) && cfg.ConnConfig.Host != "127.0.0.1") {
		t.Fatal("requires dedicated native recovery target")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig)
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	defer conn.Close(context.Background())
	var count int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("target fixture must be empty")
	}
	root := filepath.Join(dir, "operator")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "old-controller.zip")
	legacy := filepath.Join(dir, "prewriter-controller.zip")
	if _, err := os.Stat(legacy); err == nil {
		archive = legacy
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	// Make new independent public identities and an independently selected
	// Controller config. No source DSN or original private key is needed.
	next := recoveryRuntimeMaterial(t, root, "epoch-a", dsn)
	clientDir := filepath.Join(root, "clients")
	if err := os.Mkdir(clientDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"node-a", "node-b"} {
		folder := filepath.Join(clientDir, node)
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		m := recoveryRuntimeMaterial(t, folder, "epoch-a", "unused")
		next.ClientCA = append(next.ClientCA, m.Certificate...)
		m.ClientCA = next.Certificate
		installRecoveryRuntimeMaterial(t, folder, m)
	}
	// Bind a loopback endpoint for the real runtime contact test.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	var raw map[string]any
	if err := json.Unmarshal(next.Config, &raw); err != nil {
		t.Fatal(err)
	}
	raw["listen"] = address
	delete(raw, "telemetry_retention")
	next.Config, _ = json.Marshal(raw)
	cont := installRecoveryRuntimeMaterial(t, root, next)
	configs := map[string]string{}
	for _, node := range []string{"node-a", "node-b"} {
		folder := filepath.Join(clientDir, node)
		p := filepath.Join(folder, "agent.json")
		operatorWriteConfig(t, p, map[string]any{
			"node": node, "epoch": "epoch-a", "journal": filepath.Join(dir, node+".db"),
			"socket": filepath.Join(folder, "agent.sock"), "controller_url": "https://" + address,
			"tls":           map[string]string{"cert": filepath.Join(folder, "cert.pem"), "key": filepath.Join(folder, "key.pem"), "ca": filepath.Join(folder, "ca.pem"), "server_name": "localhost"},
			"request_bytes": 1048576, "request_timeout": "2s", "effect_timeout": "2s", "poll_interval": "100ms", "parallelism": 2,
		})
		configs[node] = p
	}
	plan := filepath.Join(root, "plan.json")
	args := []string{"plan", "-archive", archive, "-config", cont, "-plan", plan, "-agent-config", configs["node-b"]}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"); service != "" {
		args = append(args, "-service", "fixture-target-native", "-service-file", service)
	}
	start := time.Now()
	output := operatorJSON(t, ctx, false, args...)
	generation := operatorField[string](t, output, "writer_generation")
	r := operatorField[recoveryReconciliation](t, output, "report")
	if r.Target == nil || r.Target.NonSystemRelations != 0 || !protocol.ValidDigest(generation) {
		t.Fatal("target plan not observed")
	}
	recoveryFindingFor(t, r, "management_server_tls", "offline_verified")
	recoveryFindingFor(t, r, "management_client_tls", "offline_verified")
	apply := []string{"apply", "-archive", archive, "-config", cont, "-plan", plan, "-scratch", root}
	operatorJSON(t, ctx, true, apply...)
	if _, err := os.Stat(plan + ".restore"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unconfirmed restore created a record")
	}
	if r.Target.Connection.Network == "tcp" {
		// Real native commit; simulate loss of terminal publication only.
		// Prior #39 qualifies real process loss separately. Never re-run
		// the native restore on this already populated destination.
		p, err := readOperatorPlan(plan)
		if err != nil {
			t.Fatal(err)
		}
		result, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, controller.RestoreDatabaseInput{Expected: p.preview(), Target: cfg.ConnConfig, ScratchParent: root, Native: p.Native}, plan+".restore")
		if err != nil || result.State != controller.RestoreIdentityVerified {
			t.Fatal("native commit", err)
		}
		if err := os.Remove(filepath.Join(plan+".restore", "result.json")); err != nil {
			t.Fatal("simulate loss of fixture terminal event", err)
		}
		resume := []string{"resume", "-plan", plan, "-config", cont, "-confirm"}
		blocked := operatorJSON(t, ctx, true, resume...)
		if operatorField[controller.RestoreIdentityObservation](t, blocked, "reconciliation").State != controller.RestoreIdentityMatches {
			t.Fatal("uncertain native result not independently observed")
		}
		var epoch string
		if err := conn.QueryRow(ctx, "SELECT epoch FROM public.controller_identity WHERE singleton").Scan(&epoch); err != nil || epoch != "epoch-a" {
			t.Fatal("fixture independent native state inspection", err)
		}
		output = operatorJSON(t, ctx, false, append(resume, "-accept-reconciled")...)
	} else {
		output = operatorJSON(t, ctx, false, append(apply, "-confirm")...)
	}
	if transition := operatorField[controller.WriterTransition](t, output, "transition"); transition.State != "prepared" || transition.Generation != generation {
		t.Fatal("selected writer not prepared")
	}
	t.Logf("RECOVERY_OPERATOR_RESTORE_PASS elapsed_ms=%d", time.Since(start).Milliseconds())
	operatorJSON(t, ctx, true, append(apply, "-confirm")...)
	resume := operatorJSON(t, ctx, false, "resume", "-plan", plan, "-config", cont, "-confirm")
	if operatorField[controller.WriterTransition](t, resume, "transition").State != "already_prepared" {
		t.Fatal("resume not idempotent")
	}
	status := func() controller.RecoveryWriterStatus {
		t.Helper()
		return operatorField[controller.RecoveryWriterStatus](t, operatorJSON(t, ctx, false, "status", "-plan", plan, "-config", cont), "writer")
	}
	nodeState := func(s controller.RecoveryWriterStatus, node string) string {
		for _, n := range s.Nodes {
			if n.Node == node {
				return n.State
			}
		}
		return "missing"
	}
	keyPath := filepath.Join(root, "key.pem")
	if err := os.Rename(keyPath, keyPath+".held"); err != nil {
		t.Fatal(err)
	}
	observedWithoutKey := status()
	if err := os.Rename(keyPath+".held", keyPath); err != nil {
		t.Fatal(err)
	}
	if observedWithoutKey.State != "prepared" {
		t.Fatal("read-only status unexpectedly depended on private TLS key")
	}
	if s := status(); s.State != "prepared" || nodeState(s, "node-a") != "not_admitted" || nodeState(s, "node-unreachable") != "not_admitted" || nodeState(s, "node-revoked") != "revoked" {
		t.Fatal("restored eligibility or stale contact incorrectly reported")
	}
	for _, node := range []string{"node-a", "node-b"} {
		beforeBackup := filepath.Join(root, node+"-before-binding")
		backup := operatorJSON(t, ctx, false, "node", "backup", "-config", configs[node], "-artifact", beforeBackup)
		components := operatorField[[]recovery.AgentStateComponent](t, backup, "components")
		if len(components) == 0 || components[0].SchemaVersion == 3 {
			t.Fatal("offline node backup unexpectedly bound the journal")
		}
		artifact := filepath.Join(root, node+"-bound")
		prepare := []string{"node", "prepare", "-config", configs[node], "-controller-cert", filepath.Join(root, "cert.pem"), "-controller-client-ca", filepath.Join(root, "ca.pem"), "-artifact", artifact, "-confirm"}
		operatorJSON(t, ctx, true, append(append([]string{}, prepare...), "-writer-generation", protocol.Digest([]byte("wrong")))...)
		if node == "node-a" {
			j, err := agent.Open(ctx, filepath.Join(dir, node+".db"), node, "epoch-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			operatorJSON(t, ctx, true, prepare...)
			j.Close()
		}
		prepared := operatorJSON(t, ctx, false, append(prepare, "-writer-generation", generation)...)
		digest := operatorField[string](t, prepared, "manifest_sha256")
		reopened := operatorJSON(t, ctx, false, "node", "status", "-artifact", artifact)
		if operatorField[string](t, reopened, "state") != "manifest_observed" || operatorField[string](t, reopened, "manifest_sha256") != digest {
			t.Fatal("cannot recover published manifest selection after lost response")
		}
		admit := []string{"node", "admit", "-plan", plan, "-config", cont, "-artifact", artifact, "-client-cert", filepath.Join(clientDir, node, "cert.pem"), "-scratch", root, "-confirm"}
		operatorJSON(t, ctx, true, append(append([]string{}, admit...), "-manifest-sha256", protocol.Digest([]byte("wrong")))...)
		admit = append(admit, "-manifest-sha256", digest)
		if operatorField[string](t, operatorJSON(t, ctx, false, admit...), "state") != "admitted" {
			t.Fatal("node admission did not commit")
		}
		if operatorField[string](t, operatorJSON(t, ctx, false, admit...), "state") != "already_admitted" {
			t.Fatal("exact retry did not reconcile admission")
		}
		if node == "node-a" && nodeState(status(), "node-b") != "not_admitted" {
			t.Fatal("partial node admission enabled unselected node")
		}
	}
	if s := status(); nodeState(s, "node-b") != "admitted_no_contact" || nodeState(s, "node-unreachable") != "not_admitted" {
		t.Fatal("admission was incorrectly equated with actual contact")
	}
	// Run the real Controller/Agent service functions using the exact
	// prepared configs. Only node B has no synthetic engine history.
	runCtx, stop := context.WithCancel(ctx)
	contDone := make(chan error, 1)
	agentDone := make(chan error, 1)
	go func() { contDone <- runController(runCtx, cont) }()
	go func() { agentDone <- runAgent(runCtx, configs["node-b"]) }()
	defer func() {
		stop()
		for _, done := range []chan error{contDone, agentDone} {
			select {
			case err := <-done:
				if err != nil {
					t.Error("runtime shutdown", diagnostic.Describe(err))
				}
			case <-time.After(10 * time.Second):
				t.Error("runtime shutdown unverified")
			}
		}
	}()
	deadline := time.Now().Add(15 * time.Second)
	for nodeState(status(), "node-b") != "contact_observed" {
		if time.Now().After(deadline) {
			t.Fatal("real mTLS Agent did not contact new writer")
		}
		time.Sleep(100 * time.Millisecond)
	}
	recovered := filepath.Join(root, "recovered.zip")
	refs := []recovery.ExternalReference{{Scope: recovery.ReferenceCASigning, Locator: "private-fixture-opaque-locator"}}
	refPath := filepath.Join(root, "references.json")
	operatorWriteConfig(t, refPath, refs)
	backupArgs := []string{"backup", "-config", cont, "-archive", recovered, "-references", refPath}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"); service != "" {
		backupArgs = append(backupArgs, "-service", "fixture-target-native", "-service-file", service)
	}
	backup := operatorJSON(t, ctx, false, backupArgs...)
	if operatorField[recovery.Snapshot](t, backup, "snapshot").SchemaVersion != 2 {
		t.Fatal("new writer backup identity not preserved")
	}
	_, recoveredMaterial, err := recovery.InspectMaterial(ctx, recovered)
	if err != nil || len(recoveredMaterial.References) != 1 || recoveredMaterial.References[0] != refs[0] {
		t.Fatal("selected external reference did not survive native backup", err)
	}
	t.Log("RECOVERY_OPERATOR_NATIVE_PASS")
}
