package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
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

// Exercise the existing local operator backup/status commands. Native
// handoff functionality and staging are covered with real HPKE in agent.
func TestRecoveryOperatorLocalHandoffBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	journal := filepath.Join(dir, "actual.db")
	j, err := agent.Open(ctx, journal, "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	j.Close()
	private := journal + ".handoffs"
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	data := []byte("private-handoff-fixture-not-for-output")
	if err := os.WriteFile(filepath.Join(private, "original"), data, 0600); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "agent.json")
	raw, err := json.Marshal(map[string]string{"node": "node-a", "epoch": "epoch-a", "journal": journal})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, raw, 0600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "backup")
	out := operatorJSON(t, ctx, false, "node", "backup", "-config", config, "-artifact", archive)
	if operatorField[int](t, out, "format_version") != 2 {
		t.Fatal("local backup omitted handoff")
	}
	m, err := recovery.ReadAgentStateManifest(ctx, archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := recovery.CheckAgentStateSnapshotLayout(ctx, archive, m); err != nil {
		t.Fatal(err)
	}
	status := operatorJSON(t, ctx, false, "node", "status", "-artifact", archive)
	for _, result := range []map[string]json.RawMessage{out, status} {
		for _, value := range result {
			if bytes.Contains(value, data) {
				t.Fatal("private bytes in command output")
			}
		}
	}
	staged := filepath.Join(dir, "stage")
	if err := agent.StageOfflineState(ctx, archive, staged, m); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(staged, recovery.AgentHandoffMember, "original"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("local backup could not be staged", err)
	}
}

// Re-exec the test binary only to exercise the real CLI entry point and
// its OS-signal context with a pipe deliberately kept open.
func TestRecoveryPromptSubprocess(t *testing.T) {
	if os.Getenv("NODRIX_TEST_RECOVERY_PROMPT_CHILD") != "1" {
		return
	}
	os.Args = []string{"nodrix", "recovery"}
	main()
	os.Exit(0)
}

type recoveryPromptObserver struct {
	buf    bytes.Buffer
	prompt string
	ready  chan struct{}
	once   sync.Once
}

func (w *recoveryPromptObserver) Write(data []byte) (int, error) {
	n, err := w.buf.Write(data)
	if strings.Contains(w.buf.String(), w.prompt) {
		w.once.Do(func() { close(w.ready) })
	}
	return n, err
}

func TestRecoveryIdlePromptCancellation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, prompt string
		signal       os.Signal
		confirm      bool
	}{
		{"idle-menu", "Select: ", os.Interrupt, false},
		{"idle-confirmation", "Confirm selected operation", syscall.SIGTERM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			dir := t.TempDir()
			plan := filepath.Join(dir, "not-executed")
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestRecoveryPromptSubprocess$")
			cmd.Env = append(os.Environ(), "NODRIX_TEST_RECOVERY_PROMPT_CHILD=1")
			cmd.Dir = dir
			var stdout bytes.Buffer
			observer := &recoveryPromptObserver{prompt: tc.prompt, ready: make(chan struct{})}
			cmd.Stdout, cmd.Stderr = &stdout, observer
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			if tc.confirm {
				if _, err := stdin.Write([]byte("2\nunused.zip\nunused.json\n" + plan + "\n")); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-observer.ready:
			case <-ctx.Done():
				t.Fatal("expected prompt never appeared")
			}
			if err := cmd.Process.Signal(tc.signal); err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			waited = true
			var exit *exec.ExitError
			if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 1 ||
				!strings.Contains(observer.buf.String(), `"class":"canceled"`) {
				t.Fatalf("signal did not cancel idle CLI while stdin remained open: %v", err)
			}
			if stdout.Len() != 0 {
				t.Fatal("idle cancellation emitted a recovery effect result")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("idle cancellation left a recovery effect")
			}
		})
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

	// On this exact disposable database only, create a native snapshot
	// with an unsupported Controller identity. Its format, bytes, and
	// declared schema are valid, but this runtime cannot activate it.
	const unsupported = 31
	if controller.SupportsControllerSchema(unsupported) {
		t.Fatal("update unsupported fixture when runtime capability changes")
	}
	if _, err := conn.Exec(ctx, `ALTER TABLE public.controller_identity DROP CONSTRAINT controller_identity_schema_version_check;
	ALTER TABLE public.controller_identity ADD COLUMN writer_generation text NOT NULL DEFAULT ''`); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	if _, err := conn.Exec(ctx, "UPDATE public.controller_identity SET schema_version=$1 WHERE singleton", unsupported); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	incompatible := filepath.Join(dir, "incompatible-controller.zip")
	output := operatorJSON(t, ctx, false, append(args, "-archive", incompatible)...)
	if operatorField[recovery.Snapshot](t, output, "snapshot").SchemaVersion != unsupported {
		t.Fatal("incompatible native backup not preserved")
	}
	t.Log("RECOVERY_OPERATOR_INCOMPATIBLE_SOURCE_BACKUP_PASS")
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
	wantSourceSchema := 1
	if os.Getenv("NODRIX_TEST_RECOVERY_OPERATOR_ADVANCED") == "1" {
		wantSourceSchema = 15
	}
	if r.Source.Snapshot.SchemaVersion != wantSourceSchema {
		t.Fatalf("operator source schema %d want %d", r.Source.Snapshot.SchemaVersion, wantSourceSchema)
	}
	recoveryFindingFor(t, r, "management_server_tls", "offline_verified")
	recoveryFindingFor(t, r, "management_client_tls", "offline_verified")
	if r.Target.Connection.Network == "unix" {
		testUnsupportedOperatorSchema(t, ctx, conn, dir, root, cont, plan)
	}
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
	if before := operatorField[controller.RecoveryWriterStatus](t, output, "writer_before"); before.State != "not_prepared" {
		t.Fatalf("restored unbound schema %d misobserved: %s", wantSourceSchema, before.State)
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
	stopped := false
	stopRuntime := func() {
		if stopped {
			return
		}
		stopped = true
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
	}
	defer stopRuntime()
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
	if operatorField[recovery.Snapshot](t, backup, "snapshot").SchemaVersion != wantSourceSchema+1 {
		t.Fatal("new writer backup identity not preserved")
	}
	_, recoveredMaterial, err := recovery.InspectMaterial(ctx, recovered)
	if err != nil || len(recoveredMaterial.References) != 1 || recoveredMaterial.References[0] != refs[0] {
		t.Fatal("selected external reference did not survive native backup", err)
	}
	if r.Target.Connection.Network == "unix" {
		stopRuntime()
		if t.Failed() {
			return
		}
		// The existing recovered V2 writer can use the same combined
		// operation on a fresh independently selected database.
		successorDSN := strings.Replace(dsn, "dbname=nodrix_stage_b_test_recovery_restore", "dbname=nodrix_stage_b_test_recovery_successor", 1)
		successorConfig, err := pgxpool.ParseConfig(successorDSN)
		if err != nil || successorConfig.ConnConfig.Database != "nodrix_stage_b_test_recovery_successor" ||
			successorConfig.ConnConfig.Host != filepath.Join(filepath.Dir(dir), "target", "pgsock") {
			t.Fatal("expected independently provisioned fixture successor")
		}
		successorRoot := filepath.Join(root, "successor")
		if err := os.Mkdir(successorRoot, 0700); err != nil {
			t.Fatal(err)
		}
		successorMaterial := recoveryRuntimeMaterial(t, successorRoot, "epoch-a", successorDSN)
		successorController := installRecoveryRuntimeMaterial(t, successorRoot, successorMaterial)
		successorPlan := filepath.Join(successorRoot, "plan.json")
		planned := operatorJSON(t, ctx, false, "plan", "-archive", recovered, "-config", successorController, "-plan", successorPlan)
		nextGeneration := operatorField[string](t, planned, "writer_generation")
		if nextGeneration == generation || !protocol.ValidDigest(nextGeneration) {
			t.Fatal("successor writer must be fresh")
		}
		result := operatorJSON(t, ctx, false, "apply", "-archive", recovered, "-config", successorController, "-plan", successorPlan, "-scratch", successorRoot, "-confirm")
		if before := operatorField[controller.RecoveryWriterStatus](t, result, "writer_before"); before.State != "successor_not_prepared" {
			t.Fatal("restored predecessor misobserved", before.State)
		}
		next := operatorField[controller.WriterTransition](t, result, "transition")
		if next.State != "prepared" || next.PredecessorKey != generation || next.Generation != nextGeneration {
			t.Fatal("supported V2 source did not prepare the actual successor")
		}
		repeat := operatorJSON(t, ctx, false, "resume", "-plan", successorPlan, "-config", successorController, "-confirm")
		if operatorField[controller.WriterTransition](t, repeat, "transition").State != "already_prepared" {
			t.Fatal("successor resume not idempotent")
		}
		t.Log("RECOVERY_OPERATOR_V2_SUCCESSOR_PASS")
	}
	t.Log("RECOVERY_OPERATOR_NATIVE_PASS")
}

// Reuse the real native incompatible archive and the actual independent,
// empty fixture destination. Simulate an older executable's accepted plan
// and prove that the current guard acts before the native child or intent.
func testUnsupportedOperatorSchema(t *testing.T, ctx context.Context, conn *pgx.Conn, dir, root, cont, supportedPlan string) {
	t.Helper()
	archive := filepath.Join(dir, "incompatible-controller.zip")
	before, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	m, material, err := recovery.InspectMaterial(ctx, archive)
	if err != nil || controller.SupportsControllerSchema(m.Snapshot.SchemaVersion) {
		t.Fatal("expected integrity-valid unsupported archive", err)
	}
	offline := operatorJSON(t, ctx, false, "plan", "-archive", archive)
	if operatorField[string](t, offline, "state") != "source_inspected" {
		t.Fatal("offline inspection not available")
	}
	recoveryFindingFor(t, operatorField[recoveryReconciliation](t, offline, "report"), "writer_preparation_schema", "unsupported")
	plan := filepath.Join(root, "incompatible-plan.json")
	var out, prompts bytes.Buffer
	err = runRecoveryCommand(ctx, []string{"plan", "-archive", archive, "-config", cont, "-plan", plan}, strings.NewReader(""), &out, &prompts)
	if err == nil || diagnostic.Describe(err).Stage != "recovery.operator.writer_schema" {
		t.Fatal("incompatible planning did not report capability", diagnostic.Describe(err))
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	report := operatorField[recoveryReconciliation](t, result, "report")
	if operatorField[string](t, result, "state") != "not_published" || report.Target != nil {
		t.Fatal("incompatible plan proceeded to target observation")
	}
	recoveryFindingFor(t, report, "writer_preparation_schema", "unsupported")
	if _, err := os.Stat(plan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("incompatible plan published")
	}

	p, err := readOperatorPlan(supportedPlan)
	if err != nil {
		t.Fatal(err)
	}
	p.Report.Source = m
	p.SourceCertificate = material.Certificate
	probe := filepath.Join(root, "restore-execution-probe")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nprintf started > \"$0.started\"\nexit 23\n"), 0700); err != nil {
		t.Fatal(err)
	}
	p.Native.Executable = probe
	if err := publishOperatorPlan(plan, p); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"apply", "resume"} {
		out.Reset()
		prompts.Reset()
		args := []string{action, "-plan", plan, "-config", cont, "-confirm"}
		if action == "apply" {
			args = append(args, "-archive", archive, "-scratch", root)
		}
		err := runRecoveryCommand(ctx, args, strings.NewReader(""), &out, &prompts)
		if err == nil || diagnostic.Describe(err).Stage != "recovery.operator.writer_schema" {
			t.Fatal(action, "did not recheck old accepted plan", diagnostic.Describe(err))
		}
	}
	for _, path := range []string{plan + ".restore", probe + ".started"} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("incompatible recovery entered native effect path", path)
		}
	}
	var count int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("incompatible recovery changed destination", err)
	}
	after, err := os.ReadFile(archive)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("incompatible recovery changed original archive", err)
	}
	t.Log("RECOVERY_OPERATOR_UNSUPPORTED_SCHEMA_NO_EFFECT_PASS")
}
