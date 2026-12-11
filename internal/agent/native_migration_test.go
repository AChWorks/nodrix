package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// A durable synthetic native-state fixture. This tests the actual Journal
// transaction, authority and recovery boundary, not Linux service behavior.
// The installed FRP acceptance separately uses real native adapters.
type migrationFixtureState struct {
	Binding engine.NativeVersionBinding
	Exact   bool
}
type migrationFixtureControl struct {
	mode                        string
	applied, prepared, repaired int
	ensures                     atomic.Int32
}
type migrationFixture struct {
	root     string
	selected engine.NativeArtifactSelection
	choices  []engine.NativeArtifactSelection
	control  *migrationFixtureControl
}

func migrationFixtureSelection(label string) engine.NativeArtifactSelection {
	return engine.NativeArtifactSelection{
		Binary:         "/fixture/" + label + "/engine",
		Digest:         protocol.Digest([]byte("binary-" + label)),
		Template:       "/fixture/" + label + "@.service",
		TemplateDigest: protocol.Digest([]byte("template-" + label)),
	}
}
func newMigrationFixture(root string) migrationFixture {
	old, next := migrationFixtureSelection("old"), migrationFixtureSelection("next")
	return migrationFixture{root: root, selected: old, choices: []engine.NativeArtifactSelection{old, next}, control: &migrationFixtureControl{}}
}
func migrationResource(name string, port string) protocol.Resource {
	return protocol.Resource{Engine: "backhaul", Instance: name, Backhaul: &protocol.Backhaul{
		Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:" + port, Entry: "127.0.0.2:" + port, Backend: "127.0.0.1:9981", Credential: "fixture"}}
}
func (a migrationFixture) NativeBinding(v protocol.Resource) (engine.NativeVersionBinding, error) {
	raw, e := json.Marshal(v)
	unit := filepath.Base(a.selected.Template) + v.Instance
	return engine.NativeVersionBinding{Selection: a.selected, Resource: v.Key(), Spec: protocol.Digest(raw), Directory: filepath.Join(a.root, v.Instance), Unit: unit, OwnerUnit: unit, UID: 65534, GID: 65534}, e
}
func (a migrationFixture) NativeChoices(protocol.Resource) ([]engine.NativeArtifactSelection, error) {
	return a.choices, nil
}
func (a migrationFixture) SelectNative(_ protocol.Resource, s engine.NativeArtifactSelection) (engine.NativeVersionAdapter, error) {
	a.selected = s
	return a, nil
}
func (a migrationFixture) path(v protocol.Resource) string {
	return filepath.Join(a.root, "state-"+v.Instance+".json")
}
func (a migrationFixture) read(v protocol.Resource) (migrationFixtureState, error) {
	var s migrationFixtureState
	raw, e := os.ReadFile(a.path(v))
	if e != nil {
		return s, e
	}
	e = json.Unmarshal(raw, &s)
	return s, e
}
func (a migrationFixture) write(v protocol.Resource, s migrationFixtureState) error {
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	f, e := os.OpenFile(a.path(v), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(raw)
	return errors.Join(e, f.Sync(), f.Close())
}
func (a migrationFixture) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	s, e := a.read(v)
	if errors.Is(e, os.ErrNotExist) {
		return engine.Observation{Exact: true}, nil
	}
	if e != nil {
		return engine.Observation{}, e
	}
	b, e := a.NativeBinding(v)
	if e != nil || s.Binding != b {
		return engine.Observation{}, errors.Join(engine.ErrForeign, e)
	}
	return engine.Observation{Present: true, Owned: true, Exact: s.Exact}, nil
}
func (a migrationFixture) Ensure(_ context.Context, v protocol.Resource) error {
	a.control.ensures.Add(1)
	b, e := a.NativeBinding(v)
	if e != nil {
		return e
	}
	return a.write(v, migrationFixtureState{b, true})
}
func (a migrationFixture) Repair(ctx context.Context, v protocol.Resource) error {
	a.control.repaired++
	return a.Ensure(ctx, v)
}
func (a migrationFixture) Remove(_ context.Context, v protocol.Resource) error {
	return os.Remove(a.path(v))
}
func (a migrationFixture) Claims(v protocol.Resource) []string {
	if v.Engine == "frp" {
		return (engine.FRP{}).Claims(v)
	}
	return (engine.Backhaul{}).Claims(v)
}

func (a migrationFixture) PrepareNativeMigration(ctx context.Context, v protocol.Resource, target engine.NativeArtifactSelection) (engine.NativeMigrationPlan, error) {
	a.control.prepared++
	o, e := a.Inspect(ctx, v)
	if e != nil || !o.Present || !o.Owned {
		return engine.NativeMigrationPlan{}, errors.Join(engine.ErrForeign, e)
	}
	from, e := a.NativeBinding(v)
	if e != nil {
		return engine.NativeMigrationPlan{}, e
	}
	a.selected = target
	to, e := a.NativeBinding(v)
	if e != nil {
		return engine.NativeMigrationPlan{}, e
	}
	raw, e := json.Marshal(map[string]any{"Source": from, "Target": to, "Before": map[string]any{
		"Dev": 1, "Ino": 1, "Marker": map[string]any{"Resource": from.Resource, "Spec": from.Spec,
			"Binary": from.Selection.Digest, "Unit": from.OwnerUnit, "Config": protocol.Digest([]byte("synthetic snapshot"))}}})
	var p engine.NativeMigrationPlan
	if e != nil {
		return p, e
	}
	e = json.Unmarshal(raw, &p)
	return p, e
}
func (a migrationFixture) ApplyNativeMigration(_ context.Context, v protocol.Resource, p engine.NativeMigrationPlan) error {
	a.control.applied++
	switch a.control.mode {
	case "crash-before":
		os.Exit(73)
	case "crash-source-stopped":
		if e := a.write(v, migrationFixtureState{p.Source, false}); e != nil {
			return e
		}
		os.Exit(73)
	case "crash-target-stopped":
		if e := a.write(v, migrationFixtureState{p.Target, false}); e != nil {
			return e
		}
		os.Exit(73)
	}
	if e := a.write(v, migrationFixtureState{p.Target, true}); e != nil {
		return e
	}
	if a.control.mode == "crash-target-running" {
		os.Exit(73)
	}
	if a.control.mode == "lost" {
		return errors.New("synthetic lost effect response")
	}
	return nil
}
func (a migrationFixture) ObserveNativeMigration(_ context.Context, v protocol.Resource, p engine.NativeMigrationPlan) (engine.NativeVersionBinding, engine.Observation, error) {
	if a.control.mode == "lost" || a.control.mode == "unknown" {
		return engine.NativeVersionBinding{}, engine.Observation{}, errors.New("synthetic readback unavailable")
	}
	s, e := a.read(v)
	if e != nil || (s.Binding != p.Source && s.Binding != p.Target) {
		return engine.NativeVersionBinding{}, engine.Observation{}, errors.Join(engine.ErrForeign, e)
	}
	return s.Binding, engine.Observation{Present: true, Owned: true, Exact: s.Exact}, nil
}
func openMigrationJournal(t *testing.T, path string, a migrationFixture) *Journal {
	t.Helper()
	j, e := Open(context.Background(), path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func migrationCommand(t *testing.T, j *Journal, id string, v protocol.Resource, from, to engine.NativeArtifactSelection, fence int64) protocol.Command {
	t.Helper()
	c := cmd(id, protocol.EngineMigrateAction, v, fence)
	c.WriterGeneration = j.writerGeneration
	c.EngineMigration = &protocol.EngineMigration{From: from.ID(), To: to.ID(), Revision: repairToken(t, context.Background(), j, v)}
	return c
}
func verifyMigrationSelection(t *testing.T, j *Journal, v protocol.Resource, want engine.NativeArtifactSelection) {
	t.Helper()
	status, e := j.Status(context.Background(), v.Key())
	if e != nil {
		t.Fatal(e)
	}
	info, ok := status["engine_selection"].(map[string]any)
	if !ok || info["selected"] != want.ID() {
		t.Fatal("unexpected effective selection", status)
	}
	raw, _ := json.Marshal(status)
	if strings.Contains(string(raw), "/fixture/") || strings.Contains(string(raw), "synthetic snapshot") {
		t.Fatal("local paths or private proof leaked to status")
	}
}
func TestNativeMigrationJournalAuthorityAndLifecycle(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	a := newMigrationFixture(root)
	j := openMigrationJournal(t, path, a)
	defer func() { j.Close() }()
	v, sibling := migrationResource("selected", "39701"), migrationResource("sibling", "39702")
	old, next := a.choices[0], a.choices[1]
	execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
	assertSQLiteVersion(t, j.db, 2)
	verifyMigrationSelection(t, j, v, old)
	c := migrationCommand(t, j, "first-migration", v, old, next, 0)
	tx, e := j.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = insertOperation(ctx, tx, c, "remote", "pending"); e != nil {
		t.Fatal(e)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	assertSQLiteVersion(t, j.db, 2)
	bad := c
	bad.ID = "unknown-target"
	m := *c.EngineMigration
	m.To = protocol.Digest([]byte("unconfigured target"))
	bad.EngineMigration = &m
	execute(t, j, bad, "remote", "rejected")
	if a.control.prepared != 0 || a.control.applied != 0 {
		t.Fatal("unadmitted target reached native effect")
	}
	assertSQLiteVersion(t, j.db, journalNativeMigration)
	denied := c
	denied.ID = "denied"
	if _, e = j.Execute(ctx, denied, "remote", func(protocol.Command) error { return errors.New("fixture grant denied") }); e == nil {
		t.Fatal("denied migration admitted")
	}
	if a.control.applied != 0 {
		t.Fatal("denied grant invoked native migration")
	}
	r := execute(t, j, c, "remote", "verified")
	if r.ValidateFor(c, "remote") != nil || r.Observed != "present" || a.control.applied != 1 {
		t.Fatal(r)
	}
	if again := execute(t, j, c, "remote", "verified"); !again.Equal(r) || a.control.applied != 1 {
		t.Fatal("duplicate effect")
	}
	verifyMigrationSelection(t, j, v, next)
	verifyMigrationSelection(t, j, sibling, old)
	// The persisted selection must override the unchanged local default
	// for all subsequent ordinary operations and after actual SQLite reopen.
	j.Close()
	j = openMigrationJournal(t, path, a)
	verifyMigrationSelection(t, j, v, next)
	execute(t, j, cmd("inspect-after-reopen", "inspect", v, 0), "remote", "verified")
	execute(t, j, cmd("ensure-after-reopen", "ensure", v, 0), "remote", "verified")
	if a.control.applied != 1 {
		t.Fatal("migration replayed")
	}
	stale := migrationCommand(t, j, "stale-revision", v, next, old, 0)
	m = *stale.EngineMigration
	m.Revision = c.EngineMigration.Revision
	stale.EngineMigration = &m
	execute(t, j, stale, "remote", "rejected")
	execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
	stale = migrationCommand(t, j, "stale-fence", v, next, old, 0)
	execute(t, j, stale, "remote", "rejected")
	stale = migrationCommand(t, j, "remote-while-local", v, next, old, 1)
	execute(t, j, stale, "remote", "rejected")
	rollback := migrationCommand(t, j, "explicit-rollback", v, next, old, 1)
	execute(t, j, rollback, "local", "verified")
	verifyMigrationSelection(t, j, v, old)
	if a.control.applied != 2 {
		t.Fatal("unexpected effects", a.control)
	}
	execute(t, j, cmd("return", "release", v, 1), "local", "verified")
	execute(t, j, cmd("retire", "remove", v, 2), "remote", "verified")
	var n int
	if e = j.db.QueryRow("SELECT count(*) FROM native_engine_selections WHERE resource=?", v.Key()).Scan(&n); e != nil || n != 0 {
		t.Fatal("retired selection retained", n, e)
	}
	execute(t, j, cmd("recreate", "ensure", v, 2), "remote", "verified")
	verifyMigrationSelection(t, j, v, old)
	execute(t, j, cmd("sibling-check", "inspect", sibling, 0), "remote", "verified")
}

func TestNativeMigrationCrashHelper(t *testing.T) {
	root := os.Getenv("NODRIX_NATIVE_MIGRATION_CRASH_ROOT")
	if root == "" {
		t.Skip("subprocess helper")
	}
	a := newMigrationFixture(root)
	a.control.mode = os.Getenv("NODRIX_NATIVE_MIGRATION_CRASH_MODE")
	j := openMigrationJournal(t, filepath.Join(root, "journal.db"), a)
	defer j.Close()
	v := migrationResource("selected", "39711")
	c := migrationCommand(t, j, "interrupted", v, a.choices[0], a.choices[1], 0)
	_, _ = j.Execute(context.Background(), c, "remote", nil)
	t.Fatal("expected actual executor exit after durable admission")
}
func TestNativeMigrationJournalCrashRecovery(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"crash-before", "crash-source-stopped", "crash-target-stopped", "crash-target-running"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			a := newMigrationFixture(root)
			v := migrationResource("selected", "39711")
			sibling := migrationResource("sibling", "39712")
			j := openMigrationJournal(t, path, a)
			execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
			execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
			c := migrationCommand(t, j, "interrupted", v, a.choices[0], a.choices[1], 0)
			j.Close()
			checkPreMigrationReader(t, path, 0)
			child := exec.Command(os.Args[0], "-test.run=^TestNativeMigrationCrashHelper$")
			child.Env = append(os.Environ(), "NODRIX_NATIVE_MIGRATION_CRASH_ROOT="+root, "NODRIX_NATIVE_MIGRATION_CRASH_MODE="+mode)
			output, e := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(e, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("expected executor crash: %v %s", e, output)
			}
			type persisted struct {
				Command, Plan, State, Receipt, Pending, Fingerprint string
				Version                                             int
			}
			read := func(p string) persisted {
				t.Helper()
				db, e := sql.Open("sqlite", sqliteRecoveryURI(p, "ro", false))
				if e != nil {
					t.Fatal(e)
				}
				defer db.Close()
				var s persisted
				if e = db.QueryRow("PRAGMA user_version").Scan(&s.Version); e != nil {
					t.Fatal(e)
				}
				if e = db.QueryRow(`SELECT hex(o.command),hex(m.plan),o.state,coalesce(hex(o.receipt),''),r.pending,o.fingerprint
FROM operations o JOIN native_engine_migrations m ON m.operation=o.id
JOIN resources r ON r.pending=o.id WHERE o.id='remote:interrupted'`).Scan(&s.Command, &s.Plan, &s.State, &s.Receipt, &s.Pending, &s.Fingerprint); e != nil {
					t.Fatal(e)
				}
				return s
			}
			before := read(path)
			if before.Version != journalNativeMigration || before.Plan == "" || before.State != "pending" || before.Receipt != "" || before.Pending != "remote:interrupted" || before.Fingerprint != c.Fingerprint() {
				t.Fatal(before)
			}
			checkPreMigrationReader(t, path, journalNativeMigration)
			if after := read(path); after != before {
				t.Fatal("old reader changed pending state", after, before)
			}
			// Native offline capture/staging preserves the exact new record.
			backup := filepath.Join(root, "backup")
			m, e := BackupOfflineState(ctx, path, "node-a", "epoch-a", backup)
			if e != nil || m.Components[0].SchemaVersion != journalNativeMigration {
				t.Fatal(m, e)
			}
			staged := filepath.Join(root, "staged")
			if e = StageOfflineState(ctx, backup, staged, m); e != nil {
				t.Fatal(e)
			}
			if after := read(filepath.Join(staged, recovery.AgentJournalMember)); after != before {
				t.Fatal("staging changed exact migration record", after, before)
			}
			j = openMigrationJournal(t, path, a)
			defer j.Close()
			execute(t, j, c, "remote", "uncertain")
			execute(t, j, cmd("pending-remove", "remove", v, 0), "remote", "rejected")
			execute(t, j, cmd("pending-take", "takeover", v, 0), "local", "rejected")
			execute(t, j, cmd("independent", "inspect", sibling, 0), "remote", "verified")
			// Unknown actual state never releases the pending reference.
			a.control.mode = "unknown"
			execute(t, j, cmd("unknown-reconcile", "reconcile", v, 0), "local", "rejected")
			status, e := j.Status(ctx, v.Key())
			if e != nil || status["pending"] != "interrupted" {
				t.Fatal(status, e)
			}
			a.control.mode = ""
			execute(t, j, cmd("exact-reconcile", "reconcile", v, 0), "local", "verified")
			want := a.choices[0]
			result := "rejected"
			if strings.Contains(mode, "target") {
				want = a.choices[1]
			}
			if mode == "crash-target-running" {
				result = "verified"
			}
			execute(t, j, c, "remote", result)
			verifyMigrationSelection(t, j, v, want)
			if a.control.applied != 0 {
				t.Fatal("reconciliation replayed native migration")
			}
			if strings.Contains(mode, "stopped") {
				repair := cmd("explicit-repair", "repair", v, 0)
				repair.RepairRevision = repairToken(t, ctx, j, v)
				execute(t, j, repair, "remote", "verified")
				if a.control.repaired != 1 {
					t.Fatal("partial owned snapshot not repairable")
				}
			}
			execute(t, j, cmd("inspect-recovered", "inspect", v, 0), "remote", "verified")
			execute(t, j, cmd("retire", "remove", v, 0), "remote", "verified")
			execute(t, j, cmd("sibling-retained", "inspect", sibling, 0), "remote", "verified")
			t.Log("NATIVE_MIGRATION_DURABLE_CRASH_PASS", mode)
		})
	}
}

func TestNativeMigrationWriterBindingSchema(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	a := newMigrationFixture(root)
	v := migrationResource("selected", "39721")
	j := openMigrationJournal(t, path, a)
	execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
	j.Close()
	generation := protocol.Digest([]byte("migration-bound"))
	if _, e := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", generation); e != nil {
		t.Fatal(e)
	}
	j = openMigrationJournal(t, path, a)
	assertSQLiteVersion(t, j.db, 3)
	c := migrationCommand(t, j, "bound-migration", v, a.choices[0], a.choices[1], 0)
	execute(t, j, c, "remote", "verified")
	assertSQLiteVersion(t, j.db, journalNativeMigrationBound)
	j.Close()
	checkPreMigrationReader(t, path, journalNativeMigrationBound)
	j = openMigrationJournal(t, path, a)
	if j.writerGeneration != generation {
		t.Fatal("lost writer binding")
	}
	verifyMigrationSelection(t, j, v, a.choices[1])
	j.Close()
	backup := filepath.Join(root, "backup")
	next := protocol.Digest([]byte("migration-bound-successor"))
	b, m, e := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", backup, generation, next)
	if e != nil || b.Generation != next || m.Components[0].SchemaVersion != journalNativeMigrationBound {
		t.Fatal(b, m, e)
	}
	j = openMigrationJournal(t, path, a)
	defer j.Close()
	if j.writerGeneration != next {
		t.Fatal("lost new writer binding")
	}
	verifyMigrationSelection(t, j, v, a.choices[1])
}

func checkPreMigrationReader(t *testing.T, path string, incompatible int) {
	t.Helper()
	reader := os.Getenv("NODRIX_TEST_PRE_MIGRATION_SQLITE_READER")
	if reader == "" {
		return
	}
	out, err := exec.Command(reader, "journal", path).CombinedOutput()
	if incompatible == 0 {
		if err != nil {
			t.Fatalf("previous reader rejected compatible journal: %v %s", err, out)
		}
		return
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(out), fmt.Sprintf("unsupported SQLite schema %d", incompatible)) {
		t.Fatalf("previous reader did not reject incompatible retained state: %v %s", err, out)
	}
	t.Logf("PRE_MIGRATION_READER_REJECT_PASS schema=%d", incompatible)
}
