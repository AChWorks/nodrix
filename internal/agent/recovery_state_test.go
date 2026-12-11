package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func recoveryResources() (protocol.Resource, protocol.Resource) {
	return link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30"),
		link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
}

func TestOfflineStateCrashHelper(t *testing.T) {
	root := os.Getenv("NODRIX_OFFLINE_STATE_CRASH_HELPER")
	if root == "" {
		t.Skip("subprocess helper")
	}
	ctx := context.Background()
	path := filepath.Join(root, "custom.sqlite")
	j := open(t, path, crashAdapter{filepath.Join(root, "effect"), true})
	defer j.Close()
	raw, err := json.Marshal(fixtureObservation())
	if err != nil {
		t.Fatal(err)
	}
	s := openSpool(t, path, int64(len(raw)))
	defer s.Close()
	for _, db := range []*sql.DB{j.db, s.db} {
		if _, err := db.ExecContext(ctx, "PRAGMA wal_autocheckpoint=0"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Append(ctx, fixtureObservation()); err != nil {
		t.Fatal(err)
	}
	if p, fresh, send, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{}); err != nil || !fresh || !send || p.Sequence != 1 {
		t.Fatal("prepare exact pending delivery", p, fresh, send, err)
	}
	if err := s.markConflict(ctx); err != nil {
		t.Fatal(err)
	}
	if stats, lost, err := s.Append(ctx, fixtureObservation()); err != nil || !lost || stats.Dropped != 1 {
		t.Fatal("evict pending queue head, retain delivery snapshot", stats, lost, err)
	}
	v, pending := recoveryResources()
	execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
	execute(t, j, cmd("old", "remove", v, 0), "remote", "rejected")
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 2 {
		t.Fatal("fixture outbox", out, err)
	}
	if err := j.MarkSent(ctx, out[1]); err != nil {
		t.Fatal(err)
	}
	// The existing real abrupt-effect boundary exits without either
	// connection closing or the new operation receiving a terminal receipt.
	_, _ = j.Execute(ctx, cmd("crash", "ensure", pending, 0), "remote", nil)
	t.Fatal("expected abrupt effect exit")
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Digest(b)
}

func requireAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected path %s: %v", path, err)
	}
}

func TestOfflineStateCrashRoundTrip(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestOfflineStateCrashHelper$")
	child.Env = append(os.Environ(), "NODRIX_OFFLINE_STATE_CRASH_HELPER="+source)
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("expected abrupt effect exit: %v %s", err, output)
	}
	path := filepath.Join(source, "custom.sqlite")
	original := map[string]string{}
	for _, suffix := range []string{"", "-wal", ".telemetry", ".telemetry-wal"} {
		info, err := os.Stat(path + suffix)
		if err != nil || info.Size() == 0 {
			t.Fatalf("fixture missing committed database/WAL %s: %v", suffix, err)
		}
		original[suffix] = fileDigest(t, path+suffix)
	}
	archive := filepath.Join(root, "snapshot")
	start := time.Now()
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil || !m.TelemetryPresent || len(m.Components) != 2 {
		t.Fatalf("native offline capture: %+v %v", m, err)
	}
	captureElapsed := time.Since(start)
	for suffix, digest := range original {
		if fileDigest(t, path+suffix) != digest {
			t.Fatalf("source database or WAL changed: %s", suffix)
		}
	}
	read, err := recovery.ReadAgentStateManifest(ctx, archive)
	if err != nil || !reflect.DeepEqual(m, read) {
		t.Fatalf("manifest reread: %+v %v", read, err)
	}
	for _, c := range m.Components {
		info, err := os.Stat(filepath.Join(archive, c.Name))
		if err != nil || info.Mode().Perm() != 0600 || c.SchemaVersion != 2 || uint64(info.Size()) != c.Bytes {
			t.Fatalf("private standalone capture %s: %+v %v", c.Name, info, err)
		}
		if fileDigest(t, filepath.Join(archive, c.Name)) != c.SHA256 {
			t.Fatal("capture digest mismatch", c.Name)
		}
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			requireAbsent(t, filepath.Join(archive, c.Name+suffix))
		}
	}
	destination := filepath.Join(root, "candidate")
	start = time.Now()
	if err := StageOfflineState(ctx, archive, destination, read); err != nil {
		t.Fatal(err)
	}
	stageElapsed := time.Since(start)
	for _, c := range m.Components {
		if fileDigest(t, filepath.Join(destination, c.Name)) != c.SHA256 {
			t.Fatal("staged member differs", c.Name)
		}
	}
	// Only the independent staged copy is opened for normal runtime
	// initialization; the original is never restarted in this fixture.
	restoredPath := filepath.Join(destination, recovery.AgentJournalMember)
	j := open(t, restoredPath, crashAdapter{filepath.Join(source, "effect"), false})
	defer j.Close()
	v, pending := recoveryResources()
	status, err := j.Status(ctx, v.Key())
	if err != nil || status["fence"] != int64(1) || status["local_authority"] != true {
		t.Fatalf("lost local fence: %+v %v", status, err)
	}
	r := execute(t, j, cmd("old", "remove", v, 0), "remote", "rejected")
	if r.CurrentFence != 1 || !r.LocalAuthority {
		t.Fatal("stale remote receipt changed", r)
	}
	execute(t, j, cmd("crash", "ensure", pending, 0), "remote", "uncertain")
	status, err = j.Status(ctx, pending.Key())
	if err != nil || status["pending"] != "crash" {
		t.Fatalf("pending resource lost: %+v %v", status, err)
	}
	var claim string
	if err := j.db.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", pending.Link.Local).Scan(&claim); err != nil || claim != pending.Key() {
		t.Fatal("pending claim lost", claim, err)
	}
	foreign := cmd("foreign", "remove", pending, 0)
	foreign.Epoch = "foreign-epoch"
	if _, err := j.Execute(ctx, foreign, "remote", nil); err == nil {
		t.Fatal("foreign epoch admitted on the restored journal")
	}
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 2 || out[0].Command.ID != "take" || out[1].Command.ID != "crash" || out[1].Receipt.State != "uncertain" {
		t.Fatalf("lost pending or ACK frontier: %+v %v", out, err)
	}
	execute(t, j, cmd("reconcile", "reconcile", pending, 0), "local", "verified")
	execute(t, j, cmd("crash", "ensure", pending, 0), "remote", "verified")
	if b, err := os.ReadFile(filepath.Join(source, "effect")); err != nil || string(b) != "verified local effect" {
		t.Fatal("existing effect was not preserved", err)
	}
	raw, _ := json.Marshal(fixtureObservation())
	s := openSpool(t, restoredPath, int64(len(raw)))
	defer s.Close()
	stats, err := s.Stats(ctx)
	if err != nil || stats.LastSequence != 2 || stats.Dropped != 1 || stats.QueuedBytes != int64(len(raw)) {
		t.Fatalf("spool accounting lost: %+v %v", stats, err)
	}
	p, conflicted, exists, err := readDelivery(ctx, s.db)
	if err != nil || !exists || !conflicted || p.Stream != stats.Stream || p.Sequence != 1 || p.PayloadSHA256 != protocol.Digest(raw) || string(p.Observation) != string(raw) {
		t.Fatalf("lost exact conflicted delivery: %+v %v", p, err)
	}
	if _, _, _, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{}); !errors.Is(err, ErrTelemetryReconciliation) {
		t.Fatal("restored conflict no longer latched", err)
	}
	next, ok, err := s.Peek(ctx)
	if err != nil || !ok || next.Sequence != 2 || next.Stream != stats.Stream || string(next.Payload) != string(raw) {
		t.Fatalf("lost queued publication: %+v %v", next, err)
	}
	for _, c := range m.Components {
		if fileDigest(t, filepath.Join(archive, c.Name)) != c.SHA256 {
			t.Fatal("opening candidate modified original snapshot", c.Name)
		}
	}
	t.Logf("native capture %s, verified staging %s, journal=%d bytes spool=%d bytes; both committed WALs, pending effect and conflicted delivery preserved", captureElapsed, stageElapsed, m.Components[0].Bytes, m.Components[1].Bytes)
}

func TestOfflineStateSelectionAndFailures(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "live.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	destination := filepath.Join(root, "snapshot")
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination); diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("active journal conflict not diagnosed", err)
	}
	requireAbsent(t, destination)
	j.Close()
	spool := openSpool(t, path, 10000)
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination); diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("active spool conflict not diagnosed", err)
	}
	requireAbsent(t, destination)
	spool.Close()
	if err := os.Remove(path + ".telemetry"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".telemetry-wal", []byte("orphan fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination); diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("orphan spool sidecar not diagnosed", err)
	}
	requireAbsent(t, destination)
	if err := os.Remove(path + ".telemetry-wal"); err != nil {
		t.Fatal(err)
	}
	foreign, err := OpenTelemetrySpool(ctx, path, "foreign", "epoch-a", 10000)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Close()
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination); err == nil {
		t.Fatal("foreign spool identity captured")
	}
	requireAbsent(t, destination)
	if err := os.Remove(path + ".telemetry"); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupOfflineState(ctx, path, "node-a", "wrong-epoch", destination); err == nil {
		t.Fatal("foreign journal epoch captured")
	}
	requireAbsent(t, destination)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := BackupOfflineState(canceled, path, "node-a", "epoch-a", destination); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation not preserved", err)
	}
	requireAbsent(t, destination)
	original := fileDigest(t, path)
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination)
	if err != nil || m.TelemetryPresent || len(m.Components) != 1 {
		t.Fatal("explicit absent spool capture", m, err)
	}
	requireAbsent(t, filepath.Join(destination, recovery.AgentTelemetryMember))
	if fileDigest(t, path) != original {
		t.Fatal("clean source main changed")
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		requireAbsent(t, path+suffix)
		requireAbsent(t, path+".telemetry"+suffix)
	}
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", destination); err == nil {
		t.Fatal("existing snapshot overwritten")
	}
	acceptedPath := filepath.Join(root, "candidate")
	wrong := m
	wrong.Epoch = "other-epoch"
	if err := StageOfflineState(ctx, destination, acceptedPath, wrong); err == nil {
		t.Fatal("different accepted manifest admitted")
	}
	requireAbsent(t, acceptedPath)
	if err := StageOfflineState(ctx, destination, acceptedPath, m); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, filepath.Join(acceptedPath, recovery.AgentTelemetryMember))
	if err := StageOfflineState(ctx, destination, acceptedPath, m); err == nil {
		t.Fatal("existing candidate overwritten")
	}
	failed := filepath.Join(root, "invalid")
	for _, extra := range []string{recovery.AgentTelemetryMember, recovery.AgentJournalMember + "-wal"} {
		p := filepath.Join(destination, extra)
		if err := os.WriteFile(p, []byte("unexpected fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := StageOfflineState(ctx, destination, failed, m); err == nil {
			t.Fatal("unexpected native artifact member admitted", extra)
		}
		requireAbsent(t, failed)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := StageOfflineState(canceled, destination, failed, m); !errors.Is(err, context.Canceled) {
		t.Fatal("staging cancellation not preserved", err)
	}
	requireAbsent(t, failed)
	member := filepath.Join(destination, recovery.AgentJournalMember)
	if err := os.Rename(member, member+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(member+".original", member); err != nil {
		t.Fatal(err)
	}
	if err := StageOfflineState(ctx, destination, failed, m); err == nil {
		t.Fatal("symlink admitted as native component")
	}
	requireAbsent(t, failed)
	if err := os.Remove(member); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(member+".original", member); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(member, []byte("corrupt native data"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := StageOfflineState(ctx, destination, failed, m); err == nil {
		t.Fatal("corrupt digest admitted")
	}
	requireAbsent(t, failed)
	// Even a self-consistent new metadata digest cannot make non-SQLite
	// content pass native verification.
	m.Components[0].Bytes = uint64(len("corrupt native data"))
	m.Components[0].SHA256 = fileDigest(t, member)
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(destination, recovery.AgentStateManifestMember), b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := StageOfflineState(ctx, destination, failed, m); err == nil {
		t.Fatal("native corruption admitted with matching digest")
	}
	requireAbsent(t, failed)
	partials, err := filepath.Glob(filepath.Join(root, ".nodrix-restore-*.partial"))
	if err != nil || len(partials) != 0 {
		t.Fatal("ordinary failure left private partials", partials, err)
	}
}

func TestOfflineStatePreservesLegacySQLiteSchema(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "legacy.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	v, pending := recoveryResources()
	take := execute(t, j, cmd("legacy-take", "takeover", v, 0), "local", "verified")
	a.fail = true
	interrupted := cmd("legacy-effect", "ensure", pending, 0)
	execute(t, j, interrupted, "remote", "uncertain")
	// Reconstruct the supported flat V1 key format and an interrupted
	// operation with the real retained claim and terminal takeover receipt.
	if _, err := j.db.ExecContext(ctx, `UPDATE operations SET state='pending',receipt=NULL WHERE id='remote:legacy-effect';
UPDATE operations SET id=substr(id,instr(id,':')+1);
UPDATE resources SET pending='legacy-effect' WHERE pending IS NOT NULL;
PRAGMA user_version=1;`); err != nil {
		t.Fatal(err)
	}
	j.Close()
	s := openSpool(t, path, 10000)
	originalStats, _, err := s.Append(ctx, fixtureObservation())
	if err != nil {
		t.Fatal(err)
	}
	originalRecord, exists, err := s.Peek(ctx)
	if err != nil || !exists {
		t.Fatal("missing legacy queue record", err)
	}
	if _, err := s.db.ExecContext(ctx, "DROP TABLE telemetry_delivery; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	journalDigest, spoolDigest := fileDigest(t, path), fileDigest(t, path+".telemetry")
	archive := filepath.Join(root, "snapshot")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil || len(m.Components) != 2 || m.Components[0].SchemaVersion != 1 || m.Components[1].SchemaVersion != 1 {
		t.Fatal("legacy capture ran a migration", m, err)
	}
	destination := filepath.Join(root, "candidate")
	if err := StageOfflineState(ctx, archive, destination, m); err != nil {
		t.Fatal(err)
	}
	for _, c := range m.Components {
		if fileDigest(t, filepath.Join(destination, c.Name)) != c.SHA256 {
			t.Fatal("staging migrated legacy native component", c.Name)
		}
	}
	// The staged native journal still has flat keys, not V2 keys or a
	// generated receipt. Only normal startup upgrades the selected copy.
	p := filepath.Join(destination, recovery.AgentJournalMember)
	db, err := sql.Open("sqlite", sqliteRecoveryURI(p, "ro", true))
	if err != nil {
		t.Fatal(err)
	}
	var key, state string
	var receipt []byte
	err = db.QueryRowContext(ctx, "SELECT id,state,receipt FROM operations WHERE id='legacy-effect'").Scan(&key, &state, &receipt)
	db.Close()
	if err != nil || key != "legacy-effect" || state != "pending" || receipt != nil {
		t.Fatal("legacy operation altered by staging", key, state, err)
	}
	j = open(t, p, a)
	defer j.Close()
	s = openSpool(t, p, 10000)
	defer s.Close()
	for _, db := range []*sql.DB{j.db, s.db} {
		var version int
		if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 2 {
			t.Fatal("ordinary runtime upgrade failed", version, err)
		}
	}
	if got := execute(t, j, cmd("legacy-take", "takeover", v, 0), "local", "verified"); got != take {
		t.Fatal("legacy terminal receipt changed", got)
	}
	execute(t, j, interrupted, "remote", "uncertain")
	var claim string
	if err := j.db.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", pending.Link.Local).Scan(&claim); err != nil || claim != pending.Key() {
		t.Fatal("legacy pending claim lost", claim, err)
	}
	execute(t, j, cmd("legacy-reconcile", "reconcile", pending, 0), "local", "verified")
	execute(t, j, interrupted, "remote", "verified")
	if a.count != 1 {
		t.Fatal("legacy recovery repeated external effect", a.count)
	}
	if stats, err := s.Stats(ctx); err != nil || stats != originalStats {
		t.Fatal("legacy telemetry accounting changed", stats, err)
	}
	if record, exists, err := s.Peek(ctx); err != nil || !exists || !reflect.DeepEqual(record, originalRecord) {
		t.Fatal("legacy telemetry record changed", record, err)
	}
	if fileDigest(t, path) != journalDigest || fileDigest(t, path+".telemetry") != spoolDigest {
		t.Fatal("legacy capture/staging modified original databases")
	}
	for _, c := range m.Components {
		if fileDigest(t, filepath.Join(archive, c.Name)) != c.SHA256 {
			t.Fatal("normal candidate upgrade modified original artifact", c.Name)
		}
	}
}

// Build valid native files first, then alter only the disposable fixtures.
// Keep the same supported version, native integrity and (for staging)
// independently selected byte digest. A bad recovery candidate must not
// be published merely because its pages and manifest agree.
func TestOfflineStateRejectsInvalidNativeEvidence(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, member, change string
		legacy               bool
	}{
		{"journal_missing_column", recovery.AgentJournalMember, "DROP INDEX operations_outbox; ALTER TABLE operations DROP COLUMN sent", false},
		{"spool_missing_column", recovery.AgentTelemetryMember, "ALTER TABLE telemetry_delivery DROP COLUMN recorded_at", false},
		{"journal_missing_unique_key", recovery.AgentJournalMember, `DROP INDEX operations_outbox;
ALTER TABLE operations RENAME TO old_operations;
CREATE TABLE operations (seq integer PRIMARY KEY AUTOINCREMENT, id text NOT NULL, source text NOT NULL CHECK(source IN ('local','remote')), fingerprint text NOT NULL, command blob NOT NULL, state text NOT NULL CHECK(state IN ('pending','verified','rejected','uncertain')), receipt blob, sent integer NOT NULL DEFAULT 0);
INSERT INTO operations SELECT * FROM old_operations;
DROP TABLE old_operations`, false},
		{"spool_accounting", recovery.AgentTelemetryMember, "UPDATE telemetry_identity SET queued_bytes=queued_bytes+1", false},
		{"spool_frontier", recovery.AgentTelemetryMember, "UPDATE telemetry_outbox SET seq=seq+10", false},
		{"foreign_delivery", recovery.AgentTelemetryMember, "UPDATE telemetry_delivery SET publication=CAST(json_set(CAST(publication AS TEXT),'$.node','foreign') AS BLOB)", false},
		{"invalid_delivery_digest", recovery.AgentTelemetryMember, "UPDATE telemetry_delivery SET publication=CAST(json_set(CAST(publication AS TEXT),'$.payload_sha256','bad') AS BLOB)", false},
		{"pending_missing_reference", recovery.AgentJournalMember, "UPDATE resources SET pending=NULL WHERE pending IS NOT NULL", false},
		{"uncertain_dangling_reference", recovery.AgentJournalMember, "UPDATE resources SET pending='remote:absent' WHERE pending IS NOT NULL", false},
		{"duplicate_pending_reference", recovery.AgentJournalMember, "INSERT INTO resources(key,pending) SELECT 'extra',pending FROM resources WHERE pending IS NOT NULL", false},
		{"legacy_dangling_reference", recovery.AgentJournalMember, "UPDATE resources SET pending='absent' WHERE pending IS NOT NULL", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "local.db")
			a := &fakeEngine{state: map[string]bool{}, fail: true}
			j := open(t, path, a)
			v, _ := recoveryResources()
			execute(t, j, cmd("effect", "ensure", v, 0), "remote", "uncertain")
			if tc.name == "pending_missing_reference" {
				if _, err := j.db.ExecContext(ctx, "UPDATE operations SET state='pending',receipt=NULL"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.legacy {
				if _, err := j.db.ExecContext(ctx, "UPDATE operations SET id='effect'; UPDATE resources SET pending='effect' WHERE pending IS NOT NULL; PRAGMA user_version=1"); err != nil {
					t.Fatal(err)
				}
			}
			j.Close()
			s := openSpool(t, path, 10000)
			if _, _, err := s.Append(ctx, fixtureObservation()); err != nil {
				t.Fatal(err)
			}
			if _, _, send, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{}); err != nil || !send {
				t.Fatal("prepare fixture", err)
			}
			s.Close()
			archive := filepath.Join(root, "snapshot")
			m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
			if err != nil {
				t.Fatal("valid capture", err)
			}
			source := path
			if tc.member == recovery.AgentTelemetryMember {
				source += ".telemetry"
			}
			artifact := filepath.Join(archive, tc.member)
			for _, member := range []string{source, artifact} {
				db, err := sql.Open("sqlite", sqliteRecoveryURI(member, "rw", false))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.ExecContext(ctx, tc.change); err != nil {
					db.Close()
					t.Fatal("fixture alteration", err)
				}
				var integrity string
				if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
					db.Close()
					t.Fatal("fixture must pass native integrity", integrity, err)
				}
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := fileDigest(t, source)
			dest := filepath.Join(root, "invalid-capture")
			if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", dest); err == nil {
				t.Error("invalid native source published")
			}
			if fileDigest(t, source) != before {
				t.Fatal("rejected capture changed source")
			}
			for i := range m.Components {
				if m.Components[i].Name == tc.member {
					info, err := os.Stat(artifact)
					if err != nil {
						t.Fatal(err)
					}
					m.Components[i].Bytes = uint64(info.Size())
					m.Components[i].SHA256 = fileDigest(t, artifact)
				}
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(archive, recovery.AgentStateManifestMember), b, 0600); err != nil {
				t.Fatal(err)
			}
			before = fileDigest(t, artifact)
			staged := filepath.Join(root, "invalid-stage")
			if err := StageOfflineState(ctx, archive, staged, m); err == nil {
				t.Error("invalid native artifact with matching digest published")
			}
			if fileDigest(t, artifact) != before {
				t.Fatal("rejected stage changed source artifact")
			}
			requireAbsent(t, dest)
			requireAbsent(t, staged)
		})
	}
}

func TestOfflineStateReservedDestination(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	source := filepath.Join(root, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(source, "local.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	j.Close()
	alias := filepath.Join(root, "source-alias")
	if err := os.Symlink(source, alias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"local.db.handoffs", "local.db.engine-profiles", "local.db.telemetry.lock", "local.db.telemetry", "local.db-wal", "local.db-shm", "local.db-journal", "local.db.telemetry-wal", "local.db.telemetry-shm", "local.db.telemetry-journal"} {
		t.Run("capture/"+name, func(t *testing.T) {
			// The caller may use a different spelling of the same parent.
			dest := alias + "/./" + name
			if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", dest); err == nil {
				t.Error("published on reserved source name")
				// Remove only this fixture's unexpected output to avoid cascading failures.
				if err := os.RemoveAll(dest); err != nil {
					t.Fatal(err)
				}
			}
			requireAbsent(t, filepath.Join(source, name))
		})
	}
	archive := filepath.Join(source, "snapshot")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil {
		t.Fatal("valid sibling capture failed", err)
	}
	archiveAlias := filepath.Join(root, "snapshot-alias")
	if err := os.Symlink(archive, archiveAlias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{recovery.AgentHandoffMember, recovery.AgentEngineProfileMember, recovery.AgentTelemetryMember, recovery.AgentJournalMember + "-wal", recovery.AgentTelemetryMember + "-shm", recovery.AgentTelemetryMember + "-journal", recovery.AgentJournalMember + ".lock"} {
		t.Run("stage/"+name, func(t *testing.T) {
			dest := archiveAlias + "/./" + name
			if err := StageOfflineState(ctx, archive, dest, m); err == nil {
				t.Error("published on reserved artifact name")
				if err := os.RemoveAll(dest); err != nil {
					t.Fatal(err)
				}
			}
			requireAbsent(t, filepath.Join(archive, name))
		})
	}
	if err := StageOfflineState(ctx, archive, filepath.Join(root, recovery.AgentTelemetryMember), m); err != nil {
		t.Fatal("same name in independent parent rejected", err)
	}
	if err := StageOfflineState(ctx, archive, filepath.Join(source, "candidate"), m); err != nil {
		t.Fatal("valid sibling staging failed", err)
	}
	j = open(t, path, a)
	j.Close()
	s := openSpool(t, path, 10000)
	s.Close()
}

// The configured path is deliberately not cleaned. In a stable filesystem
// a symlink followed by ".." resolves differently from filepath.Dir's
// lexical parent. Native SQLite and flock must select the real namespace.
func TestOfflineStateReservedDestinationSourceParent(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	lexical := filepath.Join(root, "lexical")
	actual := filepath.Join(root, "actual")
	child := filepath.Join(actual, "child")
	for _, dir := range []string{lexical, actual, child} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(child, filepath.Join(lexical, "link")); err != nil {
		t.Fatal(err)
	}
	path := lexical + "/link/../local.db"
	realPath := filepath.Join(actual, "local.db")
	lexicalPath := filepath.Join(lexical, "local.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	v, _ := recoveryResources()
	take := cmd("alias-take", "takeover", v, 0)
	receipt := execute(t, j, take, "local", "verified")
	// Check which database SQLite actually opened, and which lock it
	// holds, rather than assuming the driver's path handling.
	assertSameFile := func(info os.FileInfo, path string) {
		t.Helper()
		other, err := os.Stat(path)
		if err != nil || !os.SameFile(info, other) {
			t.Fatalf("different selected filesystem object %s: %v", path, err)
		}
	}
	var seq int
	var name, filename string
	if err := j.db.QueryRowContext(ctx, "PRAGMA database_list").Scan(&seq, &name, &filename); err != nil {
		j.Close()
		t.Fatal(err)
	}
	native, err := os.Stat(filename)
	if err != nil {
		j.Close()
		t.Fatal(err)
	}
	assertSameFile(native, realPath)
	lock, err := j.lock.Stat()
	if err != nil {
		j.Close()
		t.Fatal(err)
	}
	assertSameFile(lock, realPath+".lock")
	if _, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", filepath.Join(root, "active")); diagnostic.Describe(err).Class != "conflict" {
		j.Close()
		t.Fatal("capture did not contend on the configured journal lock", err)
	}
	requireAbsent(t, filepath.Join(root, "active"))
	j.Close()
	for _, suffix := range []string{"", ".lock", ".telemetry", ".telemetry.lock", "-wal", "-shm", "-journal"} {
		requireAbsent(t, lexicalPath+suffix)
	}
	original := fileDigest(t, realPath)
	// Include an ordinary destination alias in addition to the real path.
	destinationAlias := filepath.Join(root, "destination-alias")
	if err := os.Symlink(actual, destinationAlias); err != nil {
		t.Fatal(err)
	}
	for i, suffix := range []string{".telemetry.lock", ".telemetry", "-wal", "-shm", "-journal", ".telemetry-wal", ".telemetry-shm", ".telemetry-journal"} {
		t.Run(suffix, func(t *testing.T) {
			parent := actual
			if i%2 == 0 {
				parent = destinationAlias
			}
			dest := parent + "/./local.db" + suffix
			_, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", dest)
			if err == nil {
				t.Error("published at reserved name in actual configured parent")
				if err := os.RemoveAll(dest); err != nil {
					t.Fatal(err)
				}
			} else if diagnostic.Describe(err).Class != "conflict" {
				t.Fatal("reserved source collision not diagnosed", err)
			}
			requireAbsent(t, realPath+suffix)
			if got := fileDigest(t, realPath); got != original {
				t.Fatal("reserved destination changed original journal")
			}
		})
	}
	// The lexical parent is a genuinely different namespace: the same
	// basename is valid there. No blanket ban on symlinks or dot-dot.
	archive := filepath.Join(lexical, "local.db.telemetry")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil || m.TelemetryPresent || len(m.Components) != 1 {
		t.Fatal("independent capture failed", m, err)
	}
	if fileDigest(t, realPath) != original {
		t.Fatal("independent capture changed original journal")
	}
	requireAbsent(t, realPath+".telemetry")
	// Reopen the original configured path and its optional spool normally.
	j = open(t, path, a)
	if got := execute(t, j, take, "local", "verified"); got != receipt {
		j.Close()
		t.Fatal("original receipt changed")
	}
	j.Close()
	s := openSpool(t, path, 10000)
	spoolLock, err := s.lock.Stat()
	if err != nil {
		s.Close()
		t.Fatal(err)
	}
	assertSameFile(spoolLock, realPath+".telemetry.lock")
	var node, epoch string
	if err := s.db.QueryRowContext(ctx, "SELECT node,epoch FROM telemetry_identity WHERE singleton=1").Scan(&node, &epoch); err != nil || node != "node-a" || epoch != "epoch-a" {
		s.Close()
		t.Fatal("wrong original spool identity", node, epoch, err)
	}
	s.Close()
	if info, err := os.Stat(path + ".telemetry"); err != nil {
		t.Fatal(err)
	} else {
		assertSameFile(info, realPath+".telemetry")
	}
	restored := filepath.Join(root, "candidate")
	if err := StageOfflineState(ctx, archive, restored, m); err != nil {
		t.Fatal("captured artifact failed verified staging", err)
	}
	j = open(t, filepath.Join(restored, recovery.AgentJournalMember), a)
	defer j.Close()
	if got := execute(t, j, take, "local", "verified"); got != receipt {
		t.Fatal("captured wrong database")
	}
}
