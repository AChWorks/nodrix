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
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	if _, err := j.db.ExecContext(ctx, "PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	j.Close()
	s := openSpool(t, path, 10000)
	if _, err := s.db.ExecContext(ctx, "DROP TABLE telemetry_delivery; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	s.Close()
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
	// Normal runtime migration remains the only upgrader, after the
	// independent staged copy is explicitly chosen by the fixture.
	p := filepath.Join(destination, recovery.AgentJournalMember)
	j = open(t, p, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	s = openSpool(t, p, 10000)
	defer s.Close()
	for _, db := range []*sql.DB{j.db, s.db} {
		var version int
		if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version != 2 {
			t.Fatal("ordinary runtime upgrade failed", version, err)
		}
	}
}
