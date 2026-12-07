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
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func typedSQLiteRoute() protocol.Resource {
	v := fixtureBinding("typed-sqlite", "lnk_11111111111111111111111111111111", 20)
	ref := v.Route.Attachment()
	v.Route.LinkID = ""
	v.Route.AttachmentRef = &ref
	return v
}

func typedSQLiteObservation() evidence.ManagedRouteEvidence {
	v := typedSQLiteRoute()
	raw, _ := json.Marshal(v)
	now := time.Unix(300, 0).UTC()
	return evidence.ManagedRouteEvidence{Node: "node-a", Epoch: "epoch-a", Resource: v.Key(), Route: v.Route, SpecSHA256: protocol.Digest(raw), StartedAt: now, ObservedAt: now, PeerState: "unmeasured"}
}

func assertSQLiteVersion(t *testing.T, db *sql.DB, want int) {
	t.Helper()
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != want {
		t.Fatalf("schema=%d want=%d error=%v", v, want, err)
	}
}

// The optional reader is built against the actual pre-feature Agent
// source, not a test reimplementation of its decoder/schema checks.
// Normal regression tests still exercise durable behavior without it.
func legacySQLiteReader(t *testing.T, path, kind, wantError string) {
	t.Helper()
	reader := os.Getenv("NODRIX_TEST_LEGACY_SQLITE_READER")
	if reader == "" {
		return
	}
	if !filepath.IsAbs(reader) || fileDigest(t, reader) != os.Getenv("NODRIX_TEST_LEGACY_SQLITE_READER_SHA256") {
		t.Fatal("select absolute verified legacy reader executable")
	}
	output, err := exec.Command(reader, kind, path).CombinedOutput()
	if wantError == "" {
		if err != nil {
			t.Fatalf("legacy-only state not openable: %v %s", err, output)
		}
		return
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 42 || !strings.Contains(string(output), wantError) {
		t.Fatalf("actual old reader did not refuse: %v %s", err, output)
	}
	t.Logf("actual old %s refused newer persisted state", kind)
}

type typedCrashRoute struct{ crashAdapter }

func (a typedCrashRoute) Claims(v protocol.Resource) []string {
	return (engine.RouteBinding{}).Claims(v)
}

func TestTypedSQLiteCrashHelper(t *testing.T) {
	path := os.Getenv("NODRIX_TYPED_SQLITE_CRASH_PATH")
	if path == "" {
		t.Skip("subprocess helper")
	}
	ctx := context.Background()
	l, _ := recoveryResources()
	a := &fakeEngine{state: map[string]bool{l.Key(): true}}
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{
		"stl": a, "route": typedCrashRoute{crashAdapter{filepath.Join(filepath.Dir(path), "effect"), true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	c := cmd("typed-crash", "ensure", typedSQLiteRoute(), 0)
	c.WriterGeneration = j.writerGeneration
	_, _ = j.Execute(ctx, c, "remote", nil)
	t.Fatal("expected interruption at native effect boundary")
}

type persistedTypedIntent struct {
	Version                                             int
	State, Fingerprint, Raw, Receipt, Resource, Pending string
}

func readTypedIntent(t *testing.T, path string) (out persistedTypedIntent) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteRecoveryURI(path, "ro", false))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow("PRAGMA user_version").Scan(&out.Version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT o.state,o.fingerprint,hex(o.command),coalesce(hex(o.receipt),''),r.key,coalesce(r.pending,'')
        FROM operations o JOIN resources r ON r.key='route:typed-sqlite' WHERE o.id='remote:typed-crash'`).Scan(
		&out.State, &out.Fingerprint, &out.Raw, &out.Receipt, &out.Resource, &out.Pending); err != nil {
		t.Fatal(err)
	}
	return
}

func TestTypedSQLiteJournalCompatibility(t *testing.T) {
	ctx := context.Background()
	for _, bound := range []bool{false, true} {
		name := "unbound"
		if bound {
			name = "bound"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			l, _ := recoveryResources()
			a := &fakeEngine{state: map[string]bool{}}
			j := open(t, path, a)
			execute(t, j, cmd("legacy", "ensure", l, 0), "remote", "verified")
			assertSQLiteVersion(t, j.db, 2)
			// Merely starting a new reader or rolling back a typed
			// transaction must not activate the storage boundary.
			tx, err := j.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err = insertOperation(ctx, tx, cmd("rolled-back", "inspect", typedSQLiteRoute(), 0), "remote", "pending"); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			assertSQLiteVersion(t, j.db, 2)
			j.Close()
			legacySQLiteReader(t, path, "journal", "")
			var generation string
			want := journalTyped
			if bound {
				generation = protocol.Digest([]byte("typed-previous"))
				if _, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", generation); err != nil {
					t.Fatal(err)
				}
				want = journalTypedBound
				legacySQLiteReader(t, path, "journal", "")
			}
			child := exec.Command(os.Args[0], "-test.run=^TestTypedSQLiteCrashHelper$")
			child.Env = append(os.Environ(), "NODRIX_TYPED_SQLITE_CRASH_PATH="+path)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 73 {
				t.Fatalf("expected actual process interruption: %v %s", err, output)
			}
			c := cmd("typed-crash", "ensure", typedSQLiteRoute(), 0)
			c.WriterGeneration = generation
			before := readTypedIntent(t, path)
			if before.Version != want || before.State != "pending" || before.Receipt != "" || before.Fingerprint != c.Fingerprint() || before.Pending != "remote:typed-crash" {
				t.Fatalf("atomic admission lost identity: %+v", before)
			}
			legacySQLiteReader(t, path, "journal", "unsupported journal schema")
			if after := readTypedIntent(t, path); after != before {
				t.Fatalf("old reader mutated durable intent: %+v", after)
			}
			backup := filepath.Join(root, "backup")
			m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", backup)
			if err != nil || m.Components[0].SchemaVersion != want {
				t.Fatal("capture", m, err)
			}
			restored := filepath.Join(root, "restored")
			view, err := StageOfflineManagement(ctx, backup, restored, m)
			if err != nil || view.Evidence == nil || view.Evidence.WriterGeneration != generation {
				t.Fatal("projection", view, err)
			}
			staged := filepath.Join(restored, recovery.AgentJournalMember)
			if got := readTypedIntent(t, staged); got != before {
				t.Fatal("staging altered intent", got)
			}
			j, err = Open(ctx, staged, "node-a", "epoch-a", nil)
			if err != nil {
				t.Fatal(err)
			}
			state, err := j.Status(ctx, c.Resource.Key())
			if err != nil || state["pending_command"].(protocol.Command).Fingerprint() != c.Fingerprint() {
				j.Close()
				t.Fatal("typed pending lost", state, err)
			}
			var raw []byte
			if err = j.db.QueryRow("SELECT receipt FROM operations WHERE id='remote:typed-crash'").Scan(&raw); err != nil {
				j.Close()
				t.Fatal(err)
			}
			var receipt protocol.Receipt
			if json.Unmarshal(raw, &receipt) != nil || !receipt.Match(c) || receipt.State != "uncertain" {
				j.Close()
				t.Fatal("lossy restart receipt", receipt)
			}
			assertSQLiteVersion(t, j.db, want)
			j.Close()
			// Both 4->5 and 5->5 preserve writer history and original
			// operation bytes. Handover consumes the actual new schema.
			successor := protocol.Digest([]byte("typed-successor"))
			boundBackup := filepath.Join(root, "bound-backup")
			binding, manifest, err := BindAndBackupWriterGeneration(ctx, staged, "node-a", "epoch-a", boundBackup, generation, successor)
			if err != nil || binding.Generation != successor || manifest.Components[0].SchemaVersion != journalTypedBound {
				t.Fatal("binding", binding, manifest, err)
			}
			h, err := StageWriterHandover(ctx, boundBackup, filepath.Join(root, "handover"), manifest)
			if err != nil || h.Generation != successor || h.PreviousGeneration != generation || len(h.Operations) != 2 {
				t.Fatal("handover", h, err)
			}
			after := readTypedIntent(t, staged)
			if after.Version != journalTypedBound || after.Raw != before.Raw || after.Fingerprint != before.Fingerprint || after.Pending != before.Pending {
				t.Fatal("binding lost exact intent", after)
			}
		})
	}
}

func TestTypedSQLiteTelemetryCompatibility(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	j.Close()
	sample := typedSQLiteObservation()
	raw, _ := json.Marshal(sample)
	legacy, _ := json.Marshal(fixtureObservation())
	s := openSpool(t, path, 1)
	if _, lost, err := s.Append(ctx, sample); err != nil || !lost {
		s.Close()
		t.Fatal("oversized", lost, err)
	}
	assertSQLiteVersion(t, s.db, 2)
	s.Close()
	legacySQLiteReader(t, path, "telemetry", "")
	budget := int64(max(len(raw), len(legacy)))
	s = openSpool(t, path, budget)
	if _, err := s.db.Exec("CREATE TRIGGER fail_append BEFORE INSERT ON telemetry_outbox BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if _, _, err := s.Append(ctx, sample); err == nil {
		s.Close()
		t.Fatal("expected failed write")
	}
	assertSQLiteVersion(t, s.db, 2)
	if _, err := s.db.Exec("DROP TRIGGER fail_append"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	if _, lost, err := s.Append(ctx, sample); err != nil || lost {
		s.Close()
		t.Fatal("typed append", lost, err)
	}
	assertSQLiteVersion(t, s.db, telemetryTyped)
	p, err := s.publication(ctx)
	if err != nil || !p.TypedRouteAttachment || p.PayloadSHA256 != protocol.Digest(raw) {
		s.Close()
		t.Fatal("typed publication", p, err)
	}
	s.Close()
	legacySQLiteReader(t, path, "telemetry", "unsupported telemetry schema")
	s = openSpool(t, path, budget)
	if got, err := s.publication(ctx); err != nil || !reflect.DeepEqual(got, p) {
		s.Close()
		t.Fatal("old reader changed queue", got, err)
	}
	pending, fresh, send, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{})
	if err != nil || !fresh || !send || !reflect.DeepEqual(pending, p) {
		s.Close()
		t.Fatal("exact delivery", pending, err)
	}
	if _, lost, err := s.Append(ctx, fixtureObservation()); err != nil || !lost {
		s.Close()
		t.Fatal("eviction", lost, err)
	}
	s.Close()
	legacySQLiteReader(t, path, "telemetry", "unsupported telemetry schema")
	backup := filepath.Join(filepath.Dir(path), "backup")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", backup)
	if err != nil || m.Components[0].SchemaVersion != 2 || m.Components[1].SchemaVersion != telemetryTyped {
		t.Fatal("independent schema capture", m, err)
	}
	destination := filepath.Join(filepath.Dir(path), "stage")
	view, err := StageOfflineManagement(ctx, backup, destination, m)
	if err != nil || view.Telemetry == nil || view.Telemetry.Evidence == nil || view.Telemetry.Evidence.Pending == nil || view.Telemetry.Evidence.Pending.Position != p.TelemetryPosition || view.Telemetry.Evidence.Pending.QueueState != "not_retained" {
		t.Fatal("spool projection", view, err)
	}
	s = openSpool(t, filepath.Join(destination, recovery.AgentJournalMember), budget)
	defer s.Close()
	got, _, exists, err := readDelivery(ctx, s.db)
	if err != nil || !exists || !reflect.DeepEqual(got, p) {
		t.Fatal("restored snapshot changed", got, err)
	}
	if err = s.completeDelivery(ctx, p.TelemetryPosition); err != nil {
		t.Fatal(err)
	}
	next, err := s.publication(ctx)
	if err != nil || next.Sequence != 3 || next.PayloadSHA256 != protocol.Digest(legacy) || next.TypedRouteAttachment {
		t.Fatal("legacy sibling not resumed", next, err)
	}
	assertSQLiteVersion(t, s.db, telemetryTyped)
}

func TestGREFouSQLiteCompatibility(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	l, _ := recoveryResources()
	l.Link.Backend, l.Link.UDPPort = protocol.STLModeGREFou, 55347
	c := cmd("fou-ensure", "ensure", l, 0)
	execute(t, j, c, "remote", "verified")
	assertSQLiteVersion(t, j.db, journalTyped)
	j.Close()
	legacySQLiteReader(t, path, "journal", "unsupported journal schema")
	j = open(t, path, a)
	if r, err := j.Execute(ctx, c, "remote", nil); err != nil || !r.Match(c) || r.State != "verified" || a.count != 1 {
		j.Close()
		t.Fatal(r, err)
	}
	j.Close()
	sample := fixtureObservation()
	sample.Backend = protocol.STLModeGREFou
	raw, _ := json.Marshal(sample)
	s := openSpool(t, path, 1<<20)
	if _, lost, err := s.Append(ctx, sample); err != nil || lost {
		s.Close()
		t.Fatal(lost, err)
	}
	p, _, _, err := s.prepareDelivery(ctx, protocol.TelemetryPosition{})
	if err != nil || p.ResourceFeature != protocol.ResourceFeatureGREFou || p.PayloadSHA256 != protocol.Digest(raw) {
		s.Close()
		t.Fatal(p, err)
	}
	assertSQLiteVersion(t, s.db, telemetryTyped)
	s.Close()
	legacySQLiteReader(t, path, "telemetry", "unsupported telemetry schema")
	s = openSpool(t, path, 1<<20)
	defer s.Close()
	got, _, exists, err := readDelivery(ctx, s.db)
	if err != nil || !exists || !reflect.DeepEqual(got, p) {
		t.Fatal(got, err)
	}
}
