package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func openSpool(t *testing.T, journal string, budget int64) *TelemetrySpool {
	t.Helper()
	s, err := OpenTelemetrySpool(context.Background(), journal, "node-a", "epoch-a", budget)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fixtureObservation() evidence.ManagedLinkEvidence {
	zero, full := uint64(0), uint64(math.MaxUint64)
	fence := int64(0)
	// Wall time deliberately rolls back. The payload is evidence, not an
	// assertion that this is a qualified interval.
	return evidence.ManagedLinkEvidence{
		Node: "node-a", Epoch: "epoch-a", Resource: "stl:lnk_11111111111111111111111111111111",
		StartedAt: time.Unix(200, 123).UTC(), ObservedAt: time.Unix(100, 456).UTC(),
		Fence: &fence, LocalState: "verified", PeerState: "unmeasured", Reason: "counter_lineage_retired",
		SpecSHA256: protocol.Digest([]byte("spec")), BootID: "boot", NetworkNamespace: "net:[123]",
		CounterWindow: &evidence.BootTimeWindow{StartNS: 1, EndNS: 2},
		Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")),
			Interface: "test", IfIndex: 1, Ingress: engine.DirectionCounters{Bytes: &full}, Egress: engine.DirectionCounters{Packets: &zero}},
	}
}

func TestTelemetrySpoolLifecycle(t *testing.T) {
	ctx := context.Background()
	journal := filepath.Join(t.TempDir(), "journal.db")
	sample := fixtureObservation()
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(raw))
	s := openSpool(t, journal, size*2)
	defer func() { s.Close() }()
	for i := int64(1); i <= 2; i++ {
		stats, lost, err := s.Append(ctx, sample)
		if err != nil || lost || stats.LastSequence != i || stats.Dropped != 0 || stats.QueuedBytes != size*i {
			t.Fatalf("append %d %+v lost=%v err=%v", i, stats, lost, err)
		}
	}
	first, ok, err := s.Peek(ctx)
	if err != nil || !ok || first.Sequence != 1 || string(first.Payload) != string(raw) {
		t.Fatalf("first %+v ok=%v err=%v", first, ok, err)
	}
	// Peeking/reopening without ack does not remove or regenerate identity.
	if again, _, err := s.Peek(ctx); err != nil || !reflect.DeepEqual(first, again) {
		t.Fatal("unacknowledged observation changed")
	}
	s.Close()
	s = openSpool(t, journal, size*2)
	if again, _, err := s.Peek(ctx); err != nil || !reflect.DeepEqual(first, again) {
		t.Fatal("restart lost pending observation")
	}
	if _, err := OpenTelemetrySpool(ctx, journal, "node-a", "epoch-a", size); err == nil {
		t.Fatal("second writer admitted")
	}
	// Evict one in-flight observation, not its replacement; ack only exact ID.
	stats, lost, err := s.Append(ctx, sample)
	if err != nil || !lost || stats.LastSequence != 3 || stats.Dropped != 1 || stats.QueuedBytes != size*2 || stats.Stream != first.Stream {
		t.Fatalf("eviction %+v lost=%v err=%v", stats, lost, err)
	}
	if err = s.Ack(ctx, first.Stream, first.Sequence); err != nil {
		t.Fatal(err)
	}
	second, ok, err := s.Peek(ctx)
	if err != nil || !ok || second.Sequence != 2 {
		t.Fatalf("old ack removed replacement %+v %v", second, err)
	}
	if err = s.Ack(ctx, "foreign", 2); err == nil {
		t.Fatal("foreign ack admitted")
	}
	if err = s.Ack(ctx, first.Stream, 4); err == nil {
		t.Fatal("future ack admitted")
	}
	if err = s.Ack(ctx, second.Stream, second.Sequence); err != nil {
		t.Fatal(err)
	}
	if err = s.Ack(ctx, second.Stream, second.Sequence); err != nil {
		t.Fatal("idempotent ack", err)
	}
	oversized := sample
	oversized.Reason = string(make([]byte, 4*size))
	stats, lost, err = s.Append(ctx, oversized)
	if err != nil || !lost || stats.LastSequence != 4 || stats.Dropped != 2 || stats.QueuedBytes != size {
		t.Fatalf("oversized %+v lost=%v err=%v", stats, lost, err)
	}
	if got, ok, err := s.Peek(ctx); err != nil || !ok || got.Sequence != 3 {
		t.Fatalf("oversized record erased retained record %+v %v", got, err)
	}
	foreign := sample
	foreign.Node = "other"
	if _, _, err = s.Append(ctx, foreign); err == nil {
		t.Fatal("foreign observation admitted")
	}
	s.Close()
	// Reducing the policy budget trims only the monitoring queue and retains
	// the stream and monotonic loss/sequence evidence.
	s = openSpool(t, journal, size-1)
	stats, err = s.Stats(ctx)
	if err != nil || stats.Stream != first.Stream || stats.LastSequence != 4 || stats.Dropped != 3 || stats.QueuedBytes != 0 {
		t.Fatalf("shrink %+v %v", stats, err)
	}
	if _, ok, err = s.Peek(ctx); ok || err != nil {
		t.Fatalf("empty queue %v %v", ok, err)
	}
	s.Close()
	if other, err := OpenTelemetrySpool(ctx, journal, "node-b", "epoch-a", size); err == nil {
		other.Close()
		t.Fatal("foreign node reopened spool")
	}
	s = openSpool(t, journal, size)
	if stats, _, err = s.Append(ctx, sample); err != nil || stats.LastSequence != 5 || stats.Dropped != 3 {
		t.Fatalf("recovery %+v %v", stats, err)
	}
}

func TestTelemetrySpoolConcurrentAck(t *testing.T) {
	ctx := context.Background()
	sample := fixtureObservation()
	raw, _ := json.Marshal(sample)
	s := openSpool(t, filepath.Join(t.TempDir(), "journal.db"), int64(len(raw))*4)
	defer s.Close()
	const count = 80
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			if _, _, err := s.Append(ctx, sample); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			r, ok, err := s.Peek(ctx)
			if err == nil && ok {
				err = s.Ack(ctx, r.Stream, r.Sequence)
			}
			if err != nil {
				t.Error(err)
				return
			}
		}
	}()
	wg.Wait()
	stats, err := s.Stats(ctx)
	var actual int64
	if e := s.db.QueryRow("SELECT coalesce(sum(length(payload)),0) FROM telemetry_outbox").Scan(&actual); e != nil || err != nil ||
		stats.LastSequence != count || stats.QueuedBytes != actual || actual > s.maxBytes || stats.Dropped > count {
		t.Fatalf("accounting %+v actual=%d errors=%v %v", stats, actual, err, e)
	}
}

func TestTelemetryCollectorFairnessAndGap(t *testing.T) {
	ctx := context.Background()
	j, a, v, sibling := newCounterTest(t)
	s := openSpool(t, filepath.Join(t.TempDir(), "journal.db"), 1<<20)
	defer s.Close()
	c, err := NewTelemetryCollector(j, s, time.Millisecond, time.Second, TelemetrySources{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read := func(after, want string) evidence.ManagedLinkEvidence {
		t.Helper()
		key, _, _, err := c.step(ctx, after)
		if err != nil || key != want {
			t.Fatalf("cursor %q want %q err=%v", key, want, err)
		}
		r, ok, err := s.Peek(ctx)
		var v evidence.ManagedLinkEvidence
		if err != nil || !ok || json.Unmarshal(r.Payload, &v) != nil || v.Resource != want {
			t.Fatalf("record %+v ok=%v err=%v", r, ok, err)
		}
		if err = s.Ack(ctx, r.Stream, r.Sequence); err != nil {
			t.Fatal(err)
		}
		return v
	}
	first := read("", v.Key())
	other := read(v.Key(), sibling.Key())
	if first.Reading == nil || other.Reading == nil || first.CounterSequence != 1 || other.CounterSequence != 1 {
		t.Fatal("did not use actual observer")
	}
	// An effect-contended resource does not cause native I/O or block a
	// sibling. Preserve its explicit unknown acquisition in the spool.
	unlock := j.lockResource(v.Key(), true)
	gap := read(sibling.Key(), v.Key())
	unlock()
	if gap.Reason != "effect_in_progress" || gap.Reading != nil || gap.LocalState != "unknown" {
		t.Fatalf("contended gap %+v", gap)
	}
	other2 := read(v.Key(), sibling.Key())
	assertCounterContinuation(t, other, other2)
	a.script(v, func(context.Context, protocol.Resource) (engine.Observation, error) {
		return engine.Observation{}, errors.New("fixture native failure")
	})
	gap = read(sibling.Key(), v.Key())
	if gap.Reason != "adapter_observation_failed" || gap.Reading != nil {
		t.Fatalf("failed native observation lost %+v", gap)
	}
	read(v.Key(), sibling.Key())
	recovered := read(sibling.Key(), v.Key())
	assertCounterGap(t, first, recovered)
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("monitoring changed management outbox")
	}
	execute(t, j, cmd("retire-link", "remove", v, 0), "remote", "verified")
	read(sibling.Key(), sibling.Key())
}

func TestTelemetryCollectorTimeoutStored(t *testing.T) {
	j, a, v, sibling := newCounterTest(t)
	ctx := context.Background()
	s := openSpool(t, filepath.Join(t.TempDir(), "journal.db"), 1<<20)
	defer s.Close()
	c, err := NewTelemetryCollector(j, s, time.Millisecond, 200*time.Millisecond, TelemetrySources{})
	if err != nil {
		t.Fatal(err)
	}
	a.script(v, func(ctx context.Context, _ protocol.Resource) (engine.Observation, error) {
		<-ctx.Done()
		return engine.Observation{}, ctx.Err()
	})
	key, _, _, err := c.step(ctx, "")
	if err != nil || key != v.Key() {
		t.Fatalf("timeout prevented gap buffering %q %v", key, err)
	}
	r, ok, err := s.Peek(ctx)
	var got evidence.ManagedLinkEvidence
	if err != nil || !ok || json.Unmarshal(r.Payload, &got) != nil || got.Reason != "adapter_observation_failed" || got.Reading != nil {
		t.Fatalf("missing timeout gap %+v %v", got, err)
	}
	if err = s.Ack(ctx, r.Stream, r.Sequence); err != nil {
		t.Fatal(err)
	}
	// The actual observer must release its shared lock after the
	// acquisition deadline; verify an exclusive writer can acquire it.
	h := j.retainResourceLock(v.Key())
	writer := h.mu.TryLock()
	if writer {
		h.mu.Unlock()
	}
	j.releaseResourceLock(v.Key(), h)
	if !writer {
		t.Fatal("acquisition timeout retained the resource read lock")
	}
	if key, _, _, err = c.step(ctx, key); err != nil || key != sibling.Key() {
		t.Fatalf("sibling starved by timeout %q %v", key, err)
	}
	// Cancellation of the worker itself must interrupt the next native
	// acquisition and return Run, not leave detached work holding a lock.
	entered := make(chan struct{})
	a.script(v, func(ctx context.Context, _ protocol.Resource) (engine.Observation, error) {
		close(entered)
		<-ctx.Done()
		return engine.Observation{}, ctx.Err()
	})
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(worker) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("collector did not stop")
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("collector never entered native observation")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not stop after cancellation")
	}
	h = j.retainResourceLock(v.Key())
	writer = h.mu.TryLock()
	if writer {
		h.mu.Unlock()
	}
	j.releaseResourceLock(v.Key(), h)
	if !writer {
		t.Fatal("worker cancellation retained the resource read lock")
	}

}

func TestTelemetrySpoolFailureIsIndependent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	defer j.Close()
	// A foreign regular file may not be opened as a telemetry database or
	// removed by monitoring. Operations remain available in the Journal.
	foreign := []byte("not a telemetry DB")
	if err := os.WriteFile(path+".telemetry", foreign, 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := OpenTelemetrySpool(ctx, path, "node-a", "epoch-a", 4096); err == nil {
		s.Close()
		t.Fatal("foreign database accepted")
	}
	if raw, err := os.ReadFile(path + ".telemetry"); err != nil || string(raw) != string(foreign) {
		t.Fatal("foreign file changed")
	}
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 1 {
		t.Fatalf("receipt unavailable after spool failure: %+v %v", out, err)
	}
}

// An insert failure after FIFO eviction must roll back both rows and loss
// accounting. Fault injection is on the disposable spool only.
func TestTelemetrySpoolAtomicEvictionFailure(t *testing.T) {
	ctx := context.Background()
	sample := fixtureObservation()
	raw, _ := json.Marshal(sample)
	s := openSpool(t, filepath.Join(t.TempDir(), "journal.db"), int64(len(raw)))
	defer s.Close()
	if _, _, err := s.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	before, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record, ok, err := s.Peek(ctx)
	if err != nil || !ok {
		t.Fatal("missing retained observation", err)
	}
	if _, err = s.db.Exec("CREATE TRIGGER fixture_failure BEFORE INSERT ON telemetry_outbox BEGIN SELECT RAISE(ABORT,'fixture append failure'); END"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.Append(ctx, sample); err == nil {
		t.Fatal("injected failure did not occur")
	}
	if got, err := s.Stats(ctx); err != nil || got != before {
		t.Fatalf("failed append changed accounting %+v %v", got, err)
	}
	if got, ok, err := s.Peek(ctx); err != nil || !ok || !reflect.DeepEqual(got, record) {
		t.Fatal("failed append lost old record", err)
	}
	if _, err = s.db.Exec("DROP TRIGGER fixture_failure"); err != nil {
		t.Fatal(err)
	}
	if got, lost, err := s.Append(ctx, sample); err != nil || !lost || got.Dropped != 1 || got.LastSequence != 2 {
		t.Fatalf("retry %+v %v %v", got, lost, err)
	}
}

func TestTelemetryForeignSQLitePreserved(t *testing.T) {
	ctx := context.Background()
	for _, fixture := range []struct {
		name, ddl, query, value string
	}{
		{"table", "CREATE TABLE foreign_data (value TEXT); INSERT INTO foreign_data VALUES('preserve');", "SELECT value FROM foreign_data", "preserve"},
		{"view", "CREATE VIEW foreign_view AS SELECT 'preserve' AS value;", "SELECT value FROM foreign_view", "preserve"},
		{"application_id", "PRAGMA application_id=123456;", "", ""},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			journal := filepath.Join(t.TempDir(), "journal.db")
			path := journal + ".telemetry"
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err = db.Exec(fixture.ddl); err != nil {
				t.Fatal(err)
			}
			snapshot := func() [4]string {
				t.Helper()
				var out [4]string
				for i, q := range []string{
					"PRAGMA journal_mode",
					"PRAGMA user_version",
					"PRAGMA application_id",
					"SELECT coalesce(group_concat(type||':'||name||':'||coalesce(sql,''),';'),'') FROM (SELECT * FROM sqlite_master ORDER BY name)",
				} {
					if err := db.QueryRow(q).Scan(&out[i]); err != nil {
						t.Fatal(err)
					}
				}
				return out
			}
			before := snapshot()
			if before[1] != "0" {
				t.Fatal("fixture must have user_version=0")
			}
			if s, err := OpenTelemetrySpool(ctx, journal, "node-a", "epoch-a", 4096); err == nil {
				s.Close()
				t.Fatal("foreign SQLite database accepted")
			}
			if after := snapshot(); after != before {
				t.Fatalf("foreign DB changed from %+v to %+v", before, after)
			}
			if fixture.query != "" {
				var value string
				if err = db.QueryRow(fixture.query).Scan(&value); err != nil || value != fixture.value {
					t.Fatal("foreign data changed", err)
				}
			}
			// Rejecting foreign monitoring storage must not prevent local effects.
			a := &fakeEngine{state: map[string]bool{}}
			j := open(t, journal, a)
			defer j.Close()
			v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
			execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
		})
	}
}

func TestTelemetryEmptySQLiteInitialization(t *testing.T) {
	ctx := context.Background()
	journal := filepath.Join(t.TempDir(), "journal.db")
	db, err := sql.Open("sqlite", journal+".telemetry")
	if err != nil {
		t.Fatal(err)
	}
	// Materialize a genuinely empty database on disk (no schema or
	// application identity) rather than relying on a nonexistent path.
	if _, err = db.Exec("VACUUM"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	s := openSpool(t, journal, 4096)
	stats, err := s.Stats(ctx)
	if err != nil || stats.Stream == "" || stats.LastSequence != 0 {
		s.Close()
		t.Fatal(stats, err)
	}
	stats, _, err = s.Append(ctx, fixtureObservation())
	if err != nil || stats.QueuedBytes <= 1 {
		s.Close()
		t.Fatal("failed to seed owned data", stats, err)
	}
	// Even a matching owned telemetry schema must not be used if the file has
	// since acquired another application's independently assigned ID.
	if _, err = s.db.Exec("PRAGMA application_id=123456"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	s.Close()
	if foreign, err := OpenTelemetrySpool(ctx, journal, "node-a", "epoch-a", 1); err == nil {
		foreign.Close()
		t.Fatal("foreign application identity accepted on reopen")
	}
	db, err = sql.Open("sqlite", journal+".telemetry")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var id, version int
	var stream string
	var queued, dropped, sequence int64
	if err = db.QueryRow("PRAGMA application_id").Scan(&id); err != nil || id != 123456 {
		t.Fatal("foreign identity modified", id, err)
	}
	if err = db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatal("foreign version modified", version, err)
	}
	if err = db.QueryRow("SELECT stream,queued_bytes,dropped,last_sequence FROM telemetry_identity").Scan(&stream, &queued, &dropped, &sequence); err != nil || stream != stats.Stream || queued != stats.QueuedBytes || dropped != stats.Dropped || sequence != stats.LastSequence {
		t.Fatal("foreign spool accounting modified", stream, queued, dropped, sequence, err)
	}
	var retained int64
	if err = db.QueryRow("SELECT coalesce(sum(length(payload)),0) FROM telemetry_outbox").Scan(&retained); err != nil || retained != stats.QueuedBytes {
		t.Fatal("foreign payload trimmed", retained, err)
	}
}

// The integrated previous spool schema has real queued observations and
// no delivery table. Reconstruct it without duplicating schema SQL.
func TestTelemetrySpoolV1Upgrade(t *testing.T) {
	ctx := context.Background()
	journal := filepath.Join(t.TempDir(), "journal.db")
	s := openSpool(t, journal, 4096)
	stats, _, err := s.Append(ctx, fixtureObservation())
	if err != nil {
		t.Fatal(err)
	}
	rec, ok, err := s.Peek(ctx)
	if err != nil || !ok {
		t.Fatal("missing pre-upgrade record", err)
	}
	if _, err = s.db.Exec("DROP TABLE telemetry_delivery; PRAGMA user_version=1"); err != nil {
		s.Close()
		t.Fatal(err)
	}
	s.Close()
	s = openSpool(t, journal, 4096)
	defer s.Close()
	got, err := s.Stats(ctx)
	if err != nil || got != stats {
		t.Fatal("schema upgrade changed accounting", got, stats, err)
	}
	after, ok, err := s.Peek(ctx)
	if err != nil || !ok || !reflect.DeepEqual(rec, after) {
		t.Fatal("schema upgrade changed raw record", after, err)
	}
	if _, _, exists, err := readDelivery(ctx, s.db); err != nil || exists {
		t.Fatal("unexpected pending delivery", exists, err)
	}
	var version int
	if err = s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Fatal("schema upgrade missing", version, err)
	}
}
