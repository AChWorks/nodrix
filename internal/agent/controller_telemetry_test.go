package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Extends the existing disposable PostgreSQL/mTLS fault matrix. No
// installed node credentials, interfaces or live service state are used.
func testTelemetryHistory(t *testing.T, ctx context.Context, store *controller.Store, a, b *fixtureNode) {
	t.Helper()
	a.sync.telemetryAllowed.Store(true)
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	// This fixture check also exercises the durable-commit override when
	// the test DSN explicitly selects synchronous_commit=off.
	if _, err = db.Exec(ctx, "ALTER TABLE telemetry_observations ADD CONSTRAINT fixture_sync_commit CHECK(current_setting('synchronous_commit')<>'off') NOT VALID"); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(context.Background(), "ALTER TABLE telemetry_observations DROP CONSTRAINT IF EXISTS fixture_sync_commit")
	var syncCommit string
	if err = db.QueryRow(ctx, "SHOW synchronous_commit").Scan(&syncCommit); err != nil {
		t.Fatal(err)
	}
	t.Log("fixture connection synchronous_commit:", syncCommit)
	sample := fixtureObservation()
	sample.Node = a.id
	sample.Reason += " <raw>"
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	openA := func(path string) *TelemetrySpool {
		t.Helper()
		sp, err := OpenTelemetrySpool(ctx, path, a.id, "epoch-a", int64(len(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := openA(a.path)
	defer func() { sp.Close() }()
	var previous protocol.TelemetryPosition
	appendSample := func() protocol.TelemetryPublication {
		t.Helper()
		if _, _, err := sp.Append(ctx, sample); err != nil {
			t.Fatal(err)
		}
		p, err := sp.publication(ctx)
		if err != nil || p.Sequence == 0 || p.Validate() != nil {
			t.Fatal("publication unavailable", p, err)
		}
		return p
	}
	publish := func() protocol.TelemetryPosition {
		t.Helper()
		next, err := a.sync.publishTelemetry(ctx, sp, previous)
		if err != nil {
			t.Fatal("publication failed", err)
		}
		previous = next
		return next
	}
	checkHead := func(want protocol.TelemetryPublication) {
		t.Helper()
		p, err := sp.publication(ctx)
		if err != nil || !reflect.DeepEqual(p, want) {
			t.Fatal("pending publication changed", p, err)
		}
	}
	stored := func(p protocol.TelemetryPublication) time.Time {
		t.Helper()
		var payload []byte
		var digest, resource string
		var started, observed, received time.Time
		err := db.QueryRow(ctx, `SELECT payload,payload_sha256,resource,started_at,observed_at,received_at
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4`, p.Node, p.Epoch, p.Stream, p.Sequence).Scan(&payload, &digest, &resource, &started, &observed, &received)
		if err != nil || string(payload) != string(p.Observation) || digest != p.PayloadSHA256 || resource != sample.Resource ||
			!started.Equal(sample.StartedAt.Truncate(time.Microsecond)) || !observed.Equal(sample.ObservedAt.Truncate(time.Microsecond)) || received.IsZero() {
			t.Fatal("history evidence mismatch", digest, resource, started, observed, received, err)
		}
		return received
	}
	progress := func(p protocol.TelemetryPublication, last, dropped, accepted, count int64) {
		t.Helper()
		var l, d, a, n int64
		err := db.QueryRow(ctx, `SELECT last_sequence,dropped,accepted_sequence,
(SELECT count(*) FROM telemetry_observations o WHERE o.node=s.node AND o.epoch=s.epoch AND o.stream=s.stream)
FROM telemetry_streams s WHERE node=$1 AND epoch=$2 AND stream=$3`, p.Node, p.Epoch, p.Stream).Scan(&l, &d, &a, &n)
		if err != nil || l != last || d != dropped || a != accepted || n != count {
			t.Fatalf("stream progress got %d/%d/%d/%d want %d/%d/%d/%d: %v", l, d, a, n, last, dropped, accepted, count, err)
		}
	}
	request := func(client *Syncer, p protocol.TelemetryPublication, want httpStatus) {
		t.Helper()
		var ack protocol.TelemetryPosition
		err := client.request(ctx, "POST", "/v1/telemetry", p, &ack)
		if want == 200 {
			if err != nil || ack != p.TelemetryPosition {
				t.Fatal("exact ack failed", ack, err)
			}
		} else if !errors.Is(err, want) {
			t.Fatalf("expected HTTP %d, got %v", want, err)
		}
	}
	p1 := appendSample()
	beforeLost := a.fault.lost
	a.fault.loseTelemetry = true
	if _, err := a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, io.ErrUnexpectedEOF) || a.fault.lost != beforeLost+1 {
		t.Fatal("did not lose committed telemetry acknowledgment", err)
	}
	checkHead(p1)
	received := stored(p1)
	progress(p1, 1, 0, 1, 1)
	sp.Close()
	sp = openA(a.path)
	checkHead(p1)
	publish()
	if !stored(p1).Equal(received) {
		t.Fatal("exact retry replaced original receipt timestamp")
	}
	progress(p1, 1, 0, 1, 1)
	// A different enrolled certificate cannot publish A's record.
	request(b.sync, p1, 403)
	wrong := p1
	wrong.Node = b.id
	request(b.sync, wrong, 403) // inner evidence still names A
	wrong = p1
	wrong.Epoch = "other-epoch"
	request(a.sync, wrong, 403)
	conflict := p1
	changed := sample
	changed.Reason = "different evidence at same publication identity"
	conflict.Observation, _ = json.Marshal(changed)
	conflict.PayloadSHA256 = protocol.Digest(conflict.Observation)
	request(a.sync, conflict, 409)
	bad := p1
	bad.PayloadSHA256 = protocol.Digest([]byte("wrong"))
	request(a.sync, bad, 422)
	progress(p1, 1, 0, 1, 1)
	// A second accepted response is lost; local FIFO eviction then removes
	// the in-flight row. Its local drop is not proof of remote loss.
	p2 := appendSample()
	a.fault.loseTelemetry = true
	if _, err := a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	stored(p2)
	p3 := appendSample()
	if p3.Sequence != 3 || p3.Dropped != 1 {
		t.Fatal("expected eviction", p3)
	}
	publish()
	progress(p1, 3, 1, 3, 3)
	stored(p2)
	stored(p3)
	// During partition, a gap can represent a row never delivered. An
	// independently enrolled peer continues, even with the same stream ID.
	a.fault.offline = true
	p4 := appendSample()
	if _, err := a.sync.publishTelemetry(ctx, sp, previous); err == nil {
		t.Fatal("partition did not apply")
	}
	checkHead(p4)
	peer := p1
	peer.Node = b.id
	peerSample := sample
	peerSample.Node = b.id
	peer.Observation, _ = json.Marshal(peerSample)
	peer.PayloadSHA256 = protocol.Digest(peer.Observation)
	request(b.sync, peer, 200)
	stored(peer)
	progress(peer, 1, 0, 1, 1)
	p5 := appendSample()
	if p5.Sequence != 5 || p5.Dropped != 2 {
		t.Fatal("expected partition eviction", p5)
	}
	a.fault.offline = false
	publish()
	progress(p1, 5, 2, 5, 4)
	request(a.sync, p4, 409) // unseen old sequence cannot be resurrected
	request(a.sync, p2, 200) // exact retained stale retry can ACK, not regress
	progress(p1, 5, 2, 5, 4)
	// A status-only snapshot records loss even when every retained
	// observation has gone. It never advances accepted_sequence.
	oversize := sample
	oversize.Reason += string(make([]byte, len(raw)))
	if _, lost, err := sp.Append(ctx, oversize); err != nil || !lost {
		t.Fatal("oversize fixture", err)
	}
	status, err := sp.publication(ctx)
	if err != nil || status.Sequence != 0 || status.LastSequence != 6 || status.Dropped != 3 {
		t.Fatal(status, err)
	}
	publish()
	progress(p1, 6, 3, 5, 4)
	oldStatus := status
	oldStatus.LastSequence = 5
	oldStatus.Dropped = 2
	request(a.sync, oldStatus, 409)
	// Retention will be policy-driven separately. Simulate an expired
	// historical row only in this disposable DB; the stream frontier
	// survives and forbids re-creation of the removed publication.
	if _, err = db.Exec(ctx, "DELETE FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", p1.Node, p1.Epoch, p1.Stream, p1.Sequence); err != nil {
		t.Fatal(err)
	}
	request(a.sync, p1, 409)
	progress(p1, 6, 3, 5, 3)
	// An exclusive identity transition (the revocation lock mode) must
	// prevent new telemetry admission without waiting.
	p7 := appendSample()
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", a.id); err != nil {
		t.Fatal(err)
	}
	// Assert real server-side causal diagnostics match the correlation
	// received by the Agent. No fabricated PG errors or HTTP handlers.
	expectAdmissionFailure := func(stage, state, constraint string) {
		t.Helper()
		var logs bytes.Buffer
		previousLogger := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer slog.SetDefault(previousLogger)
		_, failure := a.sync.publishTelemetry(ctx, sp, previous)
		var remote *controllerHTTPError
		if !errors.Is(failure, httpStatus(422)) || !errors.As(failure, &remote) || !diagnostic.ValidRequestID(remote.RequestID) {
			t.Fatal("missing real admission failure correlation", failure)
		}
		var found bool
		decoder := json.NewDecoder(&logs)
		for {
			var entry map[string]any
			e := decoder.Decode(&entry)
			if errors.Is(e, io.EOF) {
				break
			}
			if e != nil {
				t.Fatal(e)
			}
			if entry["request_id"] != remote.RequestID {
				continue
			}
			if entry["stage"] != stage || entry["sqlstate"] != state || entry["node"] != a.id || entry["epoch"] != p7.Epoch ||
				entry["stream"] != p7.Stream || entry["sequence"] != float64(p7.Sequence) || entry["status"] != float64(422) {
				t.Fatal("incorrect real diagnostic fields", entry)
			}
			if constraint != "" && entry["constraint"] != constraint {
				t.Fatal("lost constraint identity", entry)
			}
			if entry["cause"] == "" || entry["class"] == "" {
				t.Fatal("missing diagnostic classification", entry)
			}
			found = true
			t.Logf("real PG failure correlation: request_id=%s stage=%s sqlstate=%s class=%s constraint=%s", remote.RequestID, stage, state, entry["class"], constraint)
		}
		if !found {
			t.Fatal("controller diagnostic missing", remote.RequestID)
		}
	}
	expectAdmissionFailure("telemetry.lock_node", "55P03", "")
	checkHead(p7)
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	progress(p1, 6, 3, 5, 3)
	// Inject a DB admission failure in a disposable schema. No ACK or
	// partial advancement is allowed after a failed write.
	if _, err = db.Exec(ctx, "ALTER TABLE telemetry_observations ADD CONSTRAINT fixture_no_seven CHECK(sequence<>7) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(context.Background(), "ALTER TABLE telemetry_observations DROP CONSTRAINT IF EXISTS fixture_no_seven")
	expectAdmissionFailure("telemetry.insert_observation", "23514", "fixture_no_seven")
	checkHead(p7)
	progress(p1, 6, 3, 5, 3)
	if _, err = db.Exec(ctx, "ALTER TABLE telemetry_observations DROP CONSTRAINT fixture_no_seven"); err != nil {
		t.Fatal(err)
	}
	// Reverse contention: an ordinary management writer's NO KEY UPDATE
	// lock remains compatible with telemetry's independent identity lock.
	lock, err = db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", a.id); err != nil {
		t.Fatal(err)
	}
	publish()
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	progress(p1, 7, 3, 7, 4)

	// Hold a real storage relation lock after telemetry has acquired
	// its identity and stream locks, before its observation INSERT can
	// complete. Observe the blocked production request in pg_locks.
	observer, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(ctx)
	waitFor := func(query string, want bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var found bool
			if err := observer.QueryRow(ctx, query).Scan(&found); err != nil {
				t.Fatal(err)
			}
			if found == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("database wait state not observed: %t, %s", want, query)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitInsert := `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='relation' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND relation='telemetry_observations'::regclass AND mode='RowExclusiveLock' AND NOT granted)`
	blockWrite := func() pgx.Tx {
		t.Helper()
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tx.Rollback(context.Background()) })
		if _, err = tx.Exec(ctx, "LOCK TABLE telemetry_observations IN SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		return tx
	}
	type attempt struct {
		ack protocol.TelemetryPosition
		err error
	}
	startPublication := func(c context.Context) <-chan attempt {
		t.Helper()
		out := make(chan attempt, 1)
		pos := previous
		go func() { ack, err := a.sync.publishTelemetry(c, sp, pos); out <- attempt{ack, err} }()
		waitFor(waitInsert, true)
		return out
	}
	// Actual production mTLS poll, remote receipt, and local-evidence
	// admission must complete while telemetry is still blocked.
	p8 := appendSample()
	block := blockWrite()
	out := startPublication(ctx)
	mgmtCtx, mgmtCancel := context.WithTimeout(ctx, 2*time.Second)
	defer mgmtCancel()
	command := a.command("telemetry-held-management", "inspect", 2)
	if err = store.Enqueue(mgmtCtx, command, command.Actor); err != nil {
		t.Fatal("enqueue blocked by telemetry", err)
	}
	execute(t, a.j, a.command("telemetry-held-local", "inspect", 2), "local", "verified")
	if err = a.sync.cycle(mgmtCtx); err != nil {
		t.Fatal("poll or receipt blocked by telemetry", err)
	}
	job, err := store.Job(mgmtCtx, command.ID)
	if err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("management receipt absent while telemetry held", job, err)
	}
	pending, err := a.j.Outbox(mgmtCtx)
	if err != nil || len(pending) != 0 {
		t.Fatal("management outbox did not drain", pending, err)
	}
	var evidenceCount int
	if err = observer.QueryRow(mgmtCtx, "SELECT count(*) FROM local_evidence WHERE node=$1 AND id='telemetry-held-local'", a.id).Scan(&evidenceCount); err != nil || evidenceCount != 1 {
		t.Fatal("local evidence not committed", evidenceCount, err)
	}
	waitFor(waitInsert, true)
	select {
	case got := <-out:
		t.Fatal("telemetry completed before storage released", got)
	default:
	}
	if err = block.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	got := <-out
	if got.err != nil || got.ack != p8.TelemetryPosition {
		t.Fatal("held telemetry failed after release", got)
	}
	previous = got.ack
	progress(p1, 8, 3, 8, 5)
	t.Log("PG/mTLS: held admitted telemetry does not block enqueue, poll, receipt or local evidence; reverse lock compatibility PASS")

	// Cancel a second admitted publication while blocked. It must not
	// advance durable state or ACK SQLite. Retry the exact saved attempt.
	p9 := appendSample()
	block = blockWrite()
	pubCtx, pubCancel := context.WithCancel(ctx)
	out = startPublication(pubCtx)
	pubCancel()
	got = <-out
	if !errors.Is(got.err, context.Canceled) {
		t.Fatal("canceled telemetry did not return cancellation", got)
	}
	waitFor(waitInsert, false)
	if err = block.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	progress(p1, 8, 3, 8, 5)
	checkHead(p9)
	pendingPublication, conflicted, exists, err := readDelivery(ctx, sp.db)
	if err != nil || !exists || conflicted || !reflect.DeepEqual(pendingPublication, p9) {
		t.Fatal("cancellation lost exact in-flight snapshot", pendingPublication, err)
	}
	publish()
	progress(p1, 9, 3, 9, 6)

	// Actual restored spool: preserve a closed, internally consistent
	// copy before allocation, advance the Controller, then restore the
	// older SQLite file and allocate different bytes at the same ID.
	sp.Close()
	originalPath := a.path + ".telemetry"
	backup, err := os.ReadFile(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	sp = openA(a.path)
	p10 := appendSample()
	publish()
	originalReceived := stored(p10)
	progress(p1, 10, 3, 10, 7)
	sp.Close()
	advancedPath := a.path + ".advanced.telemetry"
	if err = os.Rename(originalPath, advancedPath); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(originalPath, backup, 0600); err != nil {
		t.Fatal(err)
	}
	sp = openA(a.path)
	restoredSample := sample
	restoredSample.Reason = strings.Replace(sample.Reason, "<raw>", "<bad>", 1)
	if _, lost, err := sp.Append(ctx, restoredSample); err != nil || lost {
		t.Fatal("restored sample not queued", lost, err)
	}
	restored, err := sp.publication(ctx)
	if err != nil || restored.Sequence != p10.Sequence || restored.Stream != p10.Stream || restored.PayloadSHA256 == p10.PayloadSHA256 {
		t.Fatal("fixture not conflicting", restored, err)
	}
	if _, err = a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, ErrTelemetryReconciliation) || !errors.Is(err, httpStatus(409)) {
		t.Fatal("actual restore conflict not latched", err)
	}
	for i := 0; i < 12; i++ {
		if _, _, err = sp.Append(ctx, sample); err != nil {
			t.Fatal(err)
		}
	}
	sp.Close()
	sp = openA(a.path)
	stats, err := sp.Stats(ctx)
	if err != nil || stats.LastSequence <= 10 || stats.QueuedBytes > int64(len(raw)) {
		t.Fatal("bounded collection did not advance", stats, err)
	}
	saved, conflicted, exists, err := readDelivery(ctx, sp.db)
	if err != nil || !exists || !conflicted || !reflect.DeepEqual(saved, restored) {
		t.Fatal("restore evidence lost", saved, err)
	}
	if _, err = a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, ErrTelemetryReconciliation) {
		t.Fatal("restore conflict silently cleared", err)
	}
	progress(p1, 10, 3, 10, 7)
	if !stored(p10).Equal(originalReceived) {
		t.Fatal("conflict modified central history")
	}
	// The isolated conflicted sender does not affect its own management
	// cycle or another enrolled peer.
	if err = a.sync.cycle(ctx); err != nil {
		t.Fatal("conflict blocked management", err)
	}
	request(b.sync, peer, 200)
	progress(peer, 1, 0, 1, 1)
	// Explicit recovery: stop/close, archive owned spool, open fresh at
	// the original path. No evidence deletion or rewriting.
	sp.Close()
	archiveBase := a.path + ".conflicted"
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err = os.Stat(originalPath + suffix); !os.IsNotExist(err) {
			t.Fatal("unexpected closed-spool sidecar", err)
		}
	}
	if err = os.Rename(originalPath, archiveBase+".telemetry"); err != nil {
		t.Fatal(err)
	}
	sp = openA(a.path)
	archive := openA(archiveBase)
	saved, conflicted, exists, err = readDelivery(ctx, archive.db)
	archive.Close()
	if err != nil || !exists || !conflicted || !reflect.DeepEqual(saved, restored) {
		t.Fatal("explicit archive lost first conflict", err)
	}
	t.Log("PG/mTLS: cancellation/rollback exact retry, actual SQLite restore conflict, FIFO advancement/restart and explicit archive/new incarnation PASS")
	newRecord := appendSample()
	if newRecord.Stream == p1.Stream || newRecord.Sequence != 1 {
		t.Fatal("spool recreation reused identity", newRecord)
	}
	publish()
	progress(newRecord, 1, 0, 1, 1)
	progress(p1, 10, 3, 10, 7)
	// Reopen actual Controller storage, preserving duplicate detection.
	reopened, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if ack, err := reopened.AcceptTelemetry(ctx, a.id, newRecord); err != nil || ack != newRecord.TelemetryPosition {
		t.Fatal("durable replay after reopen", ack, err)
	}
	if _, err := reopened.AcceptTelemetry(ctx, a.id, p1); !errors.Is(err, controller.ErrTelemetryConflict) {
		t.Fatal("retired row resurrected after reopen", err)
	}
	// Revocation is deliberately exclusive. Start it behind an already
	// admitted publication; it cannot finish until that transaction
	// commits or rolls back. No subsequent admission is permitted.
	next := appendSample()
	block = blockWrite()
	out = startPublication(ctx)
	revoked := make(chan error, 1)
	go func() { revoked <- store.Revoke(ctx, a.id) }()
	waitFor(`SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE 'SELECT id FROM nodes WHERE id=%FOR UPDATE%')`, true)
	select {
	case err := <-revoked:
		t.Fatal("revocation completed before admitted telemetry", err)
	default:
	}
	if err = block.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	got = <-out
	if got.err != nil || got.ack != next.TelemetryPosition {
		t.Fatal("admitted telemetry failed", got)
	}
	if err = <-revoked; err != nil {
		t.Fatal("revocation failed", err)
	}
	progress(next, 2, 0, 2, 2)
	request(a.sync, newRecord, 403)
	if _, err = store.AcceptTelemetry(ctx, a.id, newRecord); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("revoked node accepted in transaction", err)
	}
	request(b.sync, peer, 200)
	progress(peer, 1, 0, 1, 1)
	for _, node := range []*fixtureNode{a, b} {
		out, err := node.j.Outbox(ctx)
		if err != nil || len(out) != 0 {
			t.Fatal("telemetry altered management receipts", node.id, out, err)
		}
	}
	t.Log("actual PostgreSQL + mTLS telemetry: history, lock isolation, cancellation, restore conflict/archive, exact retry, peer independence, serialized revocation PASS")
}
