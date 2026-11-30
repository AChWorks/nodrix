package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Extends the existing disposable PostgreSQL/mTLS fault matrix. No
// installed node credentials, interfaces or live service state are used.
func testTelemetryHistory(t *testing.T, ctx context.Context, store *controller.Store, a, b *fixtureNode) {
	t.Helper()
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
	// Telemetry must not wait behind an active node management lock.
	p7 := appendSample()
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", a.id); err != nil {
		t.Fatal(err)
	}
	if _, err = a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, httpStatus(422)) {
		t.Fatal("expected retryable lock failure", err)
	}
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
	if _, err = a.sync.publishTelemetry(ctx, sp, previous); !errors.Is(err, httpStatus(422)) {
		t.Fatal("failed persistence ACKed", err)
	}
	checkHead(p7)
	progress(p1, 6, 3, 5, 3)
	if _, err = db.Exec(ctx, "ALTER TABLE telemetry_observations DROP CONSTRAINT fixture_no_seven"); err != nil {
		t.Fatal(err)
	}
	publish()
	progress(p1, 7, 3, 7, 4)
	// New spool incarnation may start at one without overwriting history.
	sp.Close()
	sp = openA(filepath.Join(t.TempDir(), "journal.db"))
	newRecord := appendSample()
	if newRecord.Stream == p1.Stream || newRecord.Sequence != 1 {
		t.Fatal("spool recreation reused identity", newRecord)
	}
	publish()
	progress(newRecord, 1, 0, 1, 1)
	progress(p1, 7, 3, 7, 4)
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
	if err = store.Revoke(ctx, a.id); err != nil {
		t.Fatal(err)
	}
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
	t.Log("actual PostgreSQL + mTLS telemetry: exact raw history, lost committed ACK/reopen, partition and local loss, conflicting and pruned identity protection, failed persistence, node isolation/revocation, independent new spool")
}
