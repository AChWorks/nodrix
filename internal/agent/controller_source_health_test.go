package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual authenticated poll, acquisition, durable SQLite spool, lost ACK,
// retry and exact PostgreSQL read. No deployed peer/service claim.
func testSourceHealth(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	if err := b.sync.scheduledCycle(ctx); err != nil {
		t.Fatal(err)
	}
	anchor := b.j.sourceAnchor.Load()
	if anchor == nil || *anchor == "" {
		t.Fatal("authenticated poll did not provide a source anchor")
	}
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "source"), b.id, "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	no := false
	c, err := NewTelemetryCollector(b.j, sp, time.Millisecond, 5*time.Second, TelemetrySources{STLLinks: &no, NodeResources: &NodeResourceSelection{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = c.step(ctx, ""); err != nil {
		t.Fatal(err)
	}
	for c.nodePending != nil && len(c.nodePending) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if _, _, _, err = c.step(ctx, ""); err != nil {
		t.Fatal(err)
	}
	p, err := sp.publication(ctx)
	var sample evidence.NodeResourceEvidence
	if err != nil || p.Sequence != 1 || json.Unmarshal(p.Observation, &sample) != nil || sample.SourceAnchor != *anchor {
		t.Fatal("actual collector lost pre-acquisition anchor", err)
	}
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	query := func(p protocol.TelemetryPublication) controller.SourceObservationQuery {
		return controller.SourceObservationQuery{Node: p.Node, Epoch: p.Epoch, Resource: sample.Resource, Stream: p.Stream, Sequence: p.Sequence, PayloadSHA256: p.PayloadSHA256}
	}
	q := query(p)
	read := func(store *controller.Store, q controller.SourceObservationQuery, age time.Duration, want string) controller.SourceObservationAssessment {
		t.Helper()
		out, err := store.ReadSourceObservation(ctx, q, age, time.Hour)
		if err != nil || out.Source.State != want || out.Reference.PayloadSHA256 != q.PayloadSHA256 || out.Reference.Stream != q.Stream ||
			out.Reference.Sequence != q.Sequence || !out.NodeEnrolled || out.NodeRevoked {
			t.Fatalf("source=%+v receipt=%+v ref=%+v want=%s err=%v", out.Source, out.Receipt, out.Reference, want, err)
		}
		return out
	}
	receiptStamp := func(q controller.SourceObservationQuery) string {
		t.Helper()
		var token string
		if err := db.QueryRow(ctx, "SELECT COALESCE(receipt_clock,'') FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", q.Node, q.Epoch, q.Stream, q.Sequence).Scan(&token); err != nil {
			t.Fatal(err)
		}
		return token
	}
	b.fault.loseTelemetry = true
	if _, err = b.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("lost ACK not reproduced", err)
	}
	first := read(s, q, time.Hour, "recent")
	token := receiptStamp(q)
	if token == "" || first.Source.LowerAge == nil || first.Source.UpperAge == nil ||
		*first.Source.LowerAge > *first.Source.UpperAge || first.Receipt.State != "recent" {
		t.Fatal("missing causal bounds", first.Source)
	}
	if ack, err := b.sync.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); err != nil || ack != p.TelemetryPosition {
		t.Fatal("exact retry", err)
	}
	retry := read(s, q, time.Hour, "recent")
	if receiptStamp(q) != token || !retry.Reference.ReceivedAt.Equal(first.Reference.ReceivedAt) {
		t.Fatal("retry refreshed first receipt")
	}
	if old := read(s, q, time.Nanosecond, "stale"); old.Receipt.State != "recent" {
		t.Fatal("receipt and source age conflated", old.Receipt)
	}
	// DB wall-clock inconsistency cannot change the independent elapsed proof.
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=clock_timestamp()+interval '1 hour' WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", q.Node, q.Epoch, q.Stream, q.Sequence); err != nil {
		t.Fatal(err)
	}
	if skew := read(s, q, time.Hour, "recent"); skew.Receipt.State != "unknown" {
		t.Fatal("wall-clock inconsistency masked", skew.Receipt)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$5 WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", q.Node, q.Epoch, q.Stream, q.Sequence, first.Reference.ReceivedAt); err != nil {
		t.Fatal(err)
	}
	// Exact requested identity, not a recent record substituted by the reader.
	wrong := q
	wrong.PayloadSHA256 = protocol.Digest([]byte("wrong sample"))
	if _, err = s.ReadSourceObservation(ctx, wrong, time.Hour, time.Hour); err == nil {
		t.Fatal("wrong exact digest accepted")
	}
	wrong = q
	wrong.Resource = "backhaul:foreign"
	if _, err = s.ReadSourceObservation(ctx, wrong, time.Hour, time.Hour); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("foreign resource", err)
	}
	// Missing, invalid and future-format advisory anchors must not stop
	// authenticated ingestion or silently turn recent receipts into fresh data.
	for i, value := range []json.RawMessage{nil, json.RawMessage(`"invalid"`), json.RawMessage(`{"future_format":true}`)} {
		var obj map[string]json.RawMessage
		if err = json.Unmarshal(p.Observation, &obj); err != nil {
			t.Fatal(err)
		}
		if value == nil {
			delete(obj, "source_anchor")
		} else {
			obj["source_anchor"] = value
		}
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		next := p
		next.Stream = "source-compat"
		next.Sequence, next.LastSequence = int64(i+1), int64(i+1)
		next.Observation, next.PayloadSHA256 = raw, protocol.Digest(raw)
		var ack protocol.TelemetryPosition
		if err = b.sync.request(ctx, "POST", "/v1/telemetry", next, &ack); err != nil || ack != next.TelemetryPosition {
			t.Fatal("advisory compatibility broke intake", i, err)
		}
		unknown := read(s, query(next), time.Hour, "unknown")
		if unknown.Source.UpperAge != nil || unknown.Source.LowerAge == nil || unknown.Receipt.State != "recent" {
			t.Fatal("missing anchor incorrectly qualified", unknown.Source)
		}
	}
	// A receipt stamp is scoped to the original exact bytes. Substitution
	// with another valid receipt cannot certify a different publication.
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET receipt_clock=(SELECT receipt_clock FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream='source-compat' AND sequence=1) WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", q.Node, q.Epoch, q.Stream, q.Sequence); err != nil {
		t.Fatal(err)
	}
	read(s, q, time.Hour, "unknown")
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET receipt_clock=$5 WHERE node=$1 AND epoch=$2 AND stream=$3 AND sequence=$4", q.Node, q.Epoch, q.Stream, q.Sequence, token); err != nil {
		t.Fatal(err)
	}
	// Same database, epoch and native clock domain retain the original
	// causal bounds across an independent Store reopen. An exact retry
	// on that Store must not refresh the age or the persisted receipt.
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	again := read(reopened, q, time.Hour, "recent")
	if again.Source.LowerAge == nil || again.Source.UpperAge == nil ||
		*again.Source.LowerAge < *retry.Source.LowerAge ||
		*again.Source.UpperAge < *retry.Source.UpperAge {
		t.Fatal("same-domain reopen lost or refreshed acquisition bounds", again.Source)
	}
	if ack, err := reopened.AcceptTelemetry(ctx, b.id, p); err != nil || ack != p.TelemetryPosition {
		t.Fatal("same-domain exact retry", err)
	}
	if receiptStamp(q) != token || !again.Reference.ReceivedAt.Equal(first.Reference.ReceivedAt) {
		t.Fatal("reopen changed first receipt")
	}
	read(reopened, q, time.Nanosecond, "stale")
	reopened.Close()
	// Reproduce a populated pre-proof schema in the disposable database.
	// Migration is additive and cannot assign a new clock to old rows.
	if _, err = db.Exec(ctx, "ALTER TABLE telemetry_observations DROP COLUMN receipt_clock"); err != nil {
		t.Fatal(err)
	}
	upgraded, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer upgraded.Close()
	migrated := read(upgraded, q, time.Hour, "unknown")
	if !migrated.Reference.ReceivedAt.Equal(first.Reference.ReceivedAt) || receiptStamp(q) != "" {
		t.Fatal("migration altered historical evidence")
	}
	t.Log("source health: authenticated poll/actual node acquisition, exact SQLite/PostgreSQL/mTLS, lost ACK, independent clock bounds, malformed/legacy anchors, digest scope, receipt substitution, restart and populated migration PASS")
}
