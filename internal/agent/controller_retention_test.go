package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// This extends the same disposable real PostgreSQL/mTLS matrix after
// telemetry history tests. A is revoked and B remains enrolled.
func testHistoryRetention(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	observer, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close(ctx)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Use the real owner-controlled Unix socket, including its peer gate,
	// rather than assuming a direct handler call proves authorization.
	dir, err := os.MkdirTemp("", "ndx-ret-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	var allow atomic.Bool
	allow.Store(true)
	srv, listener, err := localapi.Listen(socket, s.Local(3*time.Second), func(uid uint32) bool { return allow.Load() && uid == uint32(os.Geteuid()) })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	tr := &http.Transport{DialContext: func(c context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", socket)
	}}
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	defer func() { tr.CloseIdleConnections(); srv.Close(); <-done }()
	path := func(node, kind string) string { return "/v1/nodes/" + node + "/telemetry/" + kind }
	get := func(p string, want int, out any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost"+p, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET %s status %d want %d", p, resp.StatusCode, want)
		}
		if out != nil {
			if err = json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
	}
	history := func(node, raw string) controller.TelemetryHistoryPage {
		t.Helper()
		var page controller.TelemetryHistoryPage
		get(path(node, "history")+raw, 200, &page)
		if page.Node != node || page.Epoch != "epoch-a" || page.Observations == nil {
			t.Fatal("invalid page", page)
		}
		for _, row := range page.Observations {
			if protocol.Digest(row.Payload) != row.PayloadSHA256 {
				t.Fatal("raw payload changed", row.Sequence)
			}
		}
		return page
	}
	streams := func(node string) controller.TelemetryStreamPage {
		t.Helper()
		var page controller.TelemetryStreamPage
		get(path(node, "streams"), 200, &page)
		if page.Node != node || page.Epoch != "epoch-a" || page.Streams == nil {
			t.Fatal("invalid stream page", page)
		}
		return page
	}
	state := func(node, stream string) controller.TelemetryStreamState {
		t.Helper()
		for _, st := range streams(node).Streams {
			if st.Stream == stream {
				return st
			}
		}
		t.Fatal("missing stream frontier", node, stream)
		return controller.TelemetryStreamState{}
	}
	oldA := streams(a.id)
	original := history(a.id, "")
	originalB := history(b.id, "")
	if len(oldA.Streams) != 2 || len(original.Observations) != 9 || len(originalB.Observations) != 1 {
		t.Fatal("unexpected populated history fixture", len(oldA.Streams), len(original.Observations), len(originalB.Observations))
	}
	var streamA string
	for _, st := range oldA.Streams {
		if st.AcceptedSequence == 10 {
			streamA = st.Stream
		}
		if st.PrunedCount != 0 || st.LastPrunedAt != nil {
			t.Fatal("initial policy stats not empty", st)
		}
	}
	if streamA == "" {
		t.Fatal("missing original A stream")
	}
	streamB := originalB.Observations[0].Stream

	// Reconstruct the immediately preceding populated telemetry schema,
	// not an empty database. Actual migration must retain every raw row.
	exec("DROP INDEX telemetry_retention_time,telemetry_node_history; ALTER TABLE telemetry_streams DROP COLUMN pruned_count,DROP COLUMN last_pruned_at")
	upgraded, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	upgraded.Close()
	if !reflect.DeepEqual(original, history(a.id, "")) || !reflect.DeepEqual(originalB, history(b.id, "")) || !reflect.DeepEqual(oldA, streams(a.id)) {
		t.Fatal("populated telemetry migration changed historical data")
	}
	allow.Store(false)
	get(path(a.id, "history"), 403, nil)
	get(path(a.id, "streams"), 403, nil)
	allow.Store(true)
	for _, kind := range []string{"history", "streams"} {
		if err = b.sync.request(ctx, "GET", path(a.id, kind), nil, nil); !errors.Is(err, httpStatus(404)) {
			t.Fatal("history exposed remotely", kind, err)
		}
		get(path("unknown-node", kind), 404, nil)
	}
	empty := history("fault-node-empty", "")
	if len(empty.Observations) != 0 || len(streams("fault-node-empty").Streams) != 0 {
		t.Fatal("no-history node confused with evidence")
	}
	for _, raw := range []string{"?limit=0", "?basis=bogus", "?unknown=value", "?cursor=bad", "?stream=x&stream=y"} {
		get(path(a.id, "history")+raw, 400, nil)
	}

	var now time.Time
	if err = db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	cutoff := now.Add(-time.Hour).Truncate(time.Microsecond)
	expiredA := cutoff.Add(-2 * time.Hour)
	expiredB := cutoff.Add(-time.Hour)
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE node=$2", cutoff, a.id)
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND stream=$3 AND sequence IN(2,3,5)", expiredA, a.id, streamA)
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE node=$2", expiredB, b.id)
	all := history(a.id, "")
	first := history(a.id, "?limit=1")
	if len(first.Observations) != 1 || first.NextCursor == "" || first.Observations[0].Sequence != 2 {
		t.Fatal("stable earliest key missing", first)
	}
	walk := func(node, filter string, limit int64) []controller.TelemetryHistoryRow {
		t.Helper()
		q, _ := url.ParseQuery(filter)
		q.Set("limit", "2")
		var got []controller.TelemetryHistoryRow
		for {
			page := history(node, "?"+q.Encode())
			got = append(got, page.Observations...)
			if page.NextCursor == "" {
				return got
			}
			if int64(len(got)) > limit {
				t.Fatal("pagination did not converge")
			}
			q.Set("cursor", page.NextCursor)
		}
	}
	if got := walk(a.id, "", 9); !reflect.DeepEqual(got, all.Observations) {
		t.Fatal("keyset pagination lost or repeated ties", got)
	}
	q := url.Values{"basis": {"received"}, "from": {cutoff.Format(time.RFC3339Nano)}, "until": {cutoff.Add(time.Nanosecond).Format(time.RFC3339Nano)}}
	if page := history(a.id, "?"+q.Encode()); len(page.Observations) != 6 {
		t.Fatal("half-open timestamp boundary lost rows", len(page.Observations))
	}
	q.Set("from", cutoff.Add(time.Nanosecond).Format(time.RFC3339Nano))
	q.Set("until", cutoff.Add(2*time.Nanosecond).Format(time.RFC3339Nano))
	if page := history(a.id, "?"+q.Encode()); len(page.Observations) != 0 {
		t.Fatal("submicrosecond boundary included older rows")
	}
	q = url.Values{"basis": {"observed"}, "from": {time.Unix(0, 0).UTC().Format(time.RFC3339)}, "until": {time.Unix(300, 0).UTC().Format(time.RFC3339)}}
	if page := history(a.id, "?"+q.Encode()); len(page.Observations) != 9 {
		t.Fatal("observation time filter conflated receipt time")
	}
	q = url.Values{"stream": {streamA}, "resource": {all.Observations[0].Resource}}
	if got := walk(a.id, q.Encode(), 7); len(got) != 7 {
		t.Fatal("resource/stream filtering", len(got))
	}
	get(path(b.id, "history")+"?cursor="+url.QueryEscape(first.NextCursor), 400, nil)
	get(path(a.id, "history")+"?basis=observed&cursor="+url.QueryEscape(first.NextCursor), 400, nil)
	var firstStream, secondStream controller.TelemetryStreamPage
	get(path(a.id, "streams")+"?limit=1", 200, &firstStream)
	if len(firstStream.Streams) != 1 || firstStream.NextCursor == "" {
		t.Fatal("stream pagination", firstStream)
	}
	get(path(a.id, "streams")+"?limit=1&cursor="+url.QueryEscape(firstStream.NextCursor), 200, &secondStream)
	if len(secondStream.Streams) != 1 || secondStream.NextCursor != "" || firstStream.Streams[0].Stream == secondStream.Streams[0].Stream {
		t.Fatal("stream pagination repeated", secondStream)
	}
	get(path(b.id, "streams")+"?cursor="+url.QueryEscape(firstStream.NextCursor), 400, nil)

	prune := func(want int64) {
		t.Helper()
		n, err := s.PruneTelemetryBatch(ctx, cutoff, 1)
		if err != nil || n != want {
			t.Fatal("prune batch", n, want, err)
		}
	}
	// Lock oldest A stream to represent an in-flight exact retry.
	// B still advances and a busy stream is not mistaken for no history.
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT stream FROM telemetry_streams WHERE node=$1 AND epoch='epoch-a' AND stream=$2 FOR UPDATE", a.id, streamA); err != nil {
		t.Fatal(err)
	}
	prune(1)
	prune(0)
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	bState := state(b.id, streamB)
	if bState.PrunedCount != 1 || bState.AcceptedSequence != 1 || bState.LastPrunedAt == nil || len(history(b.id, "").Observations) != 0 {
		t.Fatal("fully pruned stream identity lost", bState)
	}
	oldB := originalB.Observations[0]
	pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", Stream: streamB, Sequence: oldB.Sequence, LastSequence: 1, PayloadSHA256: oldB.PayloadSHA256}, Observation: oldB.Payload}
	var ack protocol.TelemetryPosition
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); !errors.Is(err, httpStatus(409)) {
		t.Fatal("pruned publication resurrected", err)
	}
	prune(1)
	aState := state(a.id, streamA)
	if aState.PrunedCount != 1 || aState.AcceptedSequence != 10 || aState.Dropped != 3 {
		t.Fatal("retention changed frontier or local loss", aState)
	}
	after := history(a.id, "?cursor="+url.QueryEscape(first.NextCursor))
	if len(after.Observations) != 8 || !reflect.DeepEqual(after.Observations, all.Observations[1:]) {
		t.Fatal("deleted cursor row prevented keyset continuation", len(after.Observations))
	}
	// Deletion and counter update are one transaction; force failure.
	exec("ALTER TABLE telemetry_streams ADD CONSTRAINT fixture_prune_failure CHECK(pruned_count<2) NOT VALID")
	if n, err := s.PruneTelemetryBatch(ctx, cutoff, 1); err == nil || n != 0 {
		t.Fatal("partial prune accepted", n, err)
	}
	if !reflect.DeepEqual(aState, state(a.id, streamA)) || !reflect.DeepEqual(after.Observations, history(a.id, "").Observations) {
		t.Fatal("failed prune changed history or counts")
	}
	exec("ALTER TABLE telemetry_streams DROP CONSTRAINT fixture_prune_failure")

	// New sequence at the same stream is valid even when observed time
	// is ancient. Receipt time, not Node clock, controls retention.
	pub.Sequence, pub.LastSequence = 2, 2
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); err != nil || ack != pub.TelemetryPosition {
		t.Fatal("late new observation rejected", ack, err)
	}
	newB := history(b.id, "")
	if len(newB.Observations) != 1 || newB.Observations[0].ObservedAt.After(cutoff) || !newB.Observations[0].ReceivedAt.After(cutoff) {
		t.Fatal("late observation receipt time lost", newB)
	}
	// Move B's new row to an expired receipt time only in the fixture.
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND stream=$3", expiredA.Add(-time.Hour), b.id, streamB)
	// Block DELETE after retention acquired the stream. Management on
	// that very node must still complete; cancel and verify rollback.
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx)
	if _, err = hold.Exec(ctx, "LOCK TABLE telemetry_observations IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	type result struct {
		n   int64
		err error
	}
	pruning := make(chan result, 1)
	go func() { n, err := s.PruneTelemetryBatch(pctx, cutoff, 1); pruning <- result{n, err} }()
	waitFor := func(want bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var found bool
			err := observer.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='relation' AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND relation='telemetry_observations'::regclass AND mode='RowExclusiveLock' AND NOT granted)`).Scan(&found)
			if err != nil {
				t.Fatal(err)
			}
			if found == want {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("prune wait not observed", want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(true)
	mctx, mcancel := context.WithTimeout(ctx, 2*time.Second)
	defer mcancel()
	// The same stream is locked by retention. It cannot ACK an exact
	// retry until the deletion transaction has committed or rolled back.
	if err = b.sync.request(mctx, "POST", "/v1/telemetry", pub, &ack); !errors.Is(err, httpStatus(422)) {
		t.Fatal("retention did not serialize same-stream retry", err)
	}
	cmd := b.command("retention-held-management", "inspect", 0)
	if err = s.Enqueue(mctx, cmd, cmd.Actor); err != nil {
		t.Fatal("retention blocked management enqueue", err)
	}
	execute(t, b.j, b.command("retention-held-local", "inspect", 0), "local", "verified")
	if err = b.sync.cycle(mctx); err != nil {
		t.Fatal("retention blocked poll/receipts", err)
	}
	job, err := s.Job(mctx, cmd.ID)
	if err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("missing receipt", job, err)
	}
	out, err := b.j.Outbox(mctx)
	if err != nil || len(out) != 0 {
		t.Fatal("management outbox blocked", err)
	}
	waitFor(true)
	pcancel()
	got := <-pruning
	if got.err == nil || got.n != 0 {
		t.Fatal("cancel committed deletion", got)
	}
	waitFor(false)
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if len(history(b.id, "").Observations) != 1 || state(b.id, streamB).PrunedCount != 1 {
		t.Fatal("canceled prune deleted evidence")
	}
	// Exact retry of retained B succeeds, preserving receive timestamp.
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); err != nil || ack != pub.TelemetryPosition {
		t.Fatal("retained retry after canceled prune", err)
	}
	if !history(b.id, "").Observations[0].ReceivedAt.Equal(expiredA.Add(-time.Hour)) {
		t.Fatal("retry changed receipt age")
	}

	// A worker using the actual database clock drains remaining expired
	// observations in one-row transactions. Keep boundary rows fresh
	// for this moving-cutoff test.
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE received_at=$2", now, cutoff)
	workerCtx, workerCancel := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		s.RunTelemetryRetention(workerCtx, controller.RetentionPolicy{MaxAge: time.Hour, SweepInterval: 20 * time.Millisecond, BatchRows: 1, BatchTimeout: time.Second})
	}()
	defer func() { workerCancel(); <-workerDone }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if state(a.id, streamA).PrunedCount == 3 && state(b.id, streamB).PrunedCount == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("worker did not drain expired backlog")
		}
		time.Sleep(5 * time.Millisecond)
	}
	workerCancel()
	<-workerDone
	if page := history(a.id, ""); len(page.Observations) != 6 {
		t.Fatal("worker deleted fresh receipt rows", len(page.Observations))
	}
	if page := history(b.id, ""); len(page.Observations) != 0 {
		t.Fatal("worker left expired B row")
	}
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack); !errors.Is(err, httpStatus(409)) {
		t.Fatal("worker allowed resurrection", err)
	}
	bState = state(b.id, streamB)
	if bState.AcceptedSequence != 2 || bState.LastSequence != 2 || bState.PrunedCount != 2 || bState.Dropped != 0 {
		t.Fatal("pruning changed accounting", bState)
	}
	// Reopen Controller; fully pruned frontier and management receipt
	// must survive. No runtime deletes stream identities.
	reopened, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err = reopened.AcceptTelemetry(ctx, b.id, pub); !errors.Is(err, controller.ErrTelemetryConflict) {
		t.Fatal("reopen resurrected row", err)
	}
	if job, err = reopened.Job(ctx, cmd.ID); err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("retention altered management history", job, err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal("retention blocked later management", err)
	}
	t.Log("real PG/mTLS + owner Unix socket: populated migration, exact raw pages/tied keys/deleted cursor, receipt-time retention, busy stream skip, atomic failure/cancel, management independence, worker drain, pruned frontier/reopen PASS")
	t.Run("same_node_contention", func(t *testing.T) { testRetentionManyStreams(t, ctx, s, db) })
}

// Direct SQL supplies only disposable metadata. Authenticated publication,
// retry and management are covered by the preceding real mTLS matrix.
func testRetentionManyStreams(t *testing.T, ctx context.Context, s *controller.Store, db *pgx.Conn) {
	t.Helper()
	const node = "retention-contention-fixture"
	cutoff := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO nodes(id,certificate,join_digest,join_expires) VALUES($1,$1,$1,now())", node)
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, q := range []string{"DELETE FROM telemetry_observations WHERE node=$1", "DELETE FROM telemetry_streams WHERE node=$1", "DELETE FROM nodes WHERE id=$1"} {
			if _, err := db.Exec(clean, q, node); err != nil {
				t.Error("retention fixture cleanup", err)
				break
			}
		}
	}()
	exec(`INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES
($1,'epoch-a','a-busy',4096,4096),($1,'epoch-a','b-busy',2048,2048),($1,'epoch-a','c-next',3,3),
($1,'epoch-a','d-tied',1,1),($1,'epoch-a','e-fresh',1,1),($1,'epoch-a','f-empty',0,0),($1,'other-epoch','a-busy',1,1)`, node)
	exec(`INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256)
SELECT $1,'epoch-a',stream,n,'fixture',receipt,receipt,receipt,convert_to('fixture','UTF8'),$4
FROM (VALUES ('a-busy',4096,$2::timestamptz),('b-busy',2048,$3::timestamptz)) AS fixture(stream,count,receipt)
CROSS JOIN LATERAL generate_series(1,fixture.count) n`, node, cutoff.Add(-4*time.Hour), cutoff.Add(-3*time.Hour), protocol.Digest([]byte("fixture")))
	exec(`INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256)
SELECT $1,epoch,stream,seq,'fixture',receipt,receipt,receipt,convert_to('fixture','UTF8'),$5
FROM (VALUES ('epoch-a','c-next',1,$2::timestamptz),('epoch-a','c-next',2,$2),('epoch-a','c-next',3,$3::timestamptz),
 ('epoch-a','d-tied',1,$2),('epoch-a','e-fresh',1,$3),('other-epoch','a-busy',1,$4::timestamptz)) AS fixture(epoch,stream,seq,receipt)`, node, cutoff.Add(-2*time.Hour), cutoff, cutoff.Add(-5*time.Hour), protocol.Digest([]byte("fixture")))
	read, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close(ctx)
	check := func(epoch, stream string, wantRows, wantMin, wantPruned, wantAccepted int64) {
		t.Helper()
		var rows, min, pruned, accepted int64
		if err := read.QueryRow(ctx, `SELECT count(o.sequence),COALESCE(min(o.sequence),0),st.pruned_count,st.accepted_sequence
FROM telemetry_streams st LEFT JOIN telemetry_observations o USING(node,epoch,stream)
WHERE st.node=$1 AND st.epoch=$2 AND st.stream=$3 GROUP BY st.pruned_count,st.accepted_sequence`, node, epoch, stream).Scan(&rows, &min, &pruned, &accepted); err != nil {
			t.Fatal(err)
		}
		if rows != wantRows || min != wantMin || pruned != wantPruned || accepted != wantAccepted {
			t.Fatalf("stream %s/%s rows=%d min=%d pruned=%d accepted=%d; want %d/%d/%d/%d", epoch, stream, rows, min, pruned, accepted, wantRows, wantMin, wantPruned, wantAccepted)
		}
	}
	prune := func(batch, want int64) {
		t.Helper()
		n, err := s.PruneTelemetryBatch(ctx, cutoff, batch)
		if err != nil || n != want {
			t.Fatal("contention prune", n, want, err)
		}
	}
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT stream FROM telemetry_streams WHERE node=$1 AND epoch='epoch-a' AND stream IN ('a-busy','b-busy') FOR UPDATE", node); err != nil {
		t.Fatal(err)
	}
	// Force multiple ordered fallback pages across a busy backlog. Its selected row must be the
	// only new stream lock, even while the subsequent delete is blocked.
	t.Run("fallback_lock_scope", func(t *testing.T) {
		hold, err := read.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer hold.Rollback(ctx)
		if _, err = hold.Exec(ctx, "LOCK TABLE telemetry_observations IN SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		pctx, cancel := context.WithCancel(ctx)
		type result struct {
			n   int64
			err error
		}
		done := make(chan result, 1)
		go func() { n, err := s.PruneTelemetryBatch(pctx, cutoff, 1); done <- result{n, err} }()
		finished := false
		defer func() {
			cancel()
			if !finished {
				<-done
			}
		}()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var waiting bool
			if err = hold.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='relation'
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND relation='telemetry_observations'::regclass
 AND mode='RowExclusiveLock' AND NOT granted)`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("fallback delete wait not observed")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if _, err = hold.Exec(ctx, "SELECT stream FROM telemetry_streams WHERE node=$1 AND epoch='epoch-a' AND stream='d-tied' FOR UPDATE NOWAIT", node); err != nil {
			t.Fatal("fallback locked unrelated sibling", err)
		}
		cancel()
		got := <-done
		finished = true
		if got.n != 0 || got.err == nil {
			t.Fatal("canceled fallback committed", got)
		}
	})
	check("epoch-a", "c-next", 3, 1, 0, 3)
	prune(1, 1)
	check("epoch-a", "c-next", 2, 2, 1, 3)
	check("epoch-a", "d-tied", 1, 1, 0, 1)
	prune(1, 1)
	check("epoch-a", "c-next", 1, 3, 2, 3)
	prune(1, 1)
	check("epoch-a", "d-tied", 0, 0, 1, 1)
	prune(1, 0)
	check("epoch-a", "a-busy", 4096, 1, 0, 4096)
	check("epoch-a", "b-busy", 2048, 1, 0, 2048)
	check("epoch-a", "e-fresh", 1, 1, 0, 1)
	check("epoch-a", "f-empty", 0, 0, 0, 0)
	check("other-epoch", "a-busy", 1, 1, 0, 1)
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	prune(17, 17)
	check("epoch-a", "a-busy", 4079, 18, 17, 4096)
	t.Log("retention contention: same-node backlogs, paged fallback, sibling lock independence, deterministic ties, exact cutoff/epoch/frontier, resumed progress PASS")
}
