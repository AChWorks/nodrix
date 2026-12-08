package agent

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The existing real PostgreSQL, SQLite and mTLS harness supplies both
// endpoints. Only the native effect adapter is synthetic. This exercises
// Controller admission and partial outcome recovery, not STL internals.
func testPreparedBatchMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	const actor = "prepared-batch-owner"
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	prepare := func(c protocol.Command) protocol.Command {
		t.Helper()
		v, err := s.PreviewOperation(ctx, c, actor)
		must(err)
		return v
	}
	read := func(commands []protocol.Command, states ...string) []controller.Job {
		t.Helper()
		jobs, err := s.ReadPreparedBatch(ctx, commands)
		must(err)
		if len(jobs) != len(states) {
			t.Fatal("incomplete batch observation", len(jobs), states)
		}
		for i, j := range jobs {
			if j.State != states[i] || j.Command.Fingerprint() != commands[i].Fingerprint() {
				t.Fatalf("child %d: %s want %s", i, j.State, states[i])
			}
		}
		return jobs
	}
	// A new higher-schema operation followed by a stale child must roll
	// back the reader marker, newly initialized authority and job rows.
	conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	must(err)
	defer conn.Close(ctx)
	schema := func() int {
		t.Helper()
		var n int
		must(conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&n))
		return n
	}
	before := schema()
	native := plainFixtureResource()
	x := cmd("prepared-rollback-native", "ensure", native, 0)
	x.Node = a.id
	x = prepare(x)
	y := prepare(b.command("prepared-rollback-stale", "ensure", 0))
	y.Fence++
	if err = s.SubmitPreparedBatch(ctx, []protocol.Command{x, y}, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("stale child admitted", err)
	}
	read([]protocol.Command{x, y}, "not_retained", "not_retained")
	if schema() != before {
		t.Fatal("rejected batch advanced schema")
	}
	for _, c := range []protocol.Command{x, y} {
		if _, err = s.Authority(ctx, c.Node, c.Resource.Key()); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("rejected batch left resource authority", err)
		}
	}
	// Use reciprocal real public GRE specs, ordinary jobs and the
	// existing negotiated journal path; there is no new wire codec.
	fa, fb := &fakeEngine{state: map[string]bool{}}, &fakeEngine{state: map[string]bool{}}
	a.registry["stl"], b.registry["stl"] = fa, fb
	a.reopen(t, ctx)
	b.reopen(t, ctx)
	ra := link("dd111111111111111111111111111111", "10.112.0.1/30", "10.112.0.2/30")
	rb := link("dd111111111111111111111111111111", "10.112.0.2/30", "10.112.0.1/30")
	rb.Link.UnderlayLocal, rb.Link.UnderlayPeer = ra.Link.UnderlayPeer, ra.Link.UnderlayLocal
	ca, cb := cmd("prepared-pair-a", "ensure", ra, 0), cmd("prepared-pair-b", "ensure", rb, 0)
	ca.Node, cb.Node = a.id, b.id
	ca, cb = prepare(ca), prepare(cb)
	pair := []protocol.Command{ca, cb}
	read(pair, "not_retained", "not_retained")
	for _, change := range []func(*protocol.Command){
		func(c *protocol.Command) { c.Epoch = "other-epoch" },
		func(c *protocol.Command) { c.Actor = "other-actor" },
		func(c *protocol.Command) { c.Version++ },
		func(c *protocol.Command) { c.Action = "takeover" },
	} {
		bad := cb
		change(&bad)
		if err = s.SubmitPreparedBatch(ctx, []protocol.Command{ca, bad}, actor); err == nil {
			t.Fatal("invalid child admitted")
		}
		read(pair, "not_retained", "not_retained")
	}
	// Reversed concurrent exact submissions use stable node lock order.
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := range cap(results) {
		group := pair
		if i%2 == 1 {
			group = []protocol.Command{cb, ca}
		}
		wg.Go(func() { results <- s.SubmitPreparedBatch(ctx, group, actor) })
	}
	wg.Wait()
	close(results)
	for err = range results {
		must(err)
	}
	read(pair, "queued", "queued")
	// A changed retained job must not publish its new sibling.
	changed := cb
	changed.Action = "inspect"
	additional := prepare(a.command("prepared-conflicting-sibling", "ensure", 0))
	if err = s.SubmitPreparedBatch(ctx, []protocol.Command{additional, changed}, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("changed retained job admitted", err)
	}
	read([]protocol.Command{additional}, "not_retained")
	if _, err = s.ReadPreparedBatch(ctx, []protocol.Command{changed}); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("foreign fingerprint accepted as selected status", err)
	}
	// Independent effects and unknown acknowledgment do not roll back a
	// successful sibling. Recovery uses the ordinary local journal.
	must(a.sync.cycle(ctx))
	read(pair, "verified", "queued")
	fb.fail = true
	must(b.sync.cycle(ctx))
	partial := read(pair, "verified", "uncertain")
	if fa.count != 1 || fb.count != 1 || partial[0].Receipt == nil || partial[1].Receipt == nil {
		t.Fatal("independent effect counts", fa.count, fb.count)
	}
	must(s.SubmitPreparedBatch(ctx, pair, actor))
	must(a.sync.cycle(ctx))
	if fa.count != 1 {
		t.Fatal("replayed successful sibling")
	}
	reconcile := cmd("prepared-pair-reconcile-b", "reconcile", rb, 0)
	reconcile.Node = b.id
	execute(t, b.j, reconcile, "local", "verified")
	fb.fail = false
	b.reopen(t, ctx)
	must(b.sync.cycle(ctx))
	done := read(pair, "verified", "verified")
	if fa.count != 1 || fb.count != 1 || !done[0].Receipt.Equal(*partial[0].Receipt) {
		t.Fatal("recovery duplicated or changed successful effect")
	}
	// Keep caller order when two operations share one resource, even
	// when a separate endpoint appears between them in the batch.
	q1, q2 := ca, ca
	q1.ID, q1.Action = "prepared-read-first", "inspect"
	q2.ID, q2.Action = "prepared-read-second", "inspect"
	q3 := cb
	q3.ID, q3.Action = "prepared-read-peer", "inspect"
	group := []protocol.Command{q1, q3, q2}
	must(s.SubmitPreparedBatch(ctx, group, actor))
	must(a.sync.cycle(ctx))
	read(group, "verified", "queued", "queued")
	must(b.sync.cycle(ctx))
	must(a.sync.cycle(ctx))
	read(group, "verified", "verified", "verified")
	t.Log("PREPARED_BATCH_PG_MTLS_PASS atomic rollback/schema/authority, concurrent exact replay, per-resource FIFO, exact snapshot, partial native outcome and no-repeat recovery")
}
