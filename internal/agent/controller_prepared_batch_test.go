package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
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
		jobs, err := s.ReadPreparedStage(ctx, commands)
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
	if err = s.SubmitPreparedStage(ctx, []protocol.Command{x, y}, nil, actor); !errors.Is(err, controller.ErrConflict) {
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
	ba, bb := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}, &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	a.registry["backhaul"], b.registry["backhaul"] = ba, bb
	a.reopen(t, ctx)
	b.reopen(t, ctx)
	ra := link("dd111111111111111111111111111111", "10.112.0.1/30", "10.112.0.2/30")
	rb := link("dd111111111111111111111111111111", "10.112.0.2/30", "10.112.0.1/30")
	rb.Link.UnderlayLocal, rb.Link.UnderlayPeer = ra.Link.UnderlayPeer, ra.Link.UnderlayLocal
	ca, cb := cmd("prepared-pair-a", "ensure", ra, 0), cmd("prepared-pair-b", "ensure", rb, 0)
	ca.Node, cb.Node = a.id, b.id
	ca, cb = prepare(ca), prepare(cb)
	pair := []protocol.Command{ca, cb}
	dependency := func(c protocol.Command) controller.InspectSelection {
		return controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	deps := []controller.InspectSelection{dependency(ca), dependency(cb)}
	overlay := func(id, host string, port int) []protocol.Command {
		t.Helper()
		tunnel := fmt.Sprintf("%s:%d", host, port)
		server := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: tunnel, Entry: fmt.Sprintf("192.0.2.97:%d", port+100), Backend: "127.0.0.1:18888", Credential: "fixture"}}
		client := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: tunnel, Credential: "fixture"}}
		c1, c2 := cmd(id+"-a", "ensure", server, 0), cmd(id+"-b", "ensure", client, 0)
		c1.Node, c2.Node = a.id, b.id
		return []protocol.Command{prepare(c1), prepare(c2)}
	}
	// Creation workflow stores only immutable ordinary Job references.
	// One exact retained stage survives a new Store and Agent journal
	// reader; do not introduce a second effect queue.
	const workflow = "prepared-durable-creation"
	submission := func(revision int64, stage string, commands []protocol.Command, deps []controller.InspectSelection) controller.CreationStageSubmission {
		return controller.CreationStageSubmission{WorkflowID: workflow, ExpectedRevision: revision, StageID: stage, Commands: commands, Dependencies: deps}
	}
	submit := func(store *controller.Store, p controller.CreationStageSubmission) controller.CreationStageRecord {
		t.Helper()
		r, err := store.SubmitCreationStage(ctx, p, actor)
		must(err)
		if r.Revision != p.ExpectedRevision+1 || r.StageID != p.StageID || r.WorkflowID != p.WorkflowID {
			t.Fatal("unexpected workflow revision", r)
		}
		return r
	}
	workflowRead := func(store *controller.Store, revision int64, states ...string) controller.CreationWorkflowView {
		t.Helper()
		v, err := store.ReadCreationWorkflow(ctx, workflow)
		must(err)
		if v.Revision != revision || len(v.Stages) != len(states) {
			t.Fatalf("unexpected retained workflow: revision %d stages %d", v.Revision, len(v.Stages))
		}
		for i, state := range states {
			if v.Stages[i].EffectState != state || v.Stages[i].WriterState != "current" {
				t.Fatalf("stage %d: %s/%s want %s", i, v.Stages[i].EffectState, v.Stages[i].WriterState, state)
			}
		}
		return v
	}
	first := submission(0, "connectivity", pair, nil)
	staleFirst := first
	staleFirst.Commands = append([]protocol.Command(nil), pair...)
	staleFirst.Commands[1].Fence++
	if _, err = s.SubmitCreationStage(ctx, staleFirst, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("workflow admitted stale endpoint", err)
	}
	if _, err = s.ReadCreationWorkflow(ctx, workflow); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("failed admission retained workflow", err)
	}
	read(pair, "not_retained", "not_retained")
	// Direct connectivity remains independent; no mandatory managed link.
	direct := overlay("prepared-direct", "192.0.2.97", 19300)
	directSubmission := submission(0, "transfer", direct, nil)
	directSubmission.WorkflowID = "prepared-durable-direct"
	submit(s, directSubmission)
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(direct, "verified", "verified")
	directView, err := s.ReadCreationWorkflow(ctx, directSubmission.WorkflowID)
	must(err)
	if directView.Revision != 1 || directView.Stages[0].EffectState != "verified" || len(directView.Stages[0].Record.Dependencies) != 0 {
		t.Fatal("direct workflow inferred a mandatory managed dependency")
	}
	composed := overlay("prepared-composed", "10.112.0.1", 19301)
	rejectDependency := func() {
		t.Helper()
		if err := s.SubmitPreparedStage(ctx, composed, deps, actor); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("missing or unsettled selected dependency admitted", err)
		}
		read(composed, "not_retained", "not_retained")
	}
	rejectDependency()
	read(pair, "not_retained", "not_retained")
	for _, change := range []func(*protocol.Command){
		func(c *protocol.Command) { c.Epoch = "other-epoch" },
		func(c *protocol.Command) { c.Actor = "other-actor" },
		func(c *protocol.Command) { c.Version++ },
		func(c *protocol.Command) { c.Action = "takeover" },
	} {
		bad := cb
		change(&bad)
		if err = s.SubmitPreparedStage(ctx, []protocol.Command{ca, bad}, nil, actor); err == nil {
			t.Fatal("invalid child admitted")
		}
		read(pair, "not_retained", "not_retained")
	}
	// Concurrent exact workflow submission converges on one retained
	// revision. Competing different membership at that revision conflicts.
	var wf sync.WaitGroup
	workflowResults := make(chan error, 4)
	for range cap(workflowResults) {
		wf.Go(func() {
			_, err := s.SubmitCreationStage(ctx, first, actor)
			workflowResults <- err
		})
	}
	wf.Wait()
	close(workflowResults)
	for err = range workflowResults {
		must(err)
	}
	initialView := workflowRead(s, 1, "pending")
	competing := first
	competing.StageID = "different-stage"
	if _, err = s.SubmitCreationStage(ctx, competing, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("changed revision accepted", err)
	}
	// Reversed concurrent exact submissions use stable node lock order.
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for i := range cap(results) {
		group := pair
		if i%2 == 1 {
			group = []protocol.Command{cb, ca}
		}
		wg.Go(func() { results <- s.SubmitPreparedStage(ctx, group, nil, actor) })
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
	if err = s.SubmitPreparedStage(ctx, []protocol.Command{additional, changed}, nil, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("changed retained job admitted", err)
	}
	read([]protocol.Command{additional}, "not_retained")
	if _, err = s.ReadPreparedStage(ctx, []protocol.Command{changed}); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("foreign fingerprint accepted as selected status", err)
	}
	// Independent effects and unknown acknowledgment do not roll back a
	// successful sibling. Recovery uses the ordinary local journal.
	must(a.sync.cycle(ctx))
	read(pair, "verified", "queued")
	rejectDependency()
	fb.fail = true
	must(b.sync.cycle(ctx))
	partial := read(pair, "verified", "uncertain")
	partialView := workflowRead(s, 1, "uncertain")
	if partialView.Stages[0].Children[0].Job.State != "verified" || partialView.Stages[0].Children[1].Job.State != "uncertain" ||
		!reflect.DeepEqual(partialView.Stages[0].Record, initialView.Stages[0].Record) {
		t.Fatal("workflow lost partial native effects or changed original membership")
	}
	// Lost ACK and restart: open an independent Store against the same
	// durable database and read the complete stage without caller commands.
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), ca.Epoch)
	must(err)
	defer reopened.Close()
	recovered := workflowRead(reopened, 1, "uncertain")
	if !reflect.DeepEqual(recovered, partialView) {
		t.Fatal("durable workflow selection or receipt changed on reopen")
	}
	if _, err = reopened.SubmitCreationStage(ctx, submission(1, "transfer", composed, deps), actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("dependent workflow advanced before exact native reconciliation", err)
	}
	workflowRead(reopened, 1, "uncertain")
	submit(reopened, first)
	rejectDependency()
	if fa.count != 1 || fb.count != 1 || partial[0].Receipt == nil || partial[1].Receipt == nil {
		t.Fatal("independent effect counts", fa.count, fb.count)
	}
	must(s.SubmitPreparedStage(ctx, pair, nil, actor))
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
	workflowRead(reopened, 1, "verified")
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
	must(s.SubmitPreparedStage(ctx, group, nil, actor))
	must(a.sync.cycle(ctx))
	read(group, "verified", "queued", "queued")
	must(b.sync.cycle(ctx))
	must(a.sync.cycle(ctx))
	read(group, "verified", "verified", "verified")
	// Complete the selected composed stage, then reuse the same existing
	// connectivity for an independent second application.
	second := submission(1, "transfer", composed, deps)
	submit(reopened, second)
	workflowRead(s, 2, "verified", "pending")
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(composed, "verified", "verified")
	finalView := workflowRead(reopened, 2, "verified", "verified")
	if !reflect.DeepEqual(finalView.Stages[1].Record.Dependencies, deps) {
		t.Fatal("stage lost exact dependency selection")
	}
	submit(reopened, first)
	submit(reopened, second)
	workflowRead(s, 2, "verified", "verified")
	// A skipped revision must not publish a job or stage. A duplicate
	// exact child references one immutable Job, not a second effect.
	gap := submission(3, "gap", direct, nil)
	if _, err = s.SubmitCreationStage(ctx, gap, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("nonconsecutive revision admitted", err)
	}
	shared := overlay("prepared-shared", "10.112.0.1", 19302)
	sharedSubmission := submission(0, "transfer", append(append([]protocol.Command(nil), shared...), shared[0]), deps)
	sharedSubmission.WorkflowID = "prepared-durable-shared"
	sharedRecord := submit(s, sharedSubmission)
	if len(sharedRecord.Operations) != 2 {
		t.Fatal("duplicate child was treated as another effect")
	}
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(shared, "verified", "verified")
	sharedView, err := s.ReadCreationWorkflow(ctx, sharedSubmission.WorkflowID)
	must(err)
	if sharedView.Stages[0].EffectState != "verified" || len(sharedView.Stages[0].Children) != 2 {
		t.Fatal("shared workflow missing exact receipts")
	}
	if ba.count != 3 || bb.count != 3 || fa.count != 1 || fb.count != 1 {
		t.Fatal("composition repeated shared connectivity or overlay", ba.count, bb.count, fa.count, fb.count)
	}
	// Use the existing logical Service catalog: no duplicate tunnel store,
	// and the client-facing port is independent of the native ingress.
	change := controller.ServiceChange{
		CatalogEdit: controller.CatalogEdit{WriterGeneration: ca.WriterGeneration},
		ID:          "prepared-composed-service", Name: "Fixture application",
		Endpoints: []controller.ServiceEndpoint{{ID: "public", Address: "service.example.test", Protocol: "tcp", Port: 8443}},
		Bindings: []controller.ServiceBindingSelection{
			{Selection: deps[0], Endpoints: []string{}},
			{Selection: deps[1], Endpoints: []string{}},
			{Selection: dependency(shared[0]), Endpoints: []string{"public"}},
			{Selection: dependency(shared[1]), Endpoints: []string{"public"}},
		}, PathRunIDs: []string{},
	}
	svc, err := s.SaveService(ctx, change, actor)
	must(err)
	if svc.Revision != 1 || len(svc.Bindings) != 4 || len(svc.Endpoints) != 1 || svc.Endpoints[0] != change.Endpoints[0] {
		t.Fatal("logical endpoint or composition binding changed")
	}
	// Existing Agent dependency checks, not the stage controller, protect
	// a shared allocation from removal. Retiring an overlay leaves the
	// other overlay, direct connection and shared allocation intact.
	removeLink := ca
	removeLink.ID, removeLink.Action = "prepared-remove-shared-link", "remove"
	must(s.SubmitPrepared(ctx, removeLink, actor))
	must(a.sync.cycle(ctx))
	read([]protocol.Command{removeLink}, "rejected")
	rm := append([]protocol.Command(nil), composed...)
	for i := range rm {
		rm[i].ID += "-remove"
		rm[i].Action = "remove"
	}
	must(s.SubmitPreparedStage(ctx, rm, nil, actor))
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(rm, "verified", "verified")
	if !fa.state[ra.Key()] || !fb.state[rb.Key()] || ba.state[composed[0].Resource.Key()] || bb.state[composed[1].Resource.Key()] ||
		!ba.state[shared[0].Resource.Key()] || !bb.state[shared[1].Resource.Key()] || !ba.state[direct[0].Resource.Key()] || !bb.state[direct[1].Resource.Key()] {
		t.Fatal("retiring one consumer changed an unrelated resource")
	}
	// A new verified same-spec operation supersedes the old exact record,
	// even if native configuration remains unchanged. Stale dependency
	// references cannot admit new jobs; exact historical replay is safe.
	newA := ca
	newA.ID = "prepared-new-dependency-a"
	must(s.SubmitPrepared(ctx, newA, actor))
	must(a.sync.cycle(ctx))
	read([]protocol.Command{newA}, "verified")
	third := overlay("prepared-third", "10.112.0.1", 19303)
	if err = s.SubmitPreparedStage(ctx, third, deps, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("stale same-spec dependency admitted", err)
	}
	read(third, "not_retained", "not_retained")
	must(s.SubmitPreparedStage(ctx, shared, deps, actor))
	read(shared, "verified", "verified")
	submit(reopened, second)
	submit(reopened, sharedSubmission)
	workflowRead(reopened, 2, "verified", "verified")
	// Local takeover advances authority but does NOT publish returned
	// configuration. Do not infer current retained intent from that
	// receipt. Ordinary mutation remains fenced; release is the native
	// journal/Controller boundary that publishes returned state.
	take := cb
	take.ID, take.Action, take.Actor, take.WriterGeneration = "prepared-dependency-local-b", "takeover", "local-uid:0", ""
	receipt := execute(t, b.j, take, "local", "verified")
	must(b.sync.cycle(ctx))
	if receipt.CurrentFence != 1 || !receipt.LocalAuthority {
		t.Fatal("expected local authority transition")
	}
	deps[0] = dependency(newA)
	deps[1] = controller.InspectSelection{Node: cb.Node, Resource: cb.Resource.Key(), Source: "returned", OperationID: take.ID, Fence: receipt.CurrentFence, Epoch: cb.Epoch, WriterGeneration: cb.WriterGeneration}
	if err = s.SubmitPreparedStage(ctx, third, deps, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("takeover inferred as a returned configuration", err)
	}
	read(third, "not_retained", "not_retained")
	unauthorized := cb
	unauthorized.ID, unauthorized.Fence = "prepared-local-dependency-mutation", receipt.CurrentFence
	if err = s.SubmitPreparedStage(ctx, []protocol.Command{third[0], unauthorized}, nil, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("ordinary local authority conflict admitted a sibling", err)
	}
	read(third, "not_retained", "not_retained")
	release := take
	release.ID, release.Action, release.Fence = "prepared-dependency-return-b", "release", receipt.CurrentFence
	receipt = execute(t, b.j, release, "local", "verified")
	must(b.sync.cycle(ctx))
	if receipt.CurrentFence != 2 || receipt.LocalAuthority {
		t.Fatal("expected returned authority")
	}
	deps[1].OperationID, deps[1].Fence = release.ID, receipt.CurrentFence
	must(s.SubmitPreparedStage(ctx, third, deps, actor))
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(third, "verified", "verified")
	// A later verified central operation at the same fence supersedes
	// the returned record, even if both describe identical settings.
	newB := cb
	newB.ID, newB.Fence = "prepared-new-dependency-b", receipt.CurrentFence
	must(s.SubmitPrepared(ctx, newB, actor))
	must(b.sync.cycle(ctx))
	read([]protocol.Command{newB}, "verified")
	fourth := overlay("prepared-fourth", "10.112.0.1", 19304)
	if err = s.SubmitPreparedStage(ctx, fourth, deps, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("superseded returned record admitted", err)
	}
	read(fourth, "not_retained", "not_retained")
	deps[1] = dependency(newB)
	must(s.SubmitPreparedStage(ctx, fourth, deps, actor))
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(fourth, "verified", "verified")
	view, err := s.ReadService(ctx, svc.ID, 0)
	must(err)
	if view.CurrentRevision != 1 || len(view.Record.Endpoints) != 1 || view.Record.Endpoints[0] != change.Endpoints[0] {
		t.Fatal("stable service endpoint changed")
	}
	// An explicit corrected attempt preserves the verified sibling and
	// the original rejection. The wrong B endpoint collides with its
	// existing owned native claim; the corrected reciprocal B is new.
	correctedID := "prepared-durable-corrected"
	newRA := link("dd222222222222222222222222222222", "10.113.0.1/30", "10.113.0.2/30")
	badRB := link("dd222222222222222222222222222222", rb.Link.Local, rb.Link.Peer)
	badRB.Link.UnderlayLocal, badRB.Link.UnderlayPeer = rb.Link.UnderlayLocal, rb.Link.UnderlayPeer
	aa, badB := cmd("creation-corrected-a", "ensure", newRA, 0), cmd("creation-corrected-b-rejected", "ensure", badRB, 0)
	aa.Node, badB.Node = a.id, b.id
	aa, badB = prepare(aa), prepare(badB)
	attempt := submission(0, "connectivity", []protocol.Command{aa, badB}, nil)
	attempt.WorkflowID = correctedID
	acount, bcount := fa.count, fb.count
	submit(s, attempt)
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(attempt.Commands, "verified", "rejected")
	cv, err := reopened.ReadCreationWorkflow(ctx, correctedID)
	must(err)
	if cv.Stages[0].EffectState != "partial" || fa.count != acount+1 || fb.count != bcount {
		t.Fatal("partial rejected stage changed successful sibling or executed conflict")
	}
	goodRB := link("dd222222222222222222222222222222", "10.113.0.2/30", "10.113.0.1/30")
	goodRB.Link.UnderlayLocal, goodRB.Link.UnderlayPeer = rb.Link.UnderlayLocal, rb.Link.UnderlayPeer
	goodB := cmd("creation-corrected-b-new", "ensure", goodRB, 0)
	goodB.Node = b.id
	goodB = prepare(goodB)
	correction := submission(1, "connectivity", []protocol.Command{aa, goodB}, nil)
	correction.WorkflowID = correctedID
	submit(reopened, correction)
	must(a.sync.cycle(ctx))
	must(b.sync.cycle(ctx))
	read(correction.Commands, "verified", "verified")
	cv, err = reopened.ReadCreationWorkflow(ctx, correctedID)
	must(err)
	if cv.Revision != 2 || cv.Stages[0].EffectState != "partial" || cv.Stages[1].EffectState != "verified" ||
		fa.count != acount+1 || fb.count != bcount+1 ||
		!cv.Stages[0].Children[0].Job.Receipt.Equal(*cv.Stages[1].Children[0].Job.Receipt) {
		t.Fatal("correction repeated a successful effect or lost original receipt")
	}
	// A missing history record must not be treated as unexecuted. Simulate
	// loss of an undispatched read job in this disposable DB only.
	missing := prepare(a.command("creation-history-lost", "inspect", 0))
	lost := submission(0, "inspect", []protocol.Command{missing}, nil)
	lost.WorkflowID = "prepared-durable-history-loss"
	submit(s, lost)
	if _, err = conn.Exec(ctx, "DELETE FROM jobs WHERE id=$1 AND state='queued'", missing.ID); err != nil {
		t.Fatal(err)
	}
	lv, err := reopened.ReadCreationWorkflow(ctx, lost.WorkflowID)
	must(err)
	if lv.Stages[0].EffectState != "history_missing" || lv.Stages[0].Children[0].Job != nil {
		t.Fatal("missing history was projected as an effect")
	}
	if _, err = s.SubmitCreationStage(ctx, lost, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("lost history exact replay readmitted effect", err)
	}
	lost.ExpectedRevision = 1
	if _, err = s.SubmitCreationStage(ctx, lost, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("new revision readmitted previously retained missing job", err)
	}
	if err = s.SubmitPrepared(ctx, missing, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("ordinary admission readmitted a known missing workflow job", err)
	}
	read([]protocol.Command{missing}, "not_retained")
	t.Log("CREATION_CORRECTED_ATTEMPT_AND_MISSING_HISTORY_PASS")
	t.Log("DURABLE_CREATION_WORKFLOW_PG_MTLS_PASS atomic revision+jobs, concurrent replay/conflict, reopen during partial effects, exact native reconciliation, explicit dependency advancement, direct and shared composition, stale historical replay")
	t.Log("PREPARED_STAGE_PG_MTLS_PASS atomic rollback/schema/authority, concurrent exact replay, per-resource FIFO, exact snapshot, partial native outcome and no-repeat recovery; direct and shared composed Backhaul, stale/current/returned dependencies, dependent removal and stable service binding")
}
