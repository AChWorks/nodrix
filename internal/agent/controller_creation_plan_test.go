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

// Real PostgreSQL, mTLS and SQLite journals; only native effects are
// synthetic. Confirm once, then consume retained intent, never caller
// reconstruction of the remaining command selection.
func testCreationPlanMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	const actor = "reviewed-creation-owner"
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
	authorize := func(_ context.Context, stage controller.CreationPlannedStage) error {
		for _, c := range stage.Commands {
			if c.Actor != actor || c.Node != a.id && c.Node != b.id {
				return controller.ErrDenied
			}
		}
		for _, dep := range stage.Dependencies {
			if dep.Node != a.id && dep.Node != b.id {
				return controller.ErrDenied
			}
		}
		return nil
	}
	deny := func(context.Context, controller.CreationPlannedStage) error { return controller.ErrDenied }
	stage := func(id string, commands []protocol.Command, deps []controller.InspectSelection) controller.CreationPlannedStage {
		return controller.CreationPlannedStage{ID: id, Commands: commands, Dependencies: deps}
	}
	submission := func(id string, stages ...controller.CreationPlannedStage) controller.CreationPlanSubmission {
		return controller.CreationPlanSubmission{WorkflowID: id, Stages: stages}
	}
	confirm := func(store *controller.Store, p controller.CreationPlanSubmission) controller.CreationPlanRecord {
		t.Helper()
		r, err := store.ConfirmCreationPlan(ctx, p, actor, authorize)
		must(err)
		if r.Revision != p.ExpectedPlanRevision+1 || r.BaseStageRevision != p.ExpectedStageRevision {
			t.Fatal("incorrect retained plan revision")
		}
		return r
	}
	view := func(store *controller.Store, id, want string, pr, sr int64) controller.CreationPlanView {
		t.Helper()
		v, err := store.ReadCreationPlan(ctx, id)
		must(err)
		if v.Progress.State != want || v.Progress.PlanRevision != pr || v.Progress.StageRevision != sr {
			t.Fatalf("%s: progress %v; want %s/%d/%d", id, v.Progress, want, pr, sr)
		}
		return v
	}
	advance := func(store *controller.Store, id, state string) controller.CreationPlanProgress {
		t.Helper()
		p, err := store.AdvanceCreationPlan(ctx, id, actor, authorize)
		must(err)
		if p.State != state {
			t.Fatalf("%s: got %s want %s", id, p.State, state)
		}
		return p
	}
	read := func(commands []protocol.Command, states ...string) []controller.Job {
		t.Helper()
		jobs, err := s.ReadPreparedStage(ctx, commands)
		must(err)
		if len(jobs) != len(states) {
			t.Fatal("incomplete operation observation")
		}
		for i, j := range jobs {
			if j.State != states[i] || j.Command.Fingerprint() != commands[i].Fingerprint() {
				t.Fatalf("%s: got %s want %s", commands[i].ID, j.State, states[i])
			}
		}
		return jobs
	}
	cycle := func() {
		t.Helper()
		must(a.sync.cycle(ctx))
		must(b.sync.cycle(ctx))
	}
	fa, fb := &fakeEngine{state: map[string]bool{}}, &fakeEngine{state: map[string]bool{}}
	a.registry["stl"], b.registry["stl"] = fa, fb
	ba, bb := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}, &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	a.registry["backhaul"], b.registry["backhaul"] = ba, bb
	a.reopen(t, ctx)
	b.reopen(t, ctx)
	makePair := func(id, linkID, local, peer, bLocal, bPeer string) []protocol.Command {
		ra, rb := link(linkID, local, peer), link(linkID, bLocal, bPeer)
		ra.Link.UnderlayLocal, ra.Link.UnderlayPeer = a.spec.Address.IP, b.spec.Address.IP
		rb.Link.UnderlayLocal, rb.Link.UnderlayPeer = b.spec.Address.IP, a.spec.Address.IP
		ca, cb := cmd(id+"-a", "ensure", ra, 0), cmd(id+"-b", "ensure", rb, 0)
		ca.Node, cb.Node = a.id, b.id
		return []protocol.Command{prepare(ca), prepare(cb)}
	}
	dependency := func(c protocol.Command) controller.InspectSelection {
		return controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	deps := func(pair []protocol.Command) []controller.InspectSelection {
		return []controller.InspectSelection{dependency(pair[0]), dependency(pair[1])}
	}
	overlay := func(id, host string, port int) []protocol.Command {
		tunnel := fmt.Sprintf("%s:%d", host, port)
		server := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: tunnel, Entry: fmt.Sprintf("%s:%d", a.spec.Address.IP, port+100), Backend: "127.0.0.1:18888", Credential: "fixture"}}
		client := protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: tunnel, Credential: "fixture"}}
		ca, cb := cmd(id+"-a", "ensure", server, 0), cmd(id+"-b", "ensure", client, 0)
		ca.Node, cb.Node = a.id, b.id
		return []protocol.Command{prepare(ca), prepare(cb)}
	}
	// Direct connectivity needs no managed dependency, no probe or STL.
	direct := overlay("reviewed-direct", a.spec.Address.IP, 19500)
	dp := submission("reviewed-creation-direct", stage("transfer", direct, nil))
	if _, err := s.ConfirmCreationPlan(ctx, dp, actor, nil); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("confirmation without scope authorization", err)
	}
	if _, err := s.ConfirmCreationPlan(ctx, dp, actor, deny); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("denied confirmation", err)
	}
	read(direct, "not_retained", "not_retained")
	confirm(s, dp)
	view(s, dp.WorkflowID, "pending", 1, 1)
	cycle()
	view(s, dp.WorkflowID, "complete", 1, 1)
	advance(s, dp.WorkflowID, "complete")
	confirm(s, dp)
	if ba.count != 1 || bb.count != 1 || fa.count != 0 || fb.count != 0 {
		t.Fatal("direct workflow repeated effects or required connectivity creation")
	}

	pair := makePair("reviewed-link", "ee111111111111111111111111111111", "10.141.0.1/30", "10.141.0.2/30", "10.141.0.2/30", "10.141.0.1/30")
	transfer := overlay("reviewed-transfer", "10.141.0.1", 19501)
	cp := submission("reviewed-creation-composed", stage("connectivity", pair, nil), stage("transfer", transfer, deps(pair)))
	// Every selected stage must be authorized at confirmation, before
	// even the first stage, and again before its actual admission.
	laterDenied := func(ctx context.Context, st controller.CreationPlannedStage) error {
		if st.ID == "transfer" {
			return controller.ErrDenied
		}
		return authorize(ctx, st)
	}
	if _, err := s.ConfirmCreationPlan(ctx, cp, actor, laterDenied); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("unreviewed future authority admitted first effect", err)
	}
	read(pair, "not_retained", "not_retained")
	// First-stage stale fence rolls back both ordinary jobs and plan.
	badPair := append([]protocol.Command(nil), pair...)
	badPair[1].Fence++
	bad := submission(cp.WorkflowID, stage("connectivity", badPair, nil), cp.Stages[1])
	if _, err := s.ConfirmCreationPlan(ctx, bad, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("atomic confirmation accepted stale endpoint", err)
	}
	read(pair, "not_retained", "not_retained")
	if _, err := s.ReadCreationPlan(ctx, cp.WorkflowID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("failed confirmation retained plan", err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 4)
	for range cap(results) {
		wg.Go(func() {
			_, err := s.ConfirmCreationPlan(ctx, cp, actor, authorize)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	for err := range results {
		must(err)
	}
	initial := view(s, cp.WorkflowID, "pending", 1, 1)
	read(transfer, "not_retained", "not_retained")
	changed := submission(cp.WorkflowID, cp.Stages[0], stage("different-transfer", transfer, deps(pair)))
	if _, err := s.ConfirmCreationPlan(ctx, changed, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("changed exact review replay accepted", err)
	}
	// The lower-level primitive cannot bypass the reviewed plan.
	if _, err := s.SubmitCreationStage(ctx, controller.CreationStageSubmission{WorkflowID: cp.WorkflowID, ExpectedRevision: 1, StageID: "transfer", Commands: transfer, Dependencies: deps(pair)}, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("unreviewed lower-level stage append admitted", err)
	}
	advance(s, cp.WorkflowID, "pending")
	must(a.sync.cycle(ctx))
	read(pair, "verified", "queued")
	advance(s, cp.WorkflowID, "pending")
	fb.fail = true
	must(b.sync.cycle(ctx))
	uncertain := read(pair, "verified", "uncertain")
	advance(s, cp.WorkflowID, "uncertain")
	read(transfer, "not_retained", "not_retained")
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), pair[0].Epoch)
	must(err)
	defer reopened.Close()
	v := view(reopened, cp.WorkflowID, "uncertain", 1, 1)
	if !reflect.DeepEqual(v.Plan, initial.Plan) {
		t.Fatal("remaining reviewed intent changed across reopen")
	}
	correction := cp
	correction.ExpectedPlanRevision, correction.ExpectedStageRevision = 1, 1
	if _, err = reopened.ConfirmCreationPlan(ctx, correction, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("correction accepted unresolved native effect", err)
	}
	confirm(reopened, cp)
	// Existing native journal reconciliation resolves the unknown side.
	rec := pair[1]
	rec.ID, rec.Actor, rec.Action, rec.WriterGeneration = "reviewed-link-b-reconcile", "local-uid:0", "reconcile", ""
	execute(t, b.j, rec, "local", "verified")
	fb.fail = false
	b.reopen(t, ctx)
	must(b.sync.cycle(ctx))
	settled := read(pair, "verified", "verified")
	if fa.count != 1 || fb.count != 1 || !settled[0].Receipt.Equal(*uncertain[0].Receipt) {
		t.Fatal("native reconciliation repeated or replaced successful sibling")
	}
	view(reopened, cp.WorkflowID, "ready", 1, 1)
	if _, err = reopened.AdvanceCreationPlan(ctx, cp.WorkflowID, "another-actor", authorize); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("foreign actor advanced plan", err)
	}
	if _, err = reopened.AdvanceCreationPlan(ctx, cp.WorkflowID, actor, laterDenied); !errors.Is(err, controller.ErrDenied) {
		t.Fatal("revoked stage scope advanced plan", err)
	}
	read(transfer, "not_retained", "not_retained")
	// Consumers recover the remaining plan themselves; no second
	// confirmation or re-supply of transfer commands.
	type result struct {
		progress controller.CreationPlanProgress
		err      error
	}
	advances := make(chan result, 4)
	for range cap(advances) {
		wg.Go(func() {
			p, err := reopened.AdvanceCreationPlan(ctx, cp.WorkflowID, actor, authorize)
			advances <- result{p, err}
		})
	}
	wg.Wait()
	close(advances)
	admitted := 0
	for r := range advances {
		must(r.err)
		if r.progress.State == "admitted" {
			admitted++
		} else if r.progress.State != "pending" {
			t.Fatal("unexpected concurrent progression", r.progress)
		}
	}
	if admitted != 1 {
		t.Fatal("concurrent consumers admitted stage more or less than once", admitted)
	}
	read(transfer, "queued", "queued")
	cycle()
	view(reopened, cp.WorkflowID, "complete", 1, 2)
	confirm(reopened, cp)
	advance(reopened, cp.WorkflowID, "complete")
	if ba.count != 2 || bb.count != 2 || fa.count != 1 || fb.count != 1 {
		t.Fatal("composed workflow duplicated native effects")
	}
	// Independently reuse the actual selected existing connectivity.
	shared := overlay("reviewed-shared", "10.141.0.1", 19502)
	sp := submission("reviewed-creation-shared", stage("transfer", shared, deps(pair)))
	confirm(s, sp)
	cycle()
	view(s, sp.WorkflowID, "complete", 1, 1)
	if fa.count != 1 || fb.count != 1 || ba.count != 3 || bb.count != 3 {
		t.Fatal("shared connectivity was re-created")
	}
	// A changed dependency after confirmation blocks only the remaining
	// admission. An explicit corrected review may replace that selection.
	check := pair[0]
	check.ID, check.Action = "reviewed-dependency-check", "inspect"
	staleTransfer := overlay("reviewed-stale-transfer", "10.141.0.1", 19503)
	stale := submission("reviewed-creation-stale", stage("inspect", []protocol.Command{check}, nil), stage("transfer", staleTransfer, deps(pair)))
	confirm(s, stale)
	must(a.sync.cycle(ctx))
	view(s, stale.WorkflowID, "ready", 1, 1)
	newA := pair[0]
	newA.ID = "reviewed-dependency-new"
	must(s.SubmitPrepared(ctx, newA, actor))
	must(a.sync.cycle(ctx))
	read([]protocol.Command{newA}, "verified")
	if _, err = s.AdvanceCreationPlan(ctx, stale.WorkflowID, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("stale remaining dependency admitted", err)
	}
	read(staleTransfer, "not_retained", "not_retained")
	fix := submission(stale.WorkflowID, stage("transfer", staleTransfer, []controller.InspectSelection{dependency(newA), dependency(pair[1])}))
	fix.ExpectedPlanRevision, fix.ExpectedStageRevision = 1, 1
	confirm(s, fix)
	cycle()
	view(s, stale.WorkflowID, "complete", 2, 2)
	confirm(s, stale) // lost original confirmation acknowledgement
	view(s, stale.WorkflowID, "complete", 2, 2)

	// Terminal partial effect: retain A's exact Job, explicitly correct B
	// which attempted to claim an address already owned by the first pair.
	partialPair := makePair("reviewed-partial", "ee222222222222222222222222222222", "10.142.0.1/30", "10.142.0.2/30", "10.141.0.2/30", "10.141.0.1/30")
	correctTransfer := overlay("reviewed-correct-transfer", "10.142.0.1", 19504)
	pp := submission("reviewed-creation-corrected", stage("connectivity", partialPair, nil), stage("transfer", correctTransfer, deps(partialPair)))
	acount, bcount := fa.count, fb.count
	confirm(s, pp)
	cycle()
	prior := read(partialPair, "verified", "rejected")
	view(s, pp.WorkflowID, "partial", 1, 1)
	advance(s, pp.WorkflowID, "partial")
	goodPair := makePair("reviewed-corrected", "ee222222222222222222222222222222", "10.142.0.1/30", "10.142.0.2/30", "10.142.0.2/30", "10.142.0.1/30")
	goodPair[0] = partialPair[0]
	fixed := submission(pp.WorkflowID, stage("connectivity", goodPair, nil), stage("transfer", correctTransfer, deps(goodPair)))
	fixed.ExpectedPlanRevision, fixed.ExpectedStageRevision = 1, 1
	drop := fixed
	drop.Stages = []controller.CreationPlannedStage{stage("connectivity", goodPair[1:], nil), fixed.Stages[1]}
	if _, err = s.ConfirmCreationPlan(ctx, drop, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("correction discarded successful sibling", err)
	}
	duplicate := fixed
	dup := goodPair[0]
	dup.ID = "reviewed-duplicate-success"
	duplicate.Stages = []controller.CreationPlannedStage{stage("connectivity", append(append([]protocol.Command{}, goodPair...), dup), nil), fixed.Stages[1]}
	if _, err = s.ConfirmCreationPlan(ctx, duplicate, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("correction duplicated successful operation with new ID", err)
	}
	confirm(reopened, fixed)
	cycle()
	view(reopened, pp.WorkflowID, "ready", 2, 2)
	advance(reopened, pp.WorkflowID, "admitted")
	cycle()
	finished := view(s, pp.WorkflowID, "complete", 2, 3)
	if fa.count != acount+1 || fb.count != bcount+1 || finished.History.Stages[0].EffectState != "partial" ||
		!finished.History.Stages[1].Children[0].Job.Receipt.Equal(*prior[0].Receipt) {
		t.Fatal("corrected plan lost partial history or repeated success")
	}
	confirm(s, pp)
	confirm(s, fixed)

	// A missing admitted job, missing trailing stage, and missing plan
	// are all distinguishable from work that has never been admitted.
	conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	must(err)
	defer conn.Close(ctx)
	lost := prepare(a.command("reviewed-missing-job", "inspect", 0))
	loss := submission("reviewed-creation-missing-job", stage("inspect", []protocol.Command{lost}, nil))
	confirm(s, loss)
	_, err = conn.Exec(ctx, "DELETE FROM jobs WHERE id=$1 AND state='queued'", lost.ID)
	must(err)
	view(s, loss.WorkflowID, "history_missing", 1, 1)
	advance(s, loss.WorkflowID, "history_missing")
	if _, err = s.ConfirmCreationPlan(ctx, loss, actor, authorize); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("missing admitted job recreated by confirmation", err)
	}
	if err = s.SubmitPrepared(ctx, lost, actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("ordinary admission recreated missing reviewed job", err)
	}
	for _, lostTable := range []string{"creation_workflow_stages", "creation_workflow_plans"} {
		missing := prepare(a.command("reviewed-loss-"+lostTable, "inspect", 0))
		p := submission("reviewed-loss-"+lostTable, stage("inspect", []protocol.Command{missing}, nil))
		confirm(s, p)
		_, err = conn.Exec(ctx, "DELETE FROM "+lostTable+" WHERE workflow_id=$1", p.WorkflowID)
		must(err)
		if _, err = s.ReadCreationPlan(ctx, p.WorkflowID); err == nil {
			t.Fatal("missing retained row interpreted as unfinished", lostTable)
		}
		if _, err = s.AdvanceCreationPlan(ctx, p.WorkflowID, actor, authorize); err == nil {
			t.Fatal("missing retained row advanced", lostTable)
		}
		if _, err = s.ConfirmCreationPlan(ctx, p, actor, authorize); err == nil {
			t.Fatal("missing retained row re-confirmed", lostTable)
		}
		_, err = conn.Exec(ctx, "DELETE FROM jobs WHERE id=$1 AND state='queued'", missing.ID)
		must(err)
		if err = s.SubmitPrepared(ctx, missing, actor); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("ordinary admission recreated retained operation despite history gap", lostTable, err)
		}
	}
	t.Log("REVIEWED_CREATION_PLAN_PG_MTLS_PASS: single confirmation, direct/shared/composed, exact restart/replay, denied scope, uncertainty and corrected attempts, stale dependency, missing history/frontier")
}
