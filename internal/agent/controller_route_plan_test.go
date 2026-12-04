package agent

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Real Controller PostgreSQL, authenticated poll/receipt, two SQLite
// Journals, explicit group and fault-injected native adapters. Actual
// route effects and payload are independently tested on dedicated VMs.
func testRoutePlanMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cycle := func(n *fixtureNode) { t.Helper(); must(n.sync.cycle(ctx)) }
	read := func(id, state string) controller.RoutePlanView {
		t.Helper()
		v, e := s.ReadRoutePlan(ctx, id, "")
		if e != nil || v.State != state {
			t.Fatal(id, state, v.State, e)
		}
		return v
	}
	actors := "route-plan-owner"
	nodes := []*fixtureNode{a, b}
	adapters := []*routeTransitionFixture{}
	directions := []controller.RoutePlanDirection{}
	for i, n := range nodes {
		f := &routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
		adapters = append(adapters, f)
		n.registry["route"] = f
		n.reopen(t, ctx)
		primary := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
		guard := fixtureBinding("standby", "lnk_22222222222222222222222222222222", 100)
		source, dest := "192.0.2.55", "192.0.2.56"
		if i == 1 {
			source, dest = dest, source
		}
		for _, v := range []protocol.Resource{primary, guard} {
			v.Route.Source, v.Route.Destination = source, dest
			c := cmd("route-plan-"+n.id+"-"+v.Instance, "ensure", v, 0)
			c.Node = n.id
			must(s.Enqueue(ctx, c, actors))
			cycle(n)
			j, e := s.Job(ctx, c.ID)
			must(e)
			if j.State != "verified" {
				t.Fatal(j.State)
			}
		}
		directions = append(directions, controller.RoutePlanDirection{Node: n.id, PeerNode: nodes[1-i].id, Primary: primary, Standby: guard, Mode: "withdraw"})
	}
	// Current returned present record must not survive a later verified
	// central withdrawal at that same fence as a qualified dependency.
	take := cmd("route-local-take", "takeover", directions[0].Primary, 0)
	take.Node = a.id
	r, e := a.j.Execute(ctx, take, "local", nil)
	must(e)
	if r.State != "verified" {
		t.Fatal(r)
	}
	release := take
	release.ID = "route-local-release"
	release.Action = "release"
	release.Fence = 1
	r, e = a.j.Execute(ctx, release, "local", nil)
	must(e)
	if r.State != "verified" || r.CurrentFence != 2 {
		t.Fatal(r)
	}
	cycle(a)
	directions[0].Fence = 2

	invalid := controller.RoutePlan{ID: "atomic-invalid", Directions: append([]controller.RoutePlanDirection(nil), directions...)}
	invalid.Directions[1].Standby.Instance = "missing-standby"
	if e = s.PrepareRoutePlan(ctx, invalid, actors); e == nil {
		t.Fatal("invalid pair admitted")
	}
	if _, e = s.ReadRoutePlan(ctx, invalid.ID, ""); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("partial preparation commit", e)
	}
	prepare := func(id string, d []controller.RoutePlanDirection) controller.RoutePlanView {
		t.Helper()
		p := controller.RoutePlan{ID: id, Directions: d}
		must(s.PrepareRoutePlan(ctx, p, actors))
		must(s.PrepareRoutePlan(ctx, p, actors))
		v := read(id, "preparing")
		if len(v.Effects) != 0 || v.PreparationSHA256 != "" {
			t.Fatal("preparation admitted effects")
		}
		for _, n := range nodes {
			cycle(n)
		}
		return read(id, "prepared")
	}
	p := controller.RoutePlan{ID: "route-pair-partial", Directions: directions}
	must(s.PrepareRoutePlan(ctx, p, actors))
	legacy, e := s.Poll(ctx, a.id, protocol.PollRequest{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"route"}})
	must(e)
	if len(legacy.Commands) != 0 {
		t.Fatal("unsupported legacy route action dispatched")
	}
	cycle(a)
	read(p.ID, "preparing")
	cycle(b)
	v := read(p.ID, "prepared")
	if len(v.Preparation) != 2 || len(v.Effects) != 0 || !protocol.ValidDigest(v.PreparationSHA256) {
		t.Fatal("invalid exact preparation")
	}
	changed := p
	changed.Directions = append([]controller.RoutePlanDirection(nil), p.Directions...)
	changed.Directions[0].Mode = "restore"
	if e = s.PrepareRoutePlan(ctx, changed, actors); e == nil {
		t.Fatal("changed group identity reused")
	}
	if e = s.Enqueue(ctx, v.Preparation[0].Command, actors); e == nil {
		t.Fatal("group child independently admitted")
	}
	if e = s.SubmitRoutePlan(ctx, controller.RoutePlanSubmission{ID: p.ID, PreparationSHA256: protocol.Digest([]byte("wrong"))}, actors); e == nil {
		t.Fatal("unreviewed preparation accepted")
	}
	submit := func(v controller.RoutePlanView) {
		t.Helper()
		in := controller.RoutePlanSubmission{ID: v.Plan.ID, PreparationSHA256: v.PreparationSHA256}
		must(s.SubmitRoutePlan(ctx, in, actors))
		must(s.SubmitRoutePlan(ctx, in, actors))
		read(v.Plan.ID, "switching")
	}
	submit(v)
	a.fault.loseReceipt = true
	if e = a.sync.cycle(ctx); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("lost effect receipt not reproduced", e)
	}
	v = read(p.ID, "switching")
	if len(v.Effects) != 2 || v.Effects[0].State != "verified" || v.Effects[1].State != "queued" {
		t.Fatal("partial dispatch not visible", v.State)
	}
	a.sync.peerRouteTransition = false
	must(a.sync.flush(ctx))
	out, e := a.j.Outbox(ctx)
	must(e)
	if len(out) != 1 || out[0].Command.Action != protocol.RouteSwitchAction {
		t.Fatal("old peer consumed new retained receipt")
	}
	a.reopen(t, ctx)
	cycle(a)
	adapters[1].foreignGuard = true
	cycle(b)
	v = read(p.ID, "partial_or_failed")
	if v.Effects[1].State != "rejected" || adapters[0].state[directions[0].Primary.Key()] || !adapters[1].state[directions[1].Primary.Key()] || adapters[0].removes != 1 || adapters[1].removes != 0 {
		t.Fatal("partial failure changed wrong direction")
	}
	if _, e = s.ResolvePathDependency(ctx, a.id, directions[0].Primary.Key()); e == nil {
		t.Fatal("stale returned present resurrected withdrawn route")
	}
	adapters[1].foreignGuard = false
	restore := directions[0]
	restore.Mode = "restore"
	v = prepare("route-pair-partial-rollback", []controller.RoutePlanDirection{restore})
	submit(v)
	cycle(a)
	v = read(v.Plan.ID, "local_selection_verified")
	if v.IntentState != "current_effects_match" || v.PayloadState != "unmeasured" || !adapters[0].state[restore.Primary.Key()] {
		t.Fatal("explicit one-direction recovery", v.State, v.IntentState)
	}
	v = prepare("route-pair-success", directions)
	submit(v)
	cycle(a)
	cycle(b)
	v = read(v.Plan.ID, "local_selection_verified")
	for i, f := range adapters {
		if f.state[directions[i].Primary.Key()] || !f.state[directions[i].Standby.Key()] {
			t.Fatal("wrong selected managed state", i)
		}
	}
	if v.PayloadState != "unmeasured" || v.IntentState != "current_effects_match" {
		t.Fatal("FIB promoted to payload or stale intent")
	}
	noRun, e := s.ReadRoutePlan(ctx, v.Plan.ID, "unknown-route-proof")
	must(e)
	if noRun.PayloadState != "not_retained" {
		t.Fatal(noRun.PayloadState)
	}
	for _, j := range v.Effects {
		if j.Receipt == nil || j.Receipt.RouteTransition == nil || j.Receipt.RouteTransition.Selected != "guard" {
			t.Fatal("missing native fixture selection")
		}
	}
	forwardID := v.Plan.ID
	// Failback is a fresh explicit reviewed plan, not a replay of the
	// previous primary ensure or an automatic effect after health.
	back := append([]controller.RoutePlanDirection(nil), directions...)
	for i := range back {
		back[i].Mode = "restore"
	}
	v = prepare("route-pair-failback", back)
	submit(v)
	cycle(a)
	cycle(b)
	v = read(v.Plan.ID, "local_selection_verified")
	for i, f := range adapters {
		if !f.state[back[i].Primary.Key()] || !f.state[back[i].Standby.Key()] {
			t.Fatal("failback did not preserve staged standby", i)
		}
	}
	old := read(forwardID, "local_selection_verified")
	if old.IntentState != "changed_or_unverified" {
		t.Fatal("old selection was promoted to current intent")
	}
	t.Log("ROUTE_PLAN_PG_MTLS_PASS atomic preparation/effect admission, legacy deferral, lost ACK, partial peer failure, explicit single-direction rollback and reciprocal failback")
}
