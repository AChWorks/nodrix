package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Deliberately synthetic route adapter, probe observations and UDP reports.
// Exercise real PostgreSQL, SQLite, authenticated poll/receipt and the exact
// production qualification/admission path, NOT physical interface or WAN proof.
func testDurableRecoveryExecutionMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cycle := func(n *fixtureNode) { t.Helper(); must(n.sync.cycle(ctx)) }
	nodes := []*fixtureNode{a, b}
	byID := map[string]*fixtureNode{a.id: a, b.id: b}
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	must(err)
	defer db.Close(ctx)
	fixtures := []*recoveryAttachmentFixture{}
	service := protocol.ProbeObjectRef{ID: "durable-fixture-service", Revision: "1"}
	p := controller.RecoveryPolicy{ID: "durable-fixture-policy", Revision: "1", Service: service, PrimaryID: "primary", ActiveID: "primary", MaxAge: time.Minute, MinimumSamples: 1}
	plan := controller.RoutePlan{ID: "durable-recovery-plan"}
	primaryRun := protocol.PathRun{PlanID: "durable-primary", Revision: 1, WindowSeconds: 20}
	guardRun := protocol.PathRun{ID: "durable-guard-before", PlanID: "durable-guard", Revision: 1, WindowSeconds: 20}
	rate, block := uint64(1000000), uint32(1200)
	defs := map[string][]ProbeSchedule{}
	policies := map[string]controller.ProbeHealthPolicy{}
	for i, n := range nodes {
		f := &recoveryAttachmentFixture{routeTransitionFixture: routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}, primaryIndex: 10, guardIndex: 11}
		fixtures = append(fixtures, f)
		n.registry["route"] = f
		n.reopen(t, ctx)
		primary := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
		guard := fixtureBinding("guard", "lnk_22222222222222222222222222222222", 100)
		source, dest := "192.0.2.71", "192.0.2.72"
		direction := "a_to_b"
		if i == 1 {
			source, dest = dest, source
			direction = "b_to_a"
		}
		for _, r := range []protocol.Resource{primary, guard} {
			r.Route.Source, r.Route.Destination = source, dest
			c := cmd("durable-"+n.id+"-"+r.Instance, "ensure", r, 0)
			c.Node = n.id
			must(s.Enqueue(ctx, c, "fixture-owner"))
			cycle(n)
			j, e := s.Job(ctx, c.ID)
			must(e)
			if j.State != "verified" {
				t.Fatal(j.State)
			}
		}
		plan.Directions = append(plan.Directions, controller.RoutePlanDirection{Node: n.id, PeerNode: nodes[1-i].id, Primary: primary, Standby: guard, Mode: "withdraw"})
		for _, v := range []struct {
			run           *protocol.PathRun
			r             protocol.Resource
			label, device string
		}{{&primaryRun, primary, "primary", "gre-fixture"}, {&guardRun, guard, "guard", "ipip-fixture"}} {
			dep, e := s.ResolvePathDependency(ctx, n.id, v.r.Key())
			must(e)
			d := protocol.PathDirection{Direction: direction, Sender: protocol.PathEndpoint{Node: n.id, Address: source, Interface: v.device, Dependencies: []protocol.ProbeDependency{dep}}, Receiver: protocol.PathEndpoint{Node: nodes[1-i].id, Address: dest}, Port: uint16(55001 + i), Protocol: "udp", DurationSeconds: 2, Streams: 1, Bitrate: &rate, PayloadBytes: &block}
			v.run.Directions = append(v.run.Directions, d)
			id := "durable-" + v.label + "-" + direction
			ref := protocol.ProbeObjectRef{ID: v.run.PlanID, Revision: "1"}
			def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: id, Kind: "http", Layer: "application", Address: dest, BindAddress: source, Interface: v.device, Port: 443, Path: "/", ExpectedStatus: 200, Service: &service, PathRef: &ref, Dependencies: []protocol.ProbeDependency{dep}}, Interval: "1h"}
			defs[n.id] = append(defs[n.id], def)
			policies[id] = controller.ProbeHealthPolicy{ID: id, Revision: "1", Rule: controller.ProbeHealthRule{Selection: controller.ProbeHealthSelection{Node: n.id, ID: id, Origin: "local", Revision: def.Digest()}, Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, MaxGap: time.Minute, Severity: "warning"}}
		}
	}
	for _, v := range []struct {
		id  string
		run protocol.PathRun
		ids []string
	}{{"primary", primaryRun, nil}, {"guard", guardRun, []string{guardRun.ID}}} {
		c := controller.RecoveryPolicyCandidate{Path: controller.RecoveryPathSelection{ID: v.id, Expected: v.run, RunIDs: v.ids}}
		for _, d := range v.run.Directions {
			c.Health = append(c.Health, controller.RecoveryHealthBinding{Direction: d.Direction, Policy: policies["durable-"+v.id+"-"+d.Direction]})
		}
		p.Candidates = append(p.Candidates, c)
	}
	for _, n := range nodes {
		n.j.ConfigureProbeControl(&ReachabilitySelection{Probes: defs[n.id]}, true, true)
		publishFixtureProbeCatalog(t, ctx, n)
	}
	// Native acquisition is synthetic here; publication identity, clock
	// anchors, exact configuration, authenticated intake and confirmations are real.
	for _, n := range nodes {
		var seq int64
		for sample := uint64(1); sample <= 3; sample++ {
			for _, def := range defs[n.id] {
				publishFixtureProbeCatalog(t, ctx, n)
				anchor := n.j.sourceAnchor.Load()
				if anchor == nil {
					t.Fatal("missing fixture clock anchor")
				}
				now := time.Now().UTC()
				v := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: n.id, Epoch: n.j.epoch, Resource: def.Spec.Resource(), StartedAt: now, ObservedAt: now, SourceAnchor: *anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "durable-" + def.Spec.ID, Sequence: sample}}, Spec: def.Spec, SpecSHA256: def.Spec.Revision(), ConfigurationRevision: def.Digest(), ConfigurationOrigin: "local", Outcome: "success", Stage: "http", Reason: "observed_response", Connected: true, LocalEndpoint: def.Spec.BindAddress + ":40000", HTTPStatus: 200}
				if def.Spec.Interface == "gre-fixture" {
					v.Outcome = "unexpected_response"
					v.Reason = "unexpected_http_status"
					v.HTTPStatus = 503
				}
				raw, e := json.Marshal(v)
				must(e)
				seq++
				pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, Stream: "durable-fixture-probes", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
				var ack protocol.TelemetryPosition
				must(n.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack))
				if ack != pub.TelemetryPosition {
					t.Fatal("publication mismatch")
				}
				ev, e := s.EvaluateProbeHealthPolicy(ctx, policies[def.Spec.ID])
				must(e)
				if ev.Member.State == "unknown" {
					t.Fatal("fixture health unknown", ev.Member.Reason)
				}
			}
		}
	}
	// Synthetic UDP captures pass the actual report decoder and correlate
	// separate sender/receiver receipts through the authenticated protocol.
	// No packet or synthetic measurement leaves this test environment.
	poll := func(n *fixtureNode, ready []protocol.PathReady, recovery bool) protocol.PollResult {
		t.Helper()
		q := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration, ConfiguredAdapters: []string{"route", "address"}, RouteTransition: true, RouteCancellation: true, RouteRecovery: recovery, PathWorkload: true, PathReady: ready}
		var result protocol.PollResult
		must(n.sync.request(ctx, "POST", "/v1/poll", q, &result))
		return result
	}
	measure := func(run protocol.PathRun) {
		t.Helper()
		must(s.EnqueuePathRun(ctx, run, "fixture-owner"))
		read, e := s.PathRun(ctx, run.ID)
		must(e)
		children := map[string]protocol.Command{}
		for _, j := range read.Children {
			children[j.Command.ID] = j.Command
		}
		for _, n := range nodes {
			poll(n, nil, true)
		}
		ready := map[string][]protocol.PathReady{}
		for _, c := range children {
			if c.Path.Role == "receiver" {
				ready[c.Node] = append(ready[c.Node], protocol.PathReady{OperationID: c.ID, Fingerprint: c.Fingerprint(), Process: protocol.Digest([]byte(c.ID)), RemainingMS: 10000})
			}
		}
		for _, n := range nodes {
			poll(n, ready[n.id], true)
		}
		for _, n := range nodes {
			poll(n, ready[n.id], true)
		}
		// Receiver receipts may close readiness; sender checks the retained token.
		for _, d := range run.Directions {
			for _, role := range []string{"sender", "receiver"} {
				c := children[protocol.PathOperationID(run.ID, d.Direction, role)]
				if c.ID == "" {
					t.Fatal("missing child")
				}
				attempt := syntheticUDPAttempt(t, c)
				receipt := protocol.NewReceipt(c, "verified", "synthetic integration fixture")
				receipt.PathResult = &attempt
				must(byID[c.Node].sync.request(ctx, "POST", "/v1/receipt", receipt, nil))
			}
		}
		read, e = s.PathRun(ctx, run.ID)
		must(e)
		if read.State != "complete" {
			t.Fatal("synthetic correlated report not retained", read.Directions)
		}
	}
	measure(guardRun)
	decision, e := s.EvaluateRecoveryPolicy(ctx, p)
	must(e)
	if decision.State != "candidate_selected_for_review" || decision.SelectedID != "guard" {
		t.Fatalf("fixture decision: %+v", decision)
	}
	invalid := plan
	invalid.ID = "durable-wrong-binding"
	invalid.Directions = append([]controller.RoutePlanDirection(nil), plan.Directions...)
	invalid.Directions[0].StandbyFence++
	if _, e = s.PrepareRecoveryRoute(ctx, controller.RecoveryRouteRequest{Policy: p, Plan: invalid}); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("wrong binding accepted", e)
	}
	if _, e = s.ReadRecoveryRouteAttempt(ctx, p.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("invalid decision left durable attempt", e)
	}
	req := controller.RecoveryRouteRequest{Policy: p, Plan: plan}
	v, e := s.PrepareRecoveryRoute(ctx, req)
	must(e)
	if v.State != "preparing" || v.Submission != nil || len(v.Route.Effects) != 0 {
		t.Fatal(v.State)
	}
	reopened, e := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), a.j.epoch)
	must(e)
	defer reopened.Close()
	v, e = reopened.PrepareRecoveryRoute(ctx, req)
	must(e)
	if v.Anchor.PlanID != plan.ID {
		t.Fatal("lost preparation replay", v.State)
	}
	// Legacy peer retains ordinary management but receives no recovery-bound command.
	if reply := poll(a, nil, false); len(reply.Commands) != 0 {
		t.Fatal("legacy received recovery plan", reply.Commands)
	}
	// The real authenticated poll returns a valid recovery-bound route
	// prepare; inject semantically malformed siblings only in this test's
	// response wrapper. A separate ordinary command must also progress.
	independent := a.command("durable-malformed-independent", "ensure", 0)
	// A sibling proving independent progress must not allocate the route's
	// source address concurrently with preparation: that legitimately
	// changes the retained dependency incarnation after preparation.
	independent.Resource.Address = &protocol.LogicalAddress{IP: "192.0.2.73"}
	must(s.Enqueue(ctx, independent, "fixture-owner"))
	testMalformedNegotiatedRoutePoll(t, ctx, a, true)
	independentJob, e := s.Job(ctx, independent.ID)
	must(e)
	if independentJob.State != "verified" {
		t.Fatal("valid independent command did not progress", independentJob.State)
	}
	cycle(b)
	other := req
	other.Policy.ID = "durable-other-policy"
	other.Plan.ID = "durable-overlapping-scope"
	if _, e = reopened.PrepareRecoveryRoute(ctx, other); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.scope.overlapping_attempt" {
		t.Fatal("overlapping automatic decision scope admitted", e)
	}
	v, e = reopened.ReadRecoveryRouteAttempt(ctx, p.ID)
	must(e)
	if v.State != "prepared" {
		t.Fatal(v.State)
	}
	if e = s.SubmitRoutePlan(ctx, controller.RoutePlanSubmission{ID: plan.ID, PreparationSHA256: v.Route.PreparationSHA256}, "recovery:"+p.ID); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("ordinary plan bypassed decision binding", e)
	}
	changed := p
	changed.Paused = true
	if _, e = s.SubmitRecoveryRoute(ctx, changed, plan.ID); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("changed policy accepted", e)
	}
	// An already-known, earlier uncertain local effect on an independent
	// higher-metric slot is part of the submission baseline. A later
	// advancement of this exact receipt (not a new ID) must be detected
	// even if its retained timestamp is regressed.
	early := fixtureBinding("durable-early-local", "lnk_44444444444444444444444444444444", 200)
	early.Route.Source, early.Route.Destination = plan.Directions[0].Primary.Route.Source, plan.Directions[0].Primary.Route.Destination
	localCommand := func(id, action string, resource protocol.Resource, fence int64) protocol.Command {
		c := cmd(id, action, resource, fence)
		c.Node = a.id
		return c
	}
	execute(t, a.j, localCommand("durable-early-local-takeover", "takeover", early, 0), "local", "verified")
	earlyEnsure := localCommand("durable-early-local-ensure", "ensure", early, 1)
	fixtures[0].fail = true
	execute(t, a.j, earlyEnsure, "local", "uncertain")
	fixtures[0].fail = false
	cycle(a)
	var earlyState string
	must(db.QueryRow(ctx, "SELECT receipt->>'state' FROM local_evidence WHERE node=$1 AND id=$2", a.id, earlyEnsure.ID).Scan(&earlyState))
	if earlyState != "uncertain" {
		t.Fatal("missing earlier uncertain local evidence", earlyState)
	}

	v, e = reopened.SubmitRecoveryRoute(ctx, p, plan.ID)
	must(e)
	if v.Submission == nil || len(v.Route.Effects) != 2 || len(v.Submission.EffectHistory) != 2 || !slices.Contains(v.Submission.EffectHistory[0].LocalUncertain, earlyEnsure.ID) {
		t.Fatal("atomic effect admission", v.State)
	}
	v, e = s.SubmitRecoveryRoute(ctx, p, plan.ID)
	must(e)
	if len(v.Route.Effects) != 2 {
		t.Fatal("duplicate effects")
	}
	a.fault.loseReceipt = true
	if e = a.sync.cycle(ctx); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal("lost effect acknowledgment", e)
	}
	a.reopen(t, ctx)
	cycle(a)
	second := req
	second.Plan.ID = "durable-competing-plan"
	if _, e = reopened.PrepareRecoveryRoute(ctx, second); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("competing scope admitted during peer partition", e)
	}
	if _, e = s.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{guardRun.ID}); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("partial effect committed active binding", e)
	}
	cycle(b)
	v, e = s.ReadRecoveryRouteAttempt(ctx, p.ID)
	must(e)
	if v.Route.EffectResolution != "resolved" || v.Completion != nil || v.State != "awaiting_effect_resolution_and_payload" {
		t.Fatal(v.State, v.Route.EffectResolution)
	}
	if _, e = reopened.PrepareRecoveryRoute(ctx, other); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.scope.overlapping_attempt" {
		t.Fatal("local effect released automatic decision ownership before payload", e)
	}
	for i, f := range fixtures {
		if f.removes != 1 {
			t.Fatalf("wrong number of native fixture effects on %s: %d; effect state=%s receipt=%+v", nodes[i].id, f.removes, v.Route.Effects[i].State, v.Route.Effects[i].Receipt)
		}
	}
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{guardRun.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.payload" {
		t.Fatal("unchanged history did not use ordinary payload qualification", e)
	}
	switchID := v.Route.Effects[0].Command.ID
	regressLocalReceipt := func(id string) {
		t.Helper()
		// Simulate nonmonotonic database wall timestamps without changing
		// the host clock or the admitted command/receipt content.
		var regressed bool
		must(db.QueryRow(ctx, `UPDATE local_evidence SET received_at=(SELECT created_at FROM jobs WHERE id=$1)-interval '1 day'
WHERE node=$2 AND id=$3 RETURNING received_at<(SELECT created_at FROM jobs WHERE id=$1)`, switchID, a.id, id).Scan(&regressed))
		if !regressed {
			t.Fatal("fixture did not regress receipt timestamp", id)
		}
	}
	assertStale := func(runID, stage string) {
		t.Helper()
		observed, err := reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{runID})
		if !errors.Is(err, controller.ErrConflict) || diagnostic.Describe(err).Stage != stage || observed.Completion != nil {
			t.Fatal("recovery qualification boundary", runID, stage, observed.State, err)
		}
	}
	earlyReconcile := localCommand("durable-early-local-reconcile", "reconcile", early, 1)
	execute(t, a.j, earlyReconcile, "local", "verified")
	// Publish ONLY the advanced original receipt first. The distinct
	// reconcile receipt stays in the SQLite outbox until after this
	// assertion, so a newly inserted ID cannot mask a missed advancement.
	outbox, e := a.j.Outbox(ctx)
	must(e)
	advanced := false
	for _, row := range outbox {
		if row.Command.ID != earlyEnsure.ID {
			continue
		}
		if row.Source != "local" || row.Receipt.State != "rejected" || row.Command.Fingerprint() != earlyEnsure.Fingerprint() {
			t.Fatal("unexpected original receipt advancement", row.Receipt.State)
		}
		must(a.sync.request(ctx, "POST", "/v1/local-evidence", protocol.LocalEvidence{Command: row.Command, Receipt: row.Receipt}, nil))
		must(a.j.MarkSent(ctx, row))
		advanced = true
	}
	if !advanced {
		t.Fatal("original receipt did not advance in SQLite")
	}
	regressLocalReceipt(earlyEnsure.ID)
	must(db.QueryRow(ctx, "SELECT receipt->>'state' FROM local_evidence WHERE node=$1 AND id=$2", a.id, earlyEnsure.ID).Scan(&earlyState))
	var separateReceipt bool
	must(db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM local_evidence WHERE node=$1 AND id=$2)", a.id, earlyReconcile.ID).Scan(&separateReceipt))
	if earlyState != "rejected" || separateReceipt {
		t.Fatal("fixture failed to isolate an advanced receipt", earlyState, separateReceipt)
	}
	advancedRun := guardRun
	advancedRun.ID = "durable-advanced-local-payload"
	measure(advancedRun)
	assertStale(advancedRun.ID, "recovery.completion.selection_recheck_required")
	cycle(a)
	regressLocalReceipt(earlyReconcile.ID)
	assertStale(advancedRun.ID, "recovery.completion.selection_recheck_required")
	t.Log("RECOVERY_ADVANCED_LOCAL_RECEIPT_CAUSAL_PASS earlier identity, accepted terminal advancement, regressed timestamp, positive bound payload, no new receipt ID at first check")
	var seq int64
	publishSelection := func(state string) {
		t.Helper()
		cycle(a) // exact authenticated source anchor after checkpoint
		anchor := a.j.sourceAnchor.Load()
		if anchor == nil || *anchor == "" {
			t.Fatal("missing native observation source anchor")
		}
		resource := plan.Directions[0].Standby
		metric := resource.Route.Metric
		fence := plan.Directions[0].StandbyFence
		raw, err := json.Marshal(resource)
		must(err)
		now := time.Now().UTC()
		device := "ipip-fixture"
		if state != "selected" {
			device = "competing-fixture"
		}
		sample := evidence.ManagedRouteEvidence{Node: a.id, Epoch: a.j.epoch, Resource: resource.Key(), Route: resource.Route, Fence: &fence, SpecSHA256: protocol.Digest(raw), SourceAnchor: *anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "durable-native-selection", Sequence: uint64(seq + 1)}, StartedAt: now, ObservedAt: now, PeerState: "unmeasured",
			Reading: &engine.NativeRouteEvidence{SlotState: "verified", ExpectedDevice: "ipip-fixture", Selection: &engine.RouteSelection{Source: resource.Route.Source, Destination: resource.Route.Destination, UID: 0, Context: engine.LocalIPv4FIBContext, State: state, Device: device, Table: "254", Metric: metric}}}
		raw, err = json.Marshal(sample)
		must(err)
		seq++
		pub := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: a.id, Epoch: a.j.epoch, Stream: "durable-native-selection", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		must(a.sync.request(ctx, "POST", "/v1/telemetry", pub, &ack))
		if ack != pub.TelemetryPosition {
			t.Fatal("native selection publication not acknowledged")
		}
	}
	publishSelection("selected")
	priorLocal := guardRun
	priorLocal.ID = "durable-before-local-competitor"
	measure(priorLocal)
	// A new managed local competitor on another slot now takes the
	// destination's FIB precedence; both new local receipts have older
	// wall timestamps than the original switch. Bound workload can
	// still succeed on the old guard, so the history trigger matters.
	localCompetitor := fixtureBinding("durable-local-competitor", "lnk_55555555555555555555555555555555", 50)
	localCompetitor.Route.Source, localCompetitor.Route.Destination = early.Route.Source, early.Route.Destination
	take := localCommand("durable-local-competitor-takeover", "takeover", localCompetitor, 0)
	ensure := localCommand("durable-local-competitor-ensure", "ensure", localCompetitor, 1)
	execute(t, a.j, take, "local", "verified")
	execute(t, a.j, ensure, "local", "verified")
	cycle(a)
	regressLocalReceipt(take.ID)
	regressLocalReceipt(ensure.ID)
	localRun := guardRun
	localRun.ID = "durable-local-competitor-payload"
	measure(localRun)
	qualified, err := s.ReadRoutePlan(ctx, plan.ID, localRun.ID)
	must(err)
	if qualified.PayloadState != "selected_direction_payload_observed" {
		t.Fatal("fixture lacks positive interface-bound payload", qualified.PayloadState)
	}
	assertStale(localRun.ID, "recovery.completion.selection_recheck_required")
	publishSelection("different")
	assertStale(localRun.ID, "recovery.completion.selection_unqualified")
	remove := localCommand("durable-local-competitor-remove", "remove", localCompetitor, 1)
	execute(t, a.j, remove, "local", "verified")
	cycle(a)
	regressLocalReceipt(remove.ID)
	assertStale(localRun.ID, "recovery.completion.selection_recheck_required")
	publishSelection("selected")
	assertStale(priorLocal.ID, "recovery.completion.payload_precedes_selection_checkpoint")
	t.Log("RECOVERY_LOCAL_EFFECT_CLOCK_REGRESSION_PASS authenticated later local route mutation, regressed timestamps, positive bound payload, conflicting FIB, manual removal and fresh selection boundary")

	// A competing managed slot can take FIB precedence while explicitly
	// bound payload on the old guard still succeeds. Neither queued nor
	// completed competing effects may be ignored by completion.
	competitor := fixtureBinding("durable-competitor", "lnk_33333333333333333333333333333333", 50)
	competitor.Route.Source, competitor.Route.Destination = plan.Directions[0].Primary.Route.Source, plan.Directions[0].Primary.Route.Destination
	competing := cmd("durable-competing-slot", "ensure", competitor, 0)
	competing.Node = a.id
	must(s.Enqueue(ctx, competing, "fixture-owner"))
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{guardRun.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.competing_effect_unresolved" {
		t.Fatal("queued competing effect did not invalidate completion", e)
	}
	// A distinct destination remains operable during unresolved recovery.
	independentRoute := fixtureBinding("durable-independent-route", "lnk_33333333333333333333333333333333", 50)
	independentRoute.Route.Source, independentRoute.Route.Destination = competitor.Route.Source, "192.0.2.99"
	independentCommand := cmd("durable-independent-destination", "ensure", independentRoute, 0)
	independentCommand.Node = a.id
	must(s.Enqueue(ctx, independentCommand, "fixture-owner"))
	cycle(a)
	for _, c := range []protocol.Command{competing, independentCommand} {
		j, err := s.Job(ctx, c.ID)
		must(err)
		if j.State != "verified" {
			t.Fatal("fixture route operation did not progress", c.ID, j.State)
		}
	}
	stale := guardRun
	stale.ID = "durable-guard-competing-payload"
	measure(stale)
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{stale.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.selection_recheck_required" {
		t.Fatal("positive bound payload ignored superseding FIB effect", e)
	}

	publishSelection("different")
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{stale.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.selection_unqualified" {
		t.Fatal("conflicting current selection accepted", e)
	}
	// Manual reconciliation remains available. A second managed change
	// invalidates the checkpoint; neither old FIB nor old run can be reused.
	competing.ID, competing.Action = "durable-remove-competing-slot", "remove"
	must(s.Enqueue(ctx, competing, "fixture-owner"))
	cycle(a)
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{stale.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.selection_recheck_required" {
		t.Fatal("changed effect history retained old checkpoint", e)
	}
	publishSelection("selected")
	if _, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{stale.ID}); !errors.Is(e, controller.ErrConflict) || diagnostic.Describe(e).Stage != "recovery.completion.payload_precedes_selection_checkpoint" {
		t.Fatal("old payload reused after fresh selection", e)
	}
	post := guardRun
	post.ID = "durable-guard-after"
	measure(post)
	// Completion does not depend on the current configuration generation.
	// Change the caller's current policy; exact old intent is read from the
	// durable attempt. This is verification, not fresh admission authority.
	newConfig := p
	newConfig.Paused = true
	newConfig.Revision = "2"
	if _, e = reopened.SubmitRecoveryRoute(ctx, newConfig, plan.ID); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("changed revision re-admitted effect", e)
	}
	v, e = reopened.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{post.ID})
	must(e)
	if v.State != "payload_verified" || v.Completion == nil || v.Completion.SelectedID != "guard" || len(v.Completion.SelectionProofs) != 1 {
		t.Fatal(v.State, v.Completion)
	}
	v, e = s.CompleteRecoveryRoute(ctx, p.ID, plan.ID, []string{post.ID})
	must(e)
	if v.Completion.SelectedID != "guard" {
		t.Fatal("completion replay")
	}
	if _, e = s.PrepareRecoveryRoute(ctx, second); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("old active binding reused", e)
	}
	t.Log("DURABLE_RECOVERY_ROUTE_MTLS_PASS exact decision/preparation, negotiated legacy deferral, atomic effects, lost ACK/reopen, pending peer, stale payload rejection, competing destination pending/resolved, causal native selection and fresh payload reconciliation, committed binding; synthetic adapter/observations")
}

// Synthetic native reports for the durable policy and writer-recovery fixtures.
func syntheticUDPAttempt(t *testing.T, c protocol.Command) protocol.PathAttempt {
	t.Helper()
	d, role := c.Path.Direction, c.Path.Role
	local, remote, lp, rp := d.Sender.Address, d.Receiver.Address, uint16(48001), d.Port
	if role == "receiver" {
		local, remote, lp, rp = remote, local, rp, lp
	}
	start := map[string]any{"version": "iperf 3.18", "cookie": c.Path.RunID + ":" + d.Direction, "sock_bufsize": 0, "connected": []any{map[string]any{"local_host": local, "remote_host": remote, "local_port": lp, "remote_port": rp}}, "test_start": map[string]any{"protocol": "UDP", "num_streams": 1, "blksize": 1200, "omit": 0, "duration": 2, "bytes": 0, "blocks": 0, "reverse": 0, "bidir": 0, "target_bitrate": 1000000, "fqrate": 0, "tos": 0}}
	if role == "receiver" {
		start["accepted_connection"] = map[string]any{"host": remote}
	} else {
		start["connecting_to"] = map[string]any{"host": remote}
	}
	raw, e := json.Marshal(map[string]any{"start": start, "end": map[string]any{"sum_sent": map[string]any{"sender": true, "bytes": 240000, "seconds": 2}, "sum_received": map[string]any{"sender": false, "bytes": 240000, "seconds": 2, "packets": 200, "lost_packets": 0, "jitter_ms": 0.2}}})
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	attempt := protocol.PathAttempt{StartedAt: now, ObservedAt: now, Outcome: "completed", Reason: "fixture_report", Cleanup: "reaped", Process: protocol.Digest([]byte(c.ID)), Report: raw, ReportSHA256: protocol.Digest(raw)}
	if role == "sender" {
		attempt.ReceiverProcess = protocol.Digest([]byte(c.Path.PeerOperationID()))
		att := protocol.PathInterfaceObservation{Name: d.Sender.Interface, Index: 11, MTU: 1400, ObservedAt: now}
		attempt.Native = &protocol.PathNativeContext{Before: &att, After: &att}
	}

	return attempt
}
