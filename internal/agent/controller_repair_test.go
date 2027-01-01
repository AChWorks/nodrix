package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Real PostgreSQL, TLS, SQLite and operation dispatch with an injected
// native adapter failure. Native systemd/payload acceptance is separate.
func testRepairMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := &repairFixture{}
	n.registry["backhaul"] = a
	n.reopen(t, ctx)
	v := repairSpec()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cycle := func() { t.Helper(); must(n.sync.cycle(ctx)) }
	makeCmd := func(id, action, rev string) protocol.Command {
		c := cmd(id, action, v, 0)
		c.Node = n.id
		c.RepairRevision = rev
		return c
	}
	enqueue := func(c protocol.Command) { t.Helper(); must(s.Enqueue(ctx, c, "fixture-owner")) }
	job := func(id, state string) controller.Job {
		t.Helper()
		j, err := s.Job(ctx, id)
		if err != nil || j.State != state {
			t.Fatal(id, state, j, err)
		}
		return j
	}
	setup := makeCmd("repair-setup", "ensure", "")
	enqueue(setup)
	cycle()
	j := job(setup.ID, "verified")
	a.running = false
	rev := repairToken(t, ctx, n.j, v)
	reading, err := n.j.ObserveManagedBackhaul(ctx, v)
	must(err)
	if reading.RepairRevision != rev {
		t.Fatal("native repair revision not retained")
	}
	anchor := n.j.sourceAnchor.Load()
	if anchor == nil || *anchor == "" {
		t.Fatal("missing source anchor")
	}
	reading.SourceAnchor = *anchor
	reading.RuntimeOrder = protocol.RuntimeOrder{Series: "repair-fixture", Sequence: 1}
	raw, err := json.Marshal(reading)
	must(err)
	p := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: n.id, Epoch: j.Command.Epoch, Stream: "repair-fixture", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
	var ack protocol.TelemetryPosition
	must(n.sync.request(ctx, "POST", "/v1/telemetry", p, &ack))
	if ack != p.TelemetryPosition {
		t.Fatal("repair evidence not acknowledged")
	}
	d, err := s.ReadDoctor(ctx, controller.DoctorQuery{Selection: controller.InspectSelection{Node: n.id, Resource: v.Key(), Source: "central", OperationID: setup.ID, Epoch: j.Command.Epoch, WriterGeneration: j.Command.WriterGeneration}})
	must(err)
	if d.RecoveryPlan.State != "review_owned_native_repair" || d.RecoveryPlan.Admission != "not_attempted" {
		t.Fatal(d.RecoveryPlan)
	}
	found := false
	for _, step := range d.RecoveryPlan.Steps {
		if step.ExistingOperation == "repair" && step.RepairRevision == rev && step.Observation != nil && step.Observation.PayloadSHA256 == p.PayloadSHA256 {
			found = true
		}
	}
	if !found {
		t.Fatal("Doctor omitted exact repair preparation", d.RecoveryPlan)
	}
	c := makeCmd("repair-explicit", "repair", rev)
	prepared, err := s.PreviewOperation(ctx, c, "fixture-owner")
	must(err)
	must(s.SubmitPrepared(ctx, prepared, "fixture-owner"))
	inspect := makeCmd("repair-independent-inspect", "inspect", "")
	// A legacy Agent may still inspect an unrelated resource; no new
	// action is serialized for a peer lacking the corresponding contract.
	inspect.Resource = n.spec
	enqueue(inspect)
	old, err := s.Poll(ctx, n.id, protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: j.Command.Epoch, WriterGeneration: j.Command.WriterGeneration, ConfiguredAdapters: []string{"backhaul", "address"}})
	must(err)
	if len(old.Commands) != 1 || old.Commands[0].ID != inspect.ID {
		t.Fatal("legacy dispatch", old.Commands)
	}
	job(c.ID, "queued")
	independent, err := n.j.Execute(ctx, old.Commands[0], "remote", nil)
	must(err)
	must(s.AcceptReceipt(ctx, n.id, independent))
	// Mark the already committed independent receipt sent, before
	// injecting the lost ACK on the repair itself.
	must(n.sync.flush(ctx))
	n.fault.loseReceipt = true
	if err = n.sync.cycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost committed repair receipt", err)
	}
	// The repair was committed on the Controller but the Agent retained
	// its exact receipt. A legacy capability session must defer it.
	job(c.ID, "verified")
	n.sync.peerCommands.NativeRepair = false
	must(n.sync.flush(ctx))
	outbox, err := n.j.Outbox(ctx)
	must(err)
	if len(outbox) != 1 || outbox[0].Command.ID != c.ID || outbox[0].Receipt.State != "verified" {
		t.Fatal("legacy peer consumed or changed retained repair evidence", outbox)
	}
	n.reopen(t, ctx)
	cycle()
	saved := job(c.ID, "verified")
	if a.starts != 1 || saved.Receipt == nil || saved.Receipt.Observed != "present" {
		t.Fatal("repair not independently confirmed", saved, a.starts)
	}
	authority, err := s.Authority(ctx, n.id, v.Key())
	must(err)
	if authority["central_desired"].(map[string]any)["operation_id"] != setup.ID {
		t.Fatal("repair changed central intent", authority)
	}
	must(s.SubmitPrepared(ctx, prepared, "fixture-owner"))
	cycle()
	if a.starts != 1 {
		t.Fatal("idempotent replay repeated start")
	}
	enqueue(makeCmd("repair-remove", "remove", ""))
	cycle()
	if err = s.Enqueue(ctx, makeCmd("repair-removed", "repair", rev), "fixture-owner"); err == nil {
		t.Fatal("removed desired admitted repair")
	}
	enqueue(makeCmd("repair-recreated", "ensure", ""))
	cycle()
	a.running = false
	enqueue(makeCmd("repair-stale-incarnation", "repair", rev))
	cycle()
	job("repair-stale-incarnation", "rejected")
	if a.starts != 1 {
		t.Fatal("stale incarnation invoked native repair")
	}
	newRev := repairToken(t, ctx, n.j, v)
	if newRev == rev {
		t.Fatal("incarnation unchanged")
	}
	enqueue(makeCmd("repair-current-incarnation", "repair", newRev))
	cycle()
	job("repair-current-incarnation", "verified")
	if a.starts != 2 {
		t.Fatal("current repair not executed")
	}
	// The current fence is part of the preview, not silently replaced.
	wrong := makeCmd("repair-wrong-fence", "repair", newRev)
	wrong.Fence = 99
	if _, err = s.PreviewOperation(ctx, wrong, "fixture-owner"); err == nil {
		t.Fatal("stale preview fence rebound")
	}
	// A returned local record may still say present when a later central
	// removal at the same fence is verified. Never repair that stale return.
	take := makeCmd("repair-local-take", "takeover", "")
	r, err := n.j.Execute(ctx, take, "local", nil)
	must(err)
	if r.State != "verified" || r.CurrentFence != 1 {
		t.Fatal(r)
	}
	release := makeCmd("repair-local-release", "release", "")
	release.Fence = 1
	r, err = n.j.Execute(ctx, release, "local", nil)
	must(err)
	if r.State != "verified" || r.CurrentFence != 2 {
		t.Fatal(r)
	}
	cycle()
	returnedRev := repairToken(t, ctx, n.j, v)
	a.running = false
	returnRepair := makeCmd("repair-returned", "repair", returnedRev)
	returnRepair.Fence = 2
	enqueue(returnRepair)
	cycle()
	job(returnRepair.ID, "verified")
	remove := makeCmd("repair-returned-remove", "remove", "")
	remove.Fence = 2
	enqueue(remove)
	cycle()
	job(remove.ID, "verified")
	returnRepair.ID = "repair-historical-return"
	if err = s.Enqueue(ctx, returnRepair, "fixture-owner"); err == nil {
		t.Fatal("stale present returned state overrode newer verified removal")
	}
	if _, err = s.PreviewOperation(ctx, returnRepair, "fixture-owner"); err == nil {
		t.Fatal("stale returned preview accepted")
	}
	t.Log("REPAIR_PG_MTLS_PASS exact Doctor token, explicit preview/submit, legacy dispatch, lost ACK/reopen, unchanged desired and stale incarnation rejection")
}
