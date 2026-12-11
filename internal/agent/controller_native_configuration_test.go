package agent

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func testNativeConfigurationMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := certificateFixture{newMigrationFixture(t.TempDir())}
	n.registry["backhaul"] = a
	n.reopen(t, ctx)
	old := migrationResource("config-selected", "39781")
	target := migrationResource("config-selected", "39782")
	enqueue := func(c protocol.Command) protocol.Command {
		t.Helper()
		c.Node = n.id
		c.Version = c.WireVersion()
		if e := s.Enqueue(ctx, c, c.Actor); e != nil {
			t.Fatal(e)
		}
		j, e := s.Job(ctx, c.ID)
		if e != nil {
			t.Fatal(e)
		}
		return j.Command
	}
	cycle := func() {
		t.Helper()
		if e := n.sync.cycle(ctx); e != nil {
			t.Fatal(e)
		}
	}
	job := func(c protocol.Command, state string) protocol.Receipt {
		t.Helper()
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != state || j.Receipt == nil || j.Command.Fingerprint() != c.Fingerprint() || j.Receipt.ValidateFor(c, "remote") != nil {
			t.Fatal("invalid configuration receipt", j.State, e)
		}
		return *j.Receipt
	}
	checkDesired := func(v protocol.Resource) {
		t.Helper()
		out, e := s.Authority(ctx, n.id, v.Key())
		if e != nil {
			t.Fatal(e)
		}
		d, ok := out["central_desired"].(map[string]any)
		if !ok || d["present"] != true || !reflect.DeepEqual(d["spec"], v) {
			t.Fatal("incorrect configuration projection", out)
		}
	}
	initial := enqueue(cmd("cfg-initial", "ensure", old, 0))
	cycle()
	job(initial, "verified")
	i := cmd("cfg-inspection", "inspect", old, 0)
	i.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	i = enqueue(i)
	cycle()
	job(i, "verified")
	selection := controller.NativeConfigurationPreview{InspectionID: i.ID, OperationID: "cfg-edit", Target: target}
	prepared, e := s.PreviewNativeConfiguration(ctx, selection, i.Actor)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Job(ctx, prepared.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("preview admitted a job", e)
	}
	if e = s.SubmitPrepared(ctx, prepared, prepared.Actor); e != nil {
		t.Fatal(e)
	}
	sibling := enqueue(n.command("cfg-sibling", "ensure", 0))
	features := slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == protocol.ResourceFeatureNativeConfiguration })
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration, ConfiguredAdapters: n.j.adapterRegistry().Configured(), ResourceFeatures: features, TypedRouteAttachment: true}
	var poll protocol.PollResult
	if e = n.sync.request(ctx, "POST", "/v1/poll", report, &poll); e != nil {
		t.Fatal(e)
	}
	if len(poll.Commands) != 1 || poll.Commands[0].ID != sibling.ID {
		t.Fatal("old agent did not defer configuration", poll.Commands)
	}
	cycle()
	job(prepared, "verified")
	job(sibling, "verified")
	checkDesired(target)
	selection.OperationID = "cfg-stale"
	if _, e = s.PreviewNativeConfiguration(ctx, selection, i.Actor); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("stale configuration preview accepted", e)
	}
	next := migrationResource("config-selected", "39783")
	k := cmd("cfg-second-inspection", "inspect", target, 0)
	k.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	k = enqueue(k)
	cycle()
	job(k, "verified")
	selection = controller.NativeConfigurationPreview{InspectionID: k.ID, OperationID: "cfg-interrupted", Target: next}
	pending, e := s.PreviewNativeConfiguration(ctx, selection, k.Actor)
	if e != nil {
		t.Fatal(e)
	}
	a.control.mode = "target-stopped"
	if e = s.SubmitPrepared(ctx, pending, pending.Actor); e != nil {
		t.Fatal(e)
	}
	cycle()
	job(pending, "uncertain")
	checkDesired(target)
	n.reopen(t, ctx)
	a.control.mode = ""
	recovery := configurationRecoveryCommand(pending, "cfg-recovery", "rollback")
	recovery = enqueue(recovery)
	cycle()
	job(recovery, "verified")
	job(pending, "rejected")
	checkDesired(target)
	t.Log("NATIVE_CONFIG_MTLS_PASS")
}
