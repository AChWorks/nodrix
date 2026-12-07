package agent

import (
	"context"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func testSTLTuningNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := newTuningFixture()
	n.registry["stl"] = a
	n.reopen(t, ctx)
	v := plainFixtureResource()
	enqueue := func(c protocol.Command) protocol.Command {
		t.Helper()
		c.Node, c.Version = n.id, c.WireVersion()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		j, err := s.Job(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return j.Command
	}
	cycle := func(c protocol.Command) protocol.Receipt {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		j, err := s.Job(ctx, c.ID)
		if err != nil || j.State != "verified" || j.Receipt == nil || j.Command.Fingerprint() != c.Fingerprint() || j.Receipt.ValidateFor(c, "remote") != nil {
			t.Fatal("exact native tuning receipt", j, err)
		}
		return *j.Receipt
	}
	inspect := func(id string) (protocol.Command, protocol.Receipt) {
		x := cmd(id, "inspect", v, 0)
		x.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		x = enqueue(x)
		return x, cycle(x)
	}
	ensure := enqueue(cmd("tuning-create", "ensure", v, 0))
	cycle(ensure)
	x, r := inspect("tuning-select")
	tune, err := protocol.STLTuningFromInspection(x, r, "tuning-mtu", protocol.STLTuning{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1360}})
	if err != nil {
		t.Fatal(err)
	}
	tune = enqueue(tune)
	sibling := enqueue(cmd("tuning-independent", "ensure", n.spec, 0))
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"}, ResourceFeatures: slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == protocol.ResourceFeatureSTLTuning })}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent received new tuning", p, err)
	}
	cycle(tune)
	cycle(sibling)
	v, err = tune.STLTuningTarget()
	if err != nil {
		t.Fatal(err)
	}
	x, r = inspect("tuning-stop-read")
	stop, err := protocol.InstanceActionFromInspection(x, r, "tuning-stop", "stop")
	if err != nil {
		t.Fatal(err)
	}
	stop = enqueue(stop)
	cycle(stop)
	x, r = inspect("tuning-paused-read")
	q, err := protocol.STLTuningFromInspection(x, r, "tuning-paused-zero", protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: true}})
	if err != nil {
		t.Fatal(err)
	}
	q = enqueue(q)
	r = cycle(q)
	if r.DesiredLifecycle != protocol.InstanceStopped || a.writes != 2 {
		t.Fatal("paused tuning changed activation", r, a.writes)
	}
	v, err = q.STLTuningTarget()
	if err != nil {
		t.Fatal(err)
	}
	assertSQLiteVersion(t, n.j.db, journalSTLTuning)
	n.reopen(t, ctx)
	assertSQLiteVersion(t, n.j.db, journalSTLTuning)
	// A v7 measurement cannot be silently overtaken by an older
	// same-resource inspection when diagnosis is absent on a peer.
	head := enqueue(cmd("tuning-measure-block", "measure", v, 0))
	successor := enqueue(cmd("tuning-legacy-read", "inspect", plainFixtureResource(), 0))
	sibling = enqueue(cmd("tuning-independent-read", "inspect", n.spec, 0))
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("new tuning FIFO boundary", p, err)
	}
	for _, c := range []protocol.Command{head, successor} {
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "queued" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred operation changed", j, e)
		}
	}
	conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var version int
	if err = conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version); err != nil || version != 11 {
		t.Fatal("tuning controller marker", version, err)
	}
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	out, err := reopened.Authority(ctx, n.id, v.Key())
	d, ok := out["central_desired"].(map[string]any)
	if err != nil || !ok || d["present"] != true || d["desired_lifecycle"] != protocol.InstanceStopped || !reflect.DeepEqual(d["spec"], v) {
		t.Fatal("tuned desired intent lost", out, err)
	}
	t.Log("STL_TUNING_POSTGRES_MTLS_PASS")
}
