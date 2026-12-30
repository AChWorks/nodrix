package agent

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func ipsecFixtureResource(v protocol.Resource) protocol.Resource {
	l := *v.Link
	l.Backend = protocol.STLModeIPsecESP
	l.UDPPort = 0
	l.Local, l.Peer = "10.0.4.0/31", "10.0.4.1/31"
	l.IPsec = &protocol.STLIPsecLink{ProviderIncarnation: "i1:11111111111111111111111111111111"}
	v.Link = &l
	return v
}
func testSTLTuningNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, kind ...string) {
	t.Helper()
	schemaBefore := fixtureControllerSchema(t, ctx)
	a := newTuningFixture()
	n.registry["stl"] = a
	n.reopen(t, ctx)
	v := plainFixtureResource()
	isProtected := len(kind) > 0
	feature := protocol.ResourceFeatureSTLTuning
	prefix := "tuning-"
	if isProtected {
		v = ipsecFixtureResource(v)
		feature = protocol.ResourceFeatureSTLProtected
		prefix = "protected-"
		if kind[0] == "spoof" {
			v.Link.Backend = protocol.STLModeSpoof
			v.Link.IPsec, v.Link.Native = nil, nil
			v.Link.Local, v.Link.Peer = "10.0.4.1/32", "10.0.4.2/32"
			v.Link.Carrier = &protocol.STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stl-fixture", Spoof: &protocol.STLSpoofConfig{
				Role: "creator", OuterProtocol: "udp", ListenPort: 44001, PeerPort: 44002, LocalPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", PrivateMTU: protocol.STLMTUPolicy{Mode: "auto"},
			}}
			feature, prefix = protocol.ResourceFeatureSTLSpoof, "spoof-"
		} else if kind[0] == "carrier" {
			v.Link.Backend = protocol.STLModeMASQUE
			v.Link.IPsec = nil
			v.Link.Local, v.Link.Peer = "10.0.4.1/32", "10.0.4.2/32"
			publicTLS := false
			v.Link.Carrier = &protocol.STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stl-carrier", MASQUE: &protocol.STLMASQUEConfig{Role: "listen", Transport: "h3", UDPPort: 443, PublicTLS: &publicTLS, TLSServerName: "example.test"}}
			feature, prefix = protocol.ResourceFeatureSTLCarrier, "carrier-"
		}
	}
	enqueue := func(c protocol.Command) protocol.Command {
		t.Helper()
		c.Node, c.Version = n.id, c.WireVersion()
		c.ID = prefix + c.ID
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
	if isProtected {
		// Synthetic native pairing has already installed the local resource.
		if err := a.Ensure(ctx, v); err != nil {
			t.Fatal(err)
		}
		x, r := inspect("pair-read")
		adopt, err := protocol.InstanceActionFromInspection(x, r, "adopt", "adopt")
		if err != nil {
			t.Fatal(err)
		}
		cycle(enqueue(adopt))
	} else {
		cycle(enqueue(cmd("tuning-create", "ensure", v, 0)))
	}
	x, r := inspect("tuning-select")
	request := protocol.STLTuning{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1360}}
	if feature == protocol.ResourceFeatureSTLSpoof {
		request = protocol.STLTuning{TXQueue: &protocol.STLTXQueuePolicy{Managed: true, Packets: 150}}
	}
	tune, err := protocol.STLTuningFromInspection(x, r, "tuning-active", request)
	if err != nil {
		t.Fatal(err)
	}
	// Preview is read-only, but must retain the same exact selection that
	// admission checks. A stale inspection cannot be rebound silently.
	prepared, err := s.PreviewOperation(ctx, tune, tune.Actor)
	if err != nil || prepared.Fingerprint() != tune.Fingerprint() {
		t.Fatal("exact tuning preview changed", err)
	}
	for name, change := range map[string]func(*protocol.Command){
		"writer": func(c *protocol.Command) { c.WriterGeneration = protocol.Digest([]byte("retired-writer")) },
		"epoch":  func(c *protocol.Command) { c.Epoch = "retired-epoch" },
		"fence":  func(c *protocol.Command) { c.Fence++ },
	} {
		stale := tune
		stale.ID += "-stale-" + name
		change(&stale)
		if _, err := s.PreviewOperation(ctx, stale, stale.Actor); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("stale exact tuning preview accepted", name, err)
		}
		if _, err := s.Job(ctx, stale.ID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("preview created native job", name, err)
		}
	}
	tune = enqueue(prepared)
	sibling := enqueue(cmd("tuning-independent", "ensure", n.spec, 0))
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"}, ResourceFeatures: slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == feature })}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent received new tuning", p, err)
	}
	cycle(tune)
	cycle(sibling)
	stale := tune
	stale.ID += "-old-intent"
	if _, err := s.PreviewOperation(ctx, stale, stale.Actor); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("superseded managed specification preview accepted", err)
	}
	if _, err := s.Job(ctx, stale.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("superseded preview created job", err)
	}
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
	prepared, err = s.PreviewOperation(ctx, q, q.Actor)
	if err != nil || prepared.Fingerprint() != q.Fingerprint() {
		t.Fatal("exact stopped tuning preview changed", err)
	}
	q = enqueue(prepared)
	r = cycle(q)
	if r.DesiredLifecycle != protocol.InstanceStopped || a.writes != 2 {
		t.Fatal("paused tuning changed activation", r, a.writes)
	}
	v, err = q.STLTuningTarget()
	if err != nil {
		t.Fatal(err)
	}
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	n.reopen(t, ctx)
	assertSQLiteVersion(t, n.j.db, journalCurrent)
	// A versioned measurement cannot be silently overtaken by an older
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
	assertFixtureControllerSchema(t, ctx, schemaBefore)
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
	if feature == protocol.ResourceFeatureSTLSpoof {
		t.Log("STL_SPOOF_POSTGRES_MTLS_PASS")
	} else if isProtected && kind[0] == "carrier" {
		t.Log("STL_CARRIER_POSTGRES_MTLS_PASS")
	} else if isProtected {
		t.Log("STL_IPSEC_POSTGRES_MTLS_PASS")
	} else {
		t.Log("STL_TUNING_POSTGRES_MTLS_PASS")
	}
}
