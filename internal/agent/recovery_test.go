package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type recoveryFixture struct {
	routeFixtureEngine
	addresses *addressFixtureEngine
	order     *[]string
	noEffect  bool
}

func (f *recoveryFixture) Ensure(ctx context.Context, v protocol.Resource) error {
	if f.noEffect {
		return engine.NoEffect(errors.New("required link is not available"))
	}
	if v.Route != nil && !f.addresses.state["address:source"] {
		return engine.NoEffect(errors.New("logical source not available"))
	}
	*f.order = append(*f.order, v.Key())
	return f.routeFixtureEngine.Ensure(ctx, v)
}

func (f *recoveryFixture) Remove(ctx context.Context, v protocol.Resource) error {
	if f.fail {
		return errors.New("unknown removal outcome")
	}
	return f.routeFixtureEngine.Remove(ctx, v)
}

func TestBootRecoveryRestoresOnlyVerifiedNetworkState(t *testing.T) {
	ctx := context.Background()
	a := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	var order []string
	r := &recoveryFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}, addresses: a, order: &order}
	linkID := "lnk_11111111111111111111111111111111"
	reg := engine.Registry{"address": a, "route": r}
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", reg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if j != nil {
			j.Close()
		}
	}()
	source := protocol.Resource{Engine: "address", Instance: "source", Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}
	primary := fixtureBinding("primary", linkID, 20)
	alt := fixtureBinding("alternate", linkID, 100)
	pending := fixtureBinding("pending", linkID, 200)
	retired := fixtureBinding("retired", linkID, 300)
	// The source is centrally owned; the primary is locally owned.
	execute(t, j, cmd("source", "ensure", source, 0), "remote", "verified")
	execute(t, j, cmd("take-primary", "takeover", primary, 0), "local", "verified")
	execute(t, j, cmd("primary", "ensure", primary, 1), "local", "verified")
	execute(t, j, cmd("alternate", "ensure", alt, 0), "remote", "verified")
	execute(t, j, cmd("pending", "ensure", pending, 0), "remote", "verified")
	execute(t, j, cmd("retired", "ensure", retired, 0), "remote", "verified")
	execute(t, j, cmd("retire", "remove", retired, 0), "remote", "verified")
	r.fail = true
	execute(t, j, cmd("unknown-removal", "remove", pending, 0), "remote", "uncertain")
	r.fail = false
	// Simulate volatile kernel state loss.
	for k := range a.state {
		delete(a.state, k)
	}
	for k := range r.state {
		delete(r.state, k)
	}
	j.Close()
	j = nil
	j, err = Open(ctx, path, "node-a", "epoch-a", reg)
	if err != nil {
		t.Fatal(err)
	}
	// Normal API admission cannot select the internal boot authority,
	// even if the caller supplies the internal actor string.
	forged := cmd("forged-boot", "ensure", source, 0)
	forged.Actor = bootRecoveryActor
	execute(t, j, forged, "local", "rejected")
	var reports []protocol.Receipt
	order = nil
	err = j.RestoreNetwork(ctx, time.Second, func(v protocol.Receipt) { reports = append(reports, v) })
	if err == nil || !strings.Contains(err.Error(), "unresolved prior effect") {
		t.Fatal("pending failure not reported", err)
	}
	if !a.state[source.Key()] || !r.state[primary.Key()] || !r.state[alt.Key()] ||
		r.state[pending.Key()] || r.state[retired.Key()] {
		t.Fatal(a.state, r.state)
	}
	if len(reports) != 4 || reports[0].Resource != source.Key() || reports[0].State != "verified" {
		t.Fatal(reports)
	}
	if len(order) != 2 {
		t.Fatal(order)
	}
	for _, p := range reports {
		if p.Actor != bootRecoveryActor {
			t.Fatal(p)
		}
		if p.Resource == primary.Key() && (!p.LocalAuthority || p.CurrentFence != 1) {
			t.Fatal(p)
		}
		if p.Resource == source.Key() && (p.LocalAuthority || p.CurrentFence != 0) {
			t.Fatal(p)
		}
	}
	status, e := j.Status(ctx, pending.Key())
	if e != nil || status["pending"] != "unknown-removal" {
		t.Fatal(status, e)
	}
	out, e := j.Outbox(ctx)
	if e != nil {
		t.Fatal(e)
	}
	var recovered int
	for _, v := range out {
		if v.Command.Actor == bootRecoveryActor && v.Command.ID != forged.ID {
			if v.Source != "local" || v.Receipt.ValidateFor(v.Command, v.Source) != nil {
				t.Fatal(v)
			}
			recovered++
		}
	}
	if recovered != 4 {
		t.Fatal(recovered)
	}
	// Once the missing dependency is known to have caused no effect,
	// the normal path can retry without reconciliation.
	delete(r.state, alt.Key())
	r.noEffect = true
	execute(t, j, cmd("link-unavailable", "ensure", alt, 0), "remote", "rejected")
	status, e = j.Status(ctx, alt.Key())
	if e != nil || status["pending"] != "" || status["managed"] != true {
		t.Fatal(status, e)
	}
	r.noEffect = false
	execute(t, j, cmd("link-returned", "ensure", alt, 0), "remote", "verified")
}

func TestNoEffectReleasesOnlyNewClaim(t *testing.T) {
	ctx := context.Background()
	a := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	var order []string
	r := &recoveryFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}, addresses: a, order: &order, noEffect: true}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"route": r})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := fixtureBinding("first", "lnk_11111111111111111111111111111111", 20)
	alt := v
	alt.Instance = "second"
	execute(t, j, cmd("no-mutation", "ensure", v, 0), "remote", "rejected")
	state, e := j.Status(ctx, v.Key())
	if e != nil || state["pending"] != "" || state["managed"] != false {
		t.Fatal(state, e)
	}
	a.state["address:source"] = true
	r.noEffect = false
	execute(t, j, cmd("reuse-claim", "ensure", alt, 0), "remote", "verified")
	// Boot restoration requires the persisted claim, not just the spec.
	if _, e = j.db.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", alt.Key()); e != nil {
		t.Fatal(e)
	}
	delete(r.state, alt.Key())
	err = j.RestoreNetwork(ctx, time.Second, nil)
	if err == nil || !strings.Contains(err.Error(), "claim missing") || r.state[alt.Key()] {
		t.Fatal(err, r.state)
	}
}
