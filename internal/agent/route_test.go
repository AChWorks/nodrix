package agent

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type routeFixtureEngine struct {
	state map[string]bool
	fail  bool
	count int
}

func (a *routeFixtureEngine) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	p := a.state[v.Key()]
	return engine.Observation{Present: p, Exact: true, Owned: p, Detail: "fixture route"}, nil
}
func (a *routeFixtureEngine) Ensure(_ context.Context, v protocol.Resource) error {
	a.count++
	a.state[v.Key()] = true
	if a.fail {
		return errors.New("ambiguous native add")
	}
	return nil
}
func (a *routeFixtureEngine) Remove(_ context.Context, v protocol.Resource) error {
	delete(a.state, v.Key())
	return nil
}
func (a *routeFixtureEngine) Claims(v protocol.Resource) []string {
	return (engine.RouteBinding{}).Claims(v)
}
func fixtureBinding(id, linkID string, metric uint32) protocol.Resource {
	return protocol.Resource{Engine: "route", Instance: id, Route: &protocol.RouteBinding{LinkID: linkID, Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &metric}}
}

func TestRouteJournalClaimsDependenciesAndRecovery(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	r := &routeFixtureEngine{state: map[string]bool{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	registry := engine.Registry{"stl": a, "route": r}
	j, e := Open(ctx, path, "node-a", "epoch-a", registry)
	if e != nil {
		t.Fatal(e)
	}
	l1 := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	l2 := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	execute(t, j, cmd("link-one", "ensure", l1, 0), "remote", "verified")
	execute(t, j, cmd("link-two", "ensure", l2, 0), "remote", "verified")
	p := fixtureBinding("primary", l1.Instance, 20)
	alt := fixtureBinding("alternate", l2.Instance, 100)
	conflict := fixtureBinding("conflict", l2.Instance, 20)
	execute(t, j, cmd("path-one", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("path-repeat", "ensure", p, 0), "remote", "verified")
	if r.count != 1 {
		t.Fatal("exact owned reapply crossed effect boundary")
	}
	execute(t, j, cmd("path-conflict", "ensure", conflict, 0), "remote", "rejected")
	execute(t, j, cmd("path-alt", "ensure", alt, 0), "remote", "verified")
	execute(t, j, cmd("remove-link-one", "remove", l1, 0), "remote", "rejected")
	// Simulate reboot loss of a native route while the exact journal
	// ownership is retained. New explicit ensure repairs; no blind replay.
	j.Close()
	delete(r.state, p.Key())
	j, e = Open(ctx, path, "node-a", "epoch-a", registry)
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	state, e := j.Status(ctx, p.Key())
	if e != nil || !sameSpec(mustJSON(state["spec"]), p) {
		t.Fatal("owned spec not recoverable", state, e)
	}
	execute(t, j, cmd("path-recover", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("path-remove", "remove", p, 0), "remote", "verified")
	execute(t, j, cmd("link-remove", "remove", l1, 0), "remote", "verified")
	if !r.state[alt.Key()] || !a.state[l2.Key()] {
		t.Fatal("alternate dependency modified")
	}
	execute(t, j, cmd("alt-remove", "remove", alt, 0), "remote", "verified")
	execute(t, j, cmd("link-two-remove", "remove", l2, 0), "remote", "verified")
}

func TestAmbiguousNewRouteRequiresExplicitAdoption(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	r := &routeFixtureEngine{state: map[string]bool{}, fail: true}
	j, e := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"stl": a, "route": r})
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	l := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("link", "ensure", l, 0), "remote", "verified")
	v := fixtureBinding("route", l.Instance, 20)
	lost := cmd("ambiguous", "ensure", v, 0)
	execute(t, j, lost, "remote", "uncertain")
	pending, e := j.Status(ctx, v.Key())
	if e != nil || pending["pending_command"].(protocol.Command).Fingerprint() != lost.Fingerprint() {
		t.Fatal("pending spec not recoverable", pending, e)
	}
	execute(t, j, cmd("pending-dependency", "remove", l, 0), "remote", "rejected")
	execute(t, j, cmd("readback", "reconcile", v, 0), "local", "verified")
	execute(t, j, lost, "remote", "rejected")
	s, e := j.Status(ctx, v.Key())
	if e != nil || s["managed"] != false || s["pending"] != "" {
		t.Fatal(s, e)
	}
	execute(t, j, cmd("no-implicit-own", "ensure", v, 0), "remote", "rejected")
	execute(t, j, cmd("no-implicit-remove", "remove", v, 0), "remote", "rejected")
	if !r.state[v.Key()] {
		t.Fatal("unproven route removed")
	}
	execute(t, j, cmd("explicit-adopt", "adopt", v, 0), "remote", "verified")
	execute(t, j, cmd("remove-owned", "remove", v, 0), "remote", "verified")
	if r.count != 1 {
		t.Fatal("adoption replayed native add")
	}
}

func TestTypedRouteDependencyLifecycle(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	r := &routeFixtureEngine{state: map[string]bool{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	registry := engine.Registry{"stl": a, "route": r}
	j, err := Open(ctx, path, "node-a", "epoch-a", registry)
	if err != nil {
		t.Fatal(err)
	}
	l := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("link", "ensure", l, 0), "remote", "verified")
	v := fixtureBinding("typed", l.Instance, 20)
	ref := v.Route.Attachment()
	v.Route.LinkID = ""
	v.Route.AttachmentRef = &ref
	r.fail = true
	operation := cmd("typed-lost", "ensure", v, 0)
	execute(t, j, operation, "remote", "uncertain")
	execute(t, j, cmd("remove-pending-link", "remove", l, 0), "remote", "rejected")
	j.Close()
	j, err = Open(ctx, path, "node-a", "epoch-a", registry)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	state, err := j.Status(ctx, v.Key())
	if err != nil || state["pending_command"].(protocol.Command).Fingerprint() != operation.Fingerprint() {
		t.Fatal("typed pending identity changed", state, err)
	}
	r.fail = false
	execute(t, j, cmd("reconcile-typed", "reconcile", v, 0), "local", "verified")
	execute(t, j, cmd("adopt-typed", "adopt", v, 0), "remote", "verified")
	execute(t, j, cmd("remove-owned-link", "remove", l, 0), "remote", "rejected")
	execute(t, j, cmd("remove-typed", "remove", v, 0), "remote", "verified")
	execute(t, j, cmd("remove-link", "remove", l, 0), "remote", "verified")
	if r.count != 1 {
		t.Fatal("ambiguous effect was replayed", r.count)
	}
}
