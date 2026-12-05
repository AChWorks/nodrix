package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Match the real STL claim seam: native GRE/IPIP own their address
// reservations outside NODRIX's claims table.
type stlAddressFixture struct{ *evidenceEngine }

func (a stlAddressFixture) Claims(v protocol.Resource) []string { return (engine.STL{}).Claims(v) }

func TestSharedNativeAddressDependencyLifecycle(t *testing.T) {
	ctx := context.Background()
	stl := stlAddressFixture{&evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}}
	backhaul := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	route := &routeFixtureEngine{state: map[string]bool{}}
	addr := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	registry := engine.Registry{"stl": stl, "backhaul": backhaul, "route": route, "address": addr}
	path := filepath.Join(t.TempDir(), "journal.db")
	reopen := func() *Journal {
		t.Helper()
		j, e := Open(ctx, path, "node-a", "epoch-a", registry)
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	j := reopen()
	defer func() { j.Close() }()
	provider := link("11111111111111111111111111111111", "10.8.1.1/30", "10.8.1.2/30")
	child := link("22222222222222222222222222222222", "10.8.2.1/30", "10.8.2.2/30")
	child.Link.UnderlayLocal, child.Link.UnderlayPeer = "10.8.1.1", "10.8.1.2"
	independent := link("33333333333333333333333333333333", "10.8.3.1/30", "10.8.3.2/30")
	server := protocol.Resource{Engine: "backhaul", Instance: "shared-a", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "10.8.1.1:9000", Entry: "10.8.1.1:9001", Backend: "192.0.2.2:9002", Credential: "fixture"}}
	sibling := server
	sibling.Instance = "shared-b"
	cfg := *server.Backhaul
	cfg.Tunnel, cfg.Entry = "10.8.1.1:9010", "10.8.1.1:9011"
	sibling.Backhaul = &cfg
	pathRoute := fixtureBinding("shared-source", independent.Instance, 20)
	pathRoute.Route.Source, pathRoute.Route.Destination = "10.8.1.1", "10.8.9.2"
	destRoute := fixtureBinding("allocated-destination", independent.Instance, 30)
	destRoute.Route.Destination = "10.8.1.1"
	requireReject := func(id string, v protocol.Resource, action, reason string) {
		t.Helper()
		r := execute(t, j, cmd(id, action, v, 0), "remote", "rejected")
		if !strings.Contains(r.Detail, reason) {
			t.Fatal(r)
		}
	}
	// First add loses its response. No LocalAddressClaim exists.
	stl.fail = true
	lost := cmd("provider-lost", "ensure", provider, 0)
	execute(t, j, lost, "remote", "uncertain")
	stl.fail = false
	j.Close()
	j = reopen()
	requireReject("child-pending", child, "ensure", "local address dependency has unresolved effect")
	requireReject("server-pending", server, "ensure", "local address dependency has unresolved effect")
	requireReject("route-source-pending", pathRoute, "ensure", "local address dependency has unresolved effect")
	requireReject("route-dest-pending", destRoute, "ensure", "route destination is a managed or unresolved local address")
	if stl.count != 1 || backhaul.count != 0 || route.count != 0 {
		t.Fatal("dependent effect attempted")
	}
	execute(t, j, cmd("independent", "ensure", independent, 0), "remote", "verified")
	execute(t, j, cmd("provider-reconcile", "reconcile", provider, 0), "local", "verified")
	execute(t, j, lost, "remote", "verified")
	execute(t, j, cmd("child-ensure", "ensure", child, 0), "remote", "verified")
	execute(t, j, cmd("server-ensure", "ensure", server, 0), "remote", "verified")
	execute(t, j, cmd("sibling-ensure", "ensure", sibling, 0), "remote", "verified")
	execute(t, j, cmd("route-ensure", "ensure", pathRoute, 0), "remote", "verified")
	requireReject("route-dest-owned", destRoute, "ensure", "route destination is a managed or unresolved local address")
	requireReject("provider-dependent", provider, "remove", "dependent managed or unresolved")
	// A previously managed provider can also have an unresolved repair.
	delete(stl.state, provider.Key())
	stl.fail = true
	execute(t, j, cmd("provider-repair-lost", "ensure", provider, 0), "remote", "uncertain")
	stl.fail = false
	if o, e := j.ObserveManagedLink(ctx, child.Key()); e != nil || o.Reason != "pending_dependency" || o.Reading != nil {
		t.Fatal("pending underlay sampled", o, e)
	}
	requireReject("server-pending-repair", server, "ensure", "local address dependency has unresolved effect")
	execute(t, j, cmd("provider-repair-reconcile", "reconcile", provider, 0), "local", "verified")
	if o, e := j.ObserveManagedLink(ctx, child.Key()); e != nil || o.LocalState != "verified" || o.Reading == nil {
		t.Fatal("child did not recover", o, e)
	}
	// Shared clients are independent. Removing one does not free the
	// provider, and no cascading host operation is attempted.
	execute(t, j, cmd("child-remove", "remove", child, 0), "remote", "verified")
	execute(t, j, cmd("route-remove", "remove", pathRoute, 0), "remote", "verified")
	execute(t, j, cmd("server-remove", "remove", server, 0), "remote", "verified")
	requireReject("provider-sibling-dependent", provider, "remove", "backhaul:shared-b")
	execute(t, j, cmd("sibling-remove", "remove", sibling, 0), "remote", "verified")
	execute(t, j, cmd("provider-remove", "remove", provider, 0), "remote", "verified")
	if !stl.state[independent.Key()] {
		t.Fatal("unrelated provider removed")
	}
	execute(t, j, cmd("route-dest-now-available", "ensure", destRoute, 0), "remote", "verified")
	requireReject("provider-route-dest-conflict", provider, "ensure", "conflicts with managed or unresolved route destination")
}

func TestSharedAddressCyclesAndDistinctAllocators(t *testing.T) {
	stl := stlAddressFixture{&evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), stl)
	defer j.Close()
	a := link("11111111111111111111111111111111", "10.8.1.1/30", "10.8.1.2/30")
	a.Link.UnderlayLocal = "10.8.2.1"
	b := link("22222222222222222222222222222222", "10.8.2.1/30", "10.8.2.2/30")
	b.Link.UnderlayLocal = "10.8.3.1"
	c := link("33333333333333333333333333333333", "10.8.3.1/30", "10.8.3.2/30")
	c.Link.UnderlayLocal = "10.8.1.1"
	// A and B use currently external addresses. C would close a cycle.
	execute(t, j, cmd("a", "ensure", a, 0), "remote", "verified")
	execute(t, j, cmd("b", "ensure", b, 0), "remote", "verified")
	if r := execute(t, j, cmd("cycle", "ensure", c, 0), "remote", "rejected"); !strings.Contains(r.Detail, "cycle") {
		t.Fatal(r)
	}
	collision := link("44444444444444444444444444444444", "10.8.1.1/32", "10.8.1.5/32")
	if r := execute(t, j, cmd("same-address", "ensure", collision, 0), "remote", "rejected"); !strings.Contains(r.Detail, "allocation already") {
		t.Fatal(r)
	}
	self := link("55555555555555555555555555555555", "10.8.5.1/30", "10.8.5.2/30")
	self.Link.UnderlayLocal = "10.8.5.1"
	if r := execute(t, j, cmd("self", "ensure", self, 0), "remote", "rejected"); !strings.Contains(r.Detail, "cycle") {
		t.Fatal(r)
	}
	c.Link.UnderlayLocal = "192.0.2.1"
	execute(t, j, cmd("noncyclic", "ensure", c, 0), "remote", "verified")
	if stl.count != 3 {
		t.Fatal("unexpected mutation count", stl.count)
	}
}

func TestRoutePreparationBindsNativeSourceAllocation(t *testing.T) {
	ctx := context.Background()
	stl := stlAddressFixture{&evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}}
	routes := &routeTransitionFixture{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	j, e := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"stl": stl, "route": routes})
	if e != nil {
		t.Fatal(e)
	}
	defer j.Close()
	p := fixtureBinding("primary", "lnk_11111111111111111111111111111111", 20)
	g := fixtureBinding("guard", "lnk_22222222222222222222222222222222", 100)
	p.Route.Source, g.Route.Source = "10.8.7.1", "10.8.7.1"
	provider := link("33333333333333333333333333333333", "10.8.7.1/30", "10.8.7.2/30")
	execute(t, j, cmd("source-provider", "ensure", provider, 0), "remote", "verified")
	execute(t, j, cmd("primary-create", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("guard-create", "ensure", g, 0), "remote", "verified")
	prep := fixtureRouteTransition("prepare", "withdraw", p, g)
	r := execute(t, j, prep, "remote", "verified")
	// A local authority handover changes the source-provider incarnation
	// without altering either attachment or the two route revisions.
	execute(t, j, cmd("take-source", "takeover", provider, 0), "local", "verified")
	if s := execute(t, j, switchFromPreparation("stale-switch", prep, r), "remote", "rejected"); !strings.Contains(s.Detail, "revision changed") {
		t.Fatal(s)
	}
	if routes.removes != 0 || !routes.state[p.Key()] {
		t.Fatal("stale route switch attempted")
	}
}

// Query-only microbenchmark over synthetic managed link intents and one
// unresolved effect. It does not measure native IO or installed capacity.
func BenchmarkPendingSharedAddressLookup(b *testing.B) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(b.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		b.Fatal(err)
	}
	defer j.Close()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	for i := 0; i < 1000; i++ {
		v := link(fmt.Sprintf("%032x", i+1), fmt.Sprintf("10.8.%d.%d/32", i/250, i%250+1), fmt.Sprintf("10.9.%d.%d/32", i/250, i%250+1))
		raw, err := json.Marshal(v)
		if err != nil {
			b.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO resources(key,managed,spec) VALUES(?,1,?)", v.Key(), raw); err != nil {
			b.Fatal(err)
		}
		if i == 0 {
			c := cmd("fixture-pending", "ensure", v, 0)
			if err = insertOperation(ctx, tx, c, "remote", "pending"); err != nil {
				b.Fatal(err)
			}
			if _, err = tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", operationKey("remote", c.ID), v.Key()); err != nil {
				b.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, ip string
		want     bool
	}{
		{"external", "192.0.2.1", false},
		{"managed", "10.8.2.23", false},
		{"pending", "10.8.0.1", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got, e := pendingAddressDependency(ctx, tx, tc.ip)
				if e != nil || got != tc.want {
					b.Fatal(got, e)
				}
			}
		})
	}
}
