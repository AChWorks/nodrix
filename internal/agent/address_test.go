package agent

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type addressFixtureEngine struct{ routeFixtureEngine }
type backhaulAddressFixtureEngine struct{ routeFixtureEngine }

func (a *backhaulAddressFixtureEngine) Claims(v protocol.Resource) []string {
	return (engine.Backhaul{}).Claims(v)
}

func (a *addressFixtureEngine) Claims(v protocol.Resource) []string {
	return (engine.LogicalAddress{}).Claims(v)
}

func TestLogicalAddressOwnershipDependenciesAndRecovery(t *testing.T) {
	ctx := context.Background()
	a := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	l := &fakeEngine{state: map[string]bool{}}
	r := &routeFixtureEngine{state: map[string]bool{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	b := &backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	registry := engine.Registry{"address": a, "stl": l, "route": r, "backhaul": b}
	j, e := Open(ctx, path, "node-a", "epoch-a", registry)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if j != nil {
			j.Close()
		}
	}()
	v := protocol.Resource{Engine: "address", Instance: "logical", Address: &protocol.LogicalAddress{IP: "192.0.2.1"}}
	duplicate := v
	duplicate.Instance = "duplicate"
	dependent := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	conflict := link("22222222222222222222222222222222", "192.0.2.1/32", "192.0.2.2/32")
	conflict.Link.UnderlayLocal, conflict.Link.UnderlayPeer = "192.0.2.11", "192.0.2.12"
	p := fixtureBinding("primary", dependent.Instance, 20)
	a.fail = true
	lost := cmd("address-lost", "ensure", v, 0)
	execute(t, j, lost, "remote", "uncertain")
	execute(t, j, cmd("dependent-pending", "ensure", dependent, 0), "remote", "rejected")
	execute(t, j, cmd("address-reconcile", "reconcile", v, 0), "local", "verified")
	execute(t, j, lost, "remote", "rejected")
	execute(t, j, cmd("address-adopt", "adopt", v, 0), "remote", "verified")
	execute(t, j, cmd("duplicate-address", "ensure", duplicate, 0), "remote", "rejected")
	execute(t, j, cmd("link-collision", "ensure", conflict, 0), "remote", "rejected")
	a.fail = false
	execute(t, j, cmd("link-own", "ensure", dependent, 0), "remote", "verified")
	execute(t, j, cmd("path-own", "ensure", p, 0), "remote", "verified")
	remoteAddress := protocol.Resource{Engine: "address", Instance: "remote-address", Address: &protocol.LogicalAddress{IP: p.Route.Destination}}
	execute(t, j, cmd("route-destination-conflict", "ensure", remoteAddress, 0), "remote", "rejected")
	reverse := fixtureBinding("reverse", dependent.Instance, 100)
	reverse.Route.Source, reverse.Route.Destination = p.Route.Destination, p.Route.Source
	execute(t, j, cmd("local-destination-conflict", "ensure", reverse, 0), "remote", "rejected")
	if res := execute(t, j, cmd("address-dependent", "remove", v, 0), "remote", "rejected"); !strings.Contains(res.Detail, "dependent managed") {
		t.Fatal(res)
	}
	// Simulate volatile state loss. Only fresh authorized ensure at
	// the saved revision may repair it, in dependency order.
	delete(a.state, v.Key())
	delete(r.state, p.Key())
	j.Close()
	j, e = Open(ctx, path, "node-a", "epoch-a", registry)
	if e != nil {
		t.Fatal(e)
	}
	execute(t, j, cmd("recover-address", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("recover-path", "ensure", p, 0), "remote", "verified")
	execute(t, j, cmd("remove-path", "remove", p, 0), "remote", "verified")
	execute(t, j, cmd("underlay-dependent", "remove", v, 0), "remote", "rejected")
	execute(t, j, cmd("remove-link", "remove", dependent, 0), "remote", "verified")
	server := protocol.Resource{Engine: "backhaul", Instance: "server", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "192.0.2.1:9000", Entry: "192.0.2.9:9001", Backend: "192.0.2.2:9002", Credential: "test-ref"}}
	execute(t, j, cmd("server-bind", "ensure", server, 0), "remote", "verified")
	execute(t, j, cmd("server-dependent", "remove", v, 0), "remote", "rejected")
	execute(t, j, cmd("server-remove", "remove", server, 0), "remote", "verified")
	execute(t, j, cmd("remove-address", "remove", v, 0), "remote", "verified")
	// The address slot is now free to allocate through STL; an absent but
	// journal-owned STL allocation still prevents a logical address alias.
	execute(t, j, cmd("link-slot", "ensure", conflict, 0), "remote", "verified")
	delete(l.state, conflict.Key())
	execute(t, j, cmd("address-conflict", "ensure", v, 0), "remote", "rejected")
}

func TestNetworkDependencyLocksPermitSharedReaders(t *testing.T) {
	j := &Journal{locks: map[string]*held{}}
	linkID := "lnk_11111111111111111111111111111111"
	p := fixtureBinding("primary", linkID, 20)
	alt := fixtureBinding("alternate", linkID, 100)
	unlockPrimary := j.lockOperation(p)
	defer unlockPrimary()
	ready := make(chan func(), 1)
	go func() { ready <- j.lockOperation(alt) }()
	var unlockAlt func()
	select {
	case unlockAlt = <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("independent routes serialized on a shared dependency")
	}
	defer unlockAlt()
	j.locksMu.Lock()
	address := j.locks[engine.LocalAddressClaim(p.Route.Source)]
	link := j.locks["stl:"+linkID]
	j.locksMu.Unlock()
	for _, h := range []*held{address, link} {
		if h == nil {
			t.Fatal("dependency not locked")
		}
		if h.mu.TryLock() {
			h.mu.Unlock()
			t.Fatal("writer acquired an active shared dependency")
		}
	}
}
