package agent

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type routeEvidenceEngine struct {
	routeFixtureEngine
	reads   int
	onRead  func()
	readErr error
	reading *engine.NativeRouteEvidence
}

func (r *routeEvidenceEngine) ObserveRouteSelection(_ context.Context, v protocol.Resource) (engine.NativeRouteEvidence, error) {
	r.reads++
	if r.onRead != nil {
		r.onRead()
	}
	if r.reading != nil {
		return *r.reading, r.readErr
	}
	return engine.NativeRouteEvidence{SlotState: "verified", Selection: &engine.RouteSelection{State: "selected", Source: v.Route.Source, Destination: v.Route.Destination}}, r.readErr
}

func TestManagedRouteEvidenceIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l := &fakeEngine{state: map[string]bool{}}
	a := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
	r := &routeEvidenceEngine{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"stl": l, "address": a, "route": r})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	link := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	v := fixtureBinding("path", link.Instance, 100)
	observeSkip := func(v protocol.Resource, want string) {
		t.Helper()
		reads := r.reads
		got, err := j.ObserveManagedRoute(ctx, v)
		if err != nil || got.Reason != want || got.Reading != nil || got.PeerState != "unmeasured" || r.reads != reads {
			t.Fatalf("skipped observation %+v err=%v", got, err)
		}
	}
	observeSkip(v, "not_managed")
	// Route may legitimately use externally provisioned dependencies.
	execute(t, j, cmd("route-create", "ensure", v, 0), "remote", "verified")
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, err := j.Status(ctx, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	claimKey := r.Claims(v)[0]
	var claimOwner string
	if err := j.db.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claimKey).Scan(&claimOwner); err != nil || claimOwner != v.Key() {
		t.Fatal("missing original claim", claimOwner, err)
	}
	r.onRead = func() {
		// Existing operation keys must be read-locked across native I/O;
		// no SQLite transaction must be held across that observation.
		for key := range operationLockRequests(v) {
			j.locksMu.Lock()
			h := j.locks[key]
			j.locksMu.Unlock()
			if h == nil {
				t.Fatal("missing dependency lock", key)
			}
			if h.mu.TryLock() {
				h.mu.Unlock()
				t.Fatal("dependency not held", key)
			}
		}
		if _, err := j.Status(ctx, v.Key()); err != nil {
			t.Fatal("journal blocked in readback", err)
		}
	}
	got, err := j.ObserveManagedRoute(ctx, v)
	if err != nil || got.Reading == nil || got.Reading.Selection.State != "selected" || got.PeerState != "unmeasured" || got.Node != "node-a" || got.Epoch != "epoch-a" || got.Resource != v.Key() || got.Fence == nil || *got.Fence != 0 || !reflect.DeepEqual(got.Route, v.Route) || got.ObservedAt.Before(got.StartedAt) {
		t.Fatalf("evidence %+v err=%v", got, err)
	}
	r.reading = &engine.NativeRouteEvidence{SlotState: "unknown", SlotDetail: "unverified metric"}
	got, err = j.ObserveManagedRoute(ctx, v)
	if err != nil || got.Reason != "" || got.Reading == nil || got.Reading.SlotState != "unknown" || got.Reading.Selection != nil || got.PeerState != "unmeasured" || got.Fence == nil || *got.Fence != 0 {
		t.Fatal("unverified slot evidence lost", got, err)
	}
	r.reading = nil
	r.onRead = nil
	stale := fixtureBinding("path", link.Instance, 20)
	observeSkip(stale, "stale_route_intent")
	for key := range operationLockRequests(v) {
		func() {
			unlock := j.lockResource(key, true)
			defer unlock()
			observeSkip(v, "effect_in_progress")
		}()
	}
	j.locksMu.Lock()
	if len(j.locks) != 0 {
		t.Fatal("partial acquisition leaked locks")
	}
	j.locksMu.Unlock()
	r.readErr = errors.New("lookup unavailable")
	got, err = j.ObserveManagedRoute(ctx, v)
	if err == nil || got.Reading == nil || got.Reason != "adapter_observation_failed" || got.PeerState != "unmeasured" {
		t.Fatal("partial error evidence lost", got, err)
	}
	r.readErr = nil
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || r.count != 1 {
		t.Fatal("observation changed receipts or effects", err)
	}
	current, err := j.Status(ctx, v.Key())
	if err != nil || !reflect.DeepEqual(state, current) {
		t.Fatal("observation changed route state", err)
	}
	if err := j.db.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claimKey).Scan(&claimOwner); err != nil || claimOwner != v.Key() || !r.state[v.Key()] {
		t.Fatal("observation changed claim or native effect state", claimOwner, err)
	}
	// Test actual uncertain dependency state produced by the Journal.
	l.fail = true
	execute(t, j, cmd("link-lost", "ensure", link, 0), "remote", "uncertain")
	observeSkip(v, "pending_dependency")
	execute(t, j, cmd("link-reconcile", "reconcile", link, 0), "local", "verified")
	address := protocol.Resource{Engine: "address", Instance: "source", Address: &protocol.LogicalAddress{IP: v.Route.Source}}
	a.fail = true
	execute(t, j, cmd("source-lost", "ensure", address, 0), "remote", "uncertain")
	observeSkip(v, "pending_dependency")
	execute(t, j, cmd("source-reconcile", "reconcile", address, 0), "local", "verified")
	r.fail = true
	other := fixtureBinding("pending-route", link.Instance, 200)
	execute(t, j, cmd("route-lost", "ensure", other, 0), "remote", "uncertain")
	observeSkip(other, "pending_effect")
}

func TestRouteEvidenceWithoutObserver(t *testing.T) {
	ctx := context.Background()
	r := &routeFixtureEngine{state: map[string]bool{}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{"route": r})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := fixtureBinding("path", "lnk_11111111111111111111111111111111", 0)
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	got, err := j.ObserveManagedRoute(ctx, v)
	if err != nil || got.Reading != nil || got.Reason != "route_selection_unavailable" {
		t.Fatal(got, err)
	}
}
