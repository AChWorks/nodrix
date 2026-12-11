package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRouteTelemetryCollector(t *testing.T) {
	ctx := context.Background()
	j, linkSpec, bh, _ := typedTelemetryJournal(t, "node-a")
	adapter := &routeEvidenceEngine{routeFixtureEngine: routeFixtureEngine{state: map[string]bool{}}}
	j.adapterRegistry()["route"] = adapter
	r := fixtureBinding("primary", linkSpec.Instance, 100)
	alternate := fixtureBinding("secondary", linkSpec.Instance, 200)
	for _, v := range []protocol.Resource{r, alternate} {
		execute(t, j, cmd(v.Instance, "ensure", v, 0), "remote", "verified")
	}
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	enabled, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{BackhaulRuntime: true, RouteSelection: true, NodeResources: &NodeResourceSelection{}})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{})
	if err != nil {
		t.Fatal(err)
	}
	for _, after := range []string{"", r.Key(), alternate.Key()} {
		got, err := legacy.nextKey(ctx, after)
		if err != nil || got != linkSpec.Key() {
			t.Fatal("legacy source changed", got, err)
		}
	}
	after := ""
	for _, want := range []string{bh.Key(), protocol.TelemetryNodeResource, r.Key(), alternate.Key(), linkSpec.Key(), bh.Key()} {
		got, err := enabled.nextKey(ctx, after)
		if err != nil || got != want {
			t.Fatal("fair traversal", after, want, got, err)
		}
		after = got
	}
	off := false
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &off, RouteSelection: true})
	if err != nil {
		t.Fatal(err)
	}
	anchor := protocol.SourceAnchor("route-poll-anchor")
	j.sourceAnchor.Store(&anchor)
	step := func(after, want string) evidence.ManagedRouteEvidence {
		t.Helper()
		next, _, lost, err := c.step(ctx, after)
		if err != nil || lost || next != want {
			t.Fatal("route step", next, lost, err)
		}
		raw := readTypedSpool(t, ctx, sp, want)
		var out evidence.ManagedRouteEvidence
		if json.Unmarshal(raw, &out) != nil || out.PeerState != "unmeasured" || out.SourceAnchor != anchor || !out.RuntimeOrder.Valid() {
			t.Fatal("route capture", out)
		}
		return out
	}
	raw, _ := json.Marshal(r)
	s := step("", r.Key())
	if s.SpecSHA256 != protocol.Digest(raw) || s.Fence == nil || *s.Fence != 0 || !reflect.DeepEqual(s.Route, r.Route) || s.Reading == nil || s.Reading.Selection.State != "selected" || s.RuntimeOrder.Sequence != 1 || adapter.reads != 1 {
		t.Fatal("exact route", s)
	}
	func() {
		unlock := j.lockResource(alternate.Key(), true)
		defer unlock()
		s = step(r.Key(), alternate.Key())
		if s.Reason != "effect_in_progress" || s.Reading != nil || s.RuntimeOrder.Sequence != 2 || adapter.reads != 1 {
			t.Fatal("contended route", s)
		}
	}()
	adapter.readErr = errors.New("fixture native failure")
	s = step(alternate.Key(), r.Key())
	if s.Reason != "adapter_observation_failed" || s.Failure == nil || s.RuntimeOrder.Sequence != 3 {
		t.Fatal("partial evidence", s)
	}
	afterOut, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, afterOut) || adapter.count != 2 {
		t.Fatal("sampling altered effects", err)
	}
}
