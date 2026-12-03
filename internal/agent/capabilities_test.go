package agent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestNodeCapabilitiesDoesNotChangeJournal(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, err := j.Status(ctx, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	report, err := j.ObserveCapabilities(ctx)
	if err != nil || report.Node != "node-a" || report.Epoch != "epoch-a" || len(report.Adapters) != 1 || report.Adapters[0].Adapter != "stl" || report.Adapters[0].Qualification != "unknown" {
		t.Fatalf("report %+v err=%v", report, err)
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || a.count != 1 {
		t.Fatal("observation changed effect receipts", err)
	}
	current, err := j.Status(ctx, v.Key())
	if err != nil || !reflect.DeepEqual(state, current) {
		t.Fatal("observation changed resource state", err)
	}
}

func TestCapabilityCollectorIndependentCadence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, _, bh, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "cap-spool"), 1<<20)
	defer sp.Close()
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, 25*time.Millisecond, TelemetrySources{EngineCapabilities: &EngineCapabilitySelection{Interval: "1h"}, BackhaulRuntime: true})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	c.observeCapabilities = func(ctx context.Context, node, epoch string, reg engine.Registry) (evidence.CapabilityEvidence, error) {
		close(entered)
		<-ctx.Done()
		// Simulated delayed native return after the deadline.
		<-release
		return captureCapabilities(ctx, node, epoch, reg)
	}
	after, _, _, err := c.step(ctx, bh.Key())
	if err != nil || after != protocol.TelemetryCapabilityResource {
		t.Fatal(after, err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Other resource observations proceed while native discovery is pending.
	pending := c.capabilityPending
	deadline := c.capabilityContext.Done()
	for range 6 {
		next, _, _, err := c.step(ctx, after)
		if err != nil || next == protocol.TelemetryCapabilityResource || c.capabilityPending != pending {
			t.Fatal("blocked or duplicated discovery", next, err)
		}
		after = next
	}
	// Make the deadline deterministic and prove the collector does not
	// start a replacement merely because the operation timed out.
	select {
	case <-deadline:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, _, _, err = c.step(ctx, after); err != nil || c.capabilityPending != pending {
		t.Fatal("deadline replaced in-flight discovery", err)
	}
	// Cancel worker without waiting on the native acquisition.
	cancel()
	if _, _, _, err = c.step(ctx, after); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestCapabilityCollectorPublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, _, _, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "cap-spool"), 1<<20)
	defer sp.Close()
	no := false
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, EngineCapabilities: &EngineCapabilitySelection{Interval: "1h"}})
	if err != nil {
		t.Fatal(err)
	}
	anchor := protocol.SourceAnchor("fixture-before")
	j.sourceAnchor.Store(&anchor)
	after, _, _, err := c.step(ctx, "")
	if err != nil || after != protocol.TelemetryCapabilityResource {
		t.Fatal(after, err)
	}
	for c.capabilityPending != nil {
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
		_, _, _, err = c.step(ctx, after)
		if err != nil {
			t.Fatal(err)
		}
	}
	var report evidence.CapabilityEvidence
	if err = json.Unmarshal(readTypedSpool(t, ctx, sp, protocol.TelemetryCapabilityResource), &report); err != nil {
		t.Fatal(err)
	}
	if report.State != "complete" || len(report.Adapters) != 2 || report.SourceAnchor != anchor || !report.RuntimeOrder.Valid() || c.capabilityDue() {
		t.Fatalf("wrong discovery %+v", report)
	}
	c.capabilityNext = time.Time{}
	// A newly selected traversal has a new acquisition ordinal.
	_, _, _, err = c.step(ctx, after)
	if err != nil || c.capabilityOrder.Sequence != 2 {
		t.Fatal("cadence did not resume", err)
	}
}
