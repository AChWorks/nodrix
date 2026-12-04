package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestExtendedProbeCompatibilityRetainsExactAttempt(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dependency := protocol.ProbeDependency{Node: "node-a", Epoch: "epoch-a", Resource: "route:fixture", SpecSHA256: protocol.Digest([]byte("fixture"))}
	for _, additional := range []bool{true, false} {
		name := "singular_route"
		if additional {
			name = "additional_dependency"
		}
		t.Run(name, func(t *testing.T) {
			spec := probeSpec("tcp", listener.Addr())
			if additional {
				spec.Dependencies = []protocol.ProbeDependency{dependency}
			} else {
				spec.Dependency = &dependency
			}
			sample := measure(t, spec, time.Second)
			requireProbeOutcome(t, sample, "success")
			compatible := fixtureObservation()
			a, _ := json.Marshal(sample)
			b, _ := json.Marshal(compatible)
			// Existing buffer budget can evict a queue record, but the single
			// already prepared snapshot is independent of that lossy queue.
			budget := int64(max(len(a), len(b)))
			path := filepath.Join(t.TempDir(), "spool")
			sp := openSpool(t, path, budget)
			defer func() { sp.Close() }()
			if _, lost, err := sp.Append(ctx, sample); err != nil || lost {
				t.Fatal(lost, err)
			}
			initial, err := sp.publication(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var accept atomic.Bool
			var mu sync.Mutex
			var seen []protocol.TelemetryPublication
			syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p protocol.TelemetryPublication
				if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
					http.Error(w, "bad publication", 400)
					return
				}
				mu.Lock()
				seen = append(seen, p)
				mu.Unlock()
				if !accept.Load() {
					http.Error(w, "not admitted", 422)
					return
				}
				json.NewEncoder(w).Encode(p.TelemetryPosition)
			}))
			old := &telemetryPeerCapabilities{kinds: protocol.TelemetryKinds()}
			syncer.telemetryCapabilities.Store(old)
			// An advertisement is not a gate, and is not proof of admission.
			if _, retain := diagnoseTelemetryRejection(initial, &telemetryPeerCapabilities{kinds: protocol.TelemetryKinds(), features: protocol.TelemetryFeatures()}, httpStatus(422)); retain {
				t.Fatal("advertised shape falsely classified as unsupported")
			}
			if _, retain := diagnoseTelemetryRejection(initial, old, httpStatus(503)); retain {
				t.Fatal("transport failure falsely classified as unsupported")
			}
			var prev protocol.TelemetryPosition
			reject := func() {
				got, err := syncer.publishTelemetry(ctx, sp, prev)
				if got != prev || !errors.Is(err, httpStatus(422)) || !strings.Contains(err.Error(), "advertised probe=true, did not advertise probe_dependencies") || !strings.Contains(err.Error(), initial.PayloadSHA256) {
					t.Fatal("missing precise compatibility diagnosis", got, err)
				}
				p, conflict, exists, err := readDelivery(ctx, sp.db)
				if err != nil || conflict || !exists || !reflect.DeepEqual(p, initial) {
					t.Fatal("rejected exact attempt not retained", p, err)
				}
			}
			reject()
			if stats, lost, err := sp.Append(ctx, compatible); err != nil || !lost || stats.Dropped != 1 || stats.LastSequence != 2 {
				t.Fatal("fixture capacity eviction/accounting", stats, lost, err)
			}
			sp.Close()
			sp = openSpool(t, path, budget)
			reject()
			// Missing advertisement alone cannot prevent a compatible peer's
			// exact successful ACK. No manual unblock or stream rewrite.
			accept.Store(true)
			ack, err := syncer.publishTelemetry(ctx, sp, prev)
			if err != nil || ack != initial.TelemetryPosition {
				t.Fatal("exact recovered ACK", ack, err)
			}
			second, err := syncer.publishTelemetry(ctx, sp, ack)
			if err != nil || second.Sequence != 2 || second.Dropped != 1 || second.Stream != ack.Stream || second.PayloadSHA256 != protocol.Digest(b) {
				t.Fatal("compatible successor", second, err)
			}
			stats, err := sp.Stats(ctx)
			if err != nil || stats.QueuedBytes != 0 || stats.Dropped != 1 {
				t.Fatal("accounting changed", stats, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 4 {
				t.Fatal("unexpected attempts", len(seen))
			}
			for _, p := range seen[:3] {
				if !reflect.DeepEqual(p, initial) {
					t.Fatal("retry rewrote exact publication", p)
				}
			}
		})
	}
	// The original singular STL/Backhaul contract and an empty additional
	// array do not need the new dependency capability.
	spec := probeSpec("tcp", listener.Addr())
	if spec.UsesExtendedDependencies() {
		t.Fatal("legacy shape misclassified")
	}
	dependency.Resource = "backhaul:fixture"
	spec.Dependency = &dependency
	spec.Dependencies = []protocol.ProbeDependency{}
	if spec.UsesExtendedDependencies() {
		t.Fatal("legacy singular dependency misclassified")
	}
}

func TestTypedRouteTelemetryRetainsExactAttempt(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := fixtureBinding("typed", "lnk_11111111111111111111111111111111", 20)
	ref := v.Route.Attachment()
	v.Route.LinkID = ""
	v.Route.AttachmentRef = &ref
	start := time.Now().UTC()
	raw, _ := json.Marshal(v)
	sample := evidence.ManagedRouteEvidence{Node: "node-a", Epoch: "epoch-a", Resource: v.Key(), Route: v.Route, SpecSHA256: protocol.Digest(raw), StartedAt: start, ObservedAt: start, PeerState: "unmeasured"}
	legacy := fixtureObservation()
	a, _ := json.Marshal(sample)
	b, _ := json.Marshal(legacy)
	path := filepath.Join(t.TempDir(), "spool")
	budget := int64(max(len(a), len(b)))
	sp := openSpool(t, path, budget)
	defer func() { sp.Close() }()
	if _, lost, e := sp.Append(ctx, sample); e != nil || lost {
		t.Fatal(lost, e)
	}
	initial, err := sp.publication(ctx)
	if err != nil || !initial.TypedRouteAttachment || initial.Validate() != nil {
		t.Fatal(initial, err)
	}
	var calls atomic.Int32
	var compatible atomic.Bool
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if !compatible.Load() {
			// The old endpoint's strict decoder does not know the marker.
			var old struct {
				protocol.TelemetryPosition
				Observation json.RawMessage `json:"observation,omitempty"`
			}
			d := json.NewDecoder(r.Body)
			d.DisallowUnknownFields()
			if d.Decode(&old) == nil {
				t.Error("old decoder accepted typed publication")
			}
			http.Error(w, "legacy peer", 400)
			return
		}
		var p protocol.TelemetryPublication
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
			http.Error(w, "bad publication", 400)
			return
		}
		if p.Sequence == 1 && !reflect.DeepEqual(p, initial) {
			t.Error("publication changed during retry")
		}
		json.NewEncoder(w).Encode(p.TelemetryPosition)
	}))
	syncer.telemetryCapabilities.Store(&telemetryPeerCapabilities{kinds: protocol.TelemetryKinds()})
	var prev protocol.TelemetryPosition
	if got, e := syncer.publishTelemetry(ctx, sp, prev); e == nil || got != prev || calls.Load() != 0 {
		t.Fatal("unsupported publication sent", got, e)
	}
	// Version changes after the last authenticated capability poll.
	syncer.telemetryCapabilities.Store(&telemetryPeerCapabilities{kinds: protocol.TelemetryKinds(), features: protocol.TelemetryFeatures()})
	if got, e := syncer.publishTelemetry(ctx, sp, prev); !errors.Is(e, httpStatus(400)) || got != prev || calls.Load() != 1 {
		t.Fatal("stale advertisement not handled", got, e)
	}
	if _, lost, e := sp.Append(ctx, legacy); e != nil || !lost {
		t.Fatal("fixture did not evict queue head", lost, e)
	}
	sp.Close()
	sp = openSpool(t, path, budget)
	p, conflict, exists, err := readDelivery(ctx, sp.db)
	if err != nil || conflict || !exists || !reflect.DeepEqual(p, initial) {
		t.Fatal("exact attempt not preserved", p, err)
	}
	compatible.Store(true)
	ack, err := syncer.publishTelemetry(ctx, sp, prev)
	if err != nil || ack != initial.TelemetryPosition {
		t.Fatal("typed retry failed", ack, err)
	}
	next, err := syncer.publishTelemetry(ctx, sp, ack)
	if err != nil || next.Sequence != 2 || next.Dropped != 1 || next.PayloadSHA256 != protocol.Digest(b) {
		t.Fatal("legacy sibling did not resume", next, err)
	}
}
