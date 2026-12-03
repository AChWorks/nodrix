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
