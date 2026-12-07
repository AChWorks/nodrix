package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

func typedTelemetryJournal(t *testing.T, node string) (*Journal, protocol.Resource, protocol.Resource, *backhaulRuntimeFixtureEngine) {
	t.Helper()
	ctx := context.Background()
	stl := &counterTestEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}, scripts: map[string][]func(context.Context, protocol.Resource) (engine.Observation, error){}}
	backhaul := &backhaulRuntimeFixtureEngine{
		backhaulAddressFixtureEngine: backhaulAddressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}},
		reading: engine.BackhaulRuntimeReading{Role: "server", ConfigurationState: "verified", ProcessState: "verified", UnitActiveState: "active",
			Listeners: &engine.BackhaulListenerEvidence{Complete: true, Control: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, EntryTCP: engine.ListenerEvidence{State: "absent"}}},
	}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), node, "epoch-a", engine.Registry{"stl": stl, "backhaul": backhaul})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(j.Close)
	linkSpec := link("77777777777777777777777777777777", "10.0.0.1/30", "10.0.0.2/30")
	bh := protocol.Resource{Engine: "backhaul", Instance: "monitoring", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "192.0.2.10:19000", Entry: "192.0.2.10:19001", Backend: "localhost:19002", Credential: "private-fixture-reference"}}
	for i, spec := range []protocol.Resource{linkSpec, bh} {
		c := cmd([]string{"typed-link", "typed-backhaul"}[i], "ensure", spec, 0)
		c.Node = node
		execute(t, j, c, "remote", "verified")
	}
	return j, linkSpec, bh, backhaul
}

func readTypedSpool(t *testing.T, ctx context.Context, sp *TelemetrySpool, want string) []byte {
	t.Helper()
	r, ok, err := sp.Peek(ctx)
	var id evidence.TelemetryIdentity
	if err != nil || !ok || json.Unmarshal(r.Payload, &id) != nil || id.Resource != want || id.ValidatePayload(r.Payload) != nil {
		t.Fatalf("typed record scope=%+v want=%s ok=%v err=%v", id, want, ok, err)
	}
	if err = sp.Ack(ctx, r.Stream, r.Sequence); err != nil {
		t.Fatal(err)
	}
	return r.Payload
}

func TestTypedTelemetryCollectorSharedSpool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, linkSpec, bh, backhaul := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	paths := []string{"/selected", "/second"}
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, 200*time.Millisecond, TelemetrySources{BackhaulRuntime: true, NodeResources: &NodeResourceSelection{FilesystemPaths: paths}})
	if err != nil {
		t.Fatal(err)
	}
	// The goroutine receives immutable operator-selected paths. Simulate a
	// kernel call that ignores cancellation until it actually returns.
	paths[0] = "/mutated-after-constructor"
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var calls atomic.Int32
	c.observeNode = func(ctx context.Context, node, epoch string, paths []string) (evidence.NodeResourceEvidence, error) {
		calls.Add(1)
		s := fixtureNodeSource()
		stat := s.statfs
		s.statfs = func(p string, v *unix.Statfs_t) error {
			if p != "/selected" {
				return errors.New("unexpected filesystem read")
			}
			close(entered)
			<-release
			return stat(p, v)
		}
		return observeNodeResources(ctx, node, epoch, paths, s)
	}
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	step := func(after, want string) TelemetryStats {
		t.Helper()
		next, stats, lost, err := c.step(ctx, after)
		if err != nil || lost || next != want {
			t.Fatalf("step %q -> %q want %q err=%v", after, next, want, err)
		}
		return stats
	}
	// Default behavior remains STL only; explicit source selection enables
	// the new sources without automatically reading other adapters.
	legacy, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{})
	if err != nil {
		t.Fatal(err)
	}
	if key, err := legacy.nextKey(ctx, ""); err != nil || key != linkSpec.Key() {
		t.Fatal("legacy scope changed", key, err)
	}
	no := false
	onlyNode, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, NodeResources: &NodeResourceSelection{}})
	if err != nil {
		t.Fatal(err)
	}
	if key, err := onlyNode.nextKey(ctx, ""); err != nil || key != protocol.TelemetryNodeResource {
		t.Fatal("node-only scope", key, err)
	}
	oldAnchor, newAnchor := protocol.SourceAnchor("old-poll-fixture"), protocol.SourceAnchor("new-poll-fixture")
	j.sourceAnchor.Store(&oldAnchor)
	step("", bh.Key())
	raw := readTypedSpool(t, ctx, sp, bh.Key())
	var local evidence.ManagedBackhaulEvidence
	if json.Unmarshal(raw, &local) != nil || local.Reading == nil || local.Reading.Listeners == nil ||
		local.Reading.Listeners.EntryTCP.State != "absent" || !local.RuntimeOrder.Valid() || local.RuntimeOrder.Sequence != 1 || local.SourceAnchor != oldAnchor || local.PeerState != "unmeasured" || local.ServiceState != "unmeasured" ||
		strings.Contains(string(raw), bh.Backhaul.Credential) || backhaul.reads != 1 {
		t.Fatal("managed Backhaul observation changed")
	}
	managedSeries := local.RuntimeOrder.Series
	// A new node acquisition consumes no spool sequence until its actual result.
	// Its native sequence is allocated before I/O, independently of publication.
	if stats := step(bh.Key(), protocol.TelemetryNodeResource); stats.Stream != "" || c.nodeSequence != 1 || c.nodeSeries == "" {
		t.Fatal("launch allocated a fake sample")
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("node statfs not entered")
	}
	// A later poll must not freshen an already started acquisition.
	j.sourceAnchor.Store(&newAnchor)
	pending := c.nodePending
	select {
	case <-c.nodeContext.Done():
	case <-ctx.Done():
		t.Fatal("node acquisition deadline not observed")
	}
	step(protocol.TelemetryNodeResource, linkSpec.Key())
	var freshLink evidence.ManagedLinkEvidence
	if err := json.Unmarshal(readTypedSpool(t, ctx, sp, linkSpec.Key()), &freshLink); err != nil || freshLink.SourceAnchor != newAnchor || freshLink.RuntimeOrder.Series != managedSeries || freshLink.RuntimeOrder.Sequence != 2 {
		t.Fatal("managed link did not capture current pre-acquisition anchor", err)
	}
	// While the timed-out native syscall is still blocked, other sources
	// continue and the node slot is not restarted or duplicated.
	unlock := j.lockResource(bh.Key(), true)
	step(linkSpec.Key(), bh.Key())
	unlock()
	raw = readTypedSpool(t, ctx, sp, bh.Key())
	// Decode each independent observation into a fresh value; omitted
	// optional fields must not inherit the previous sample's fields.
	local = evidence.ManagedBackhaulEvidence{}
	if json.Unmarshal(raw, &local) != nil || local.Reason != "effect_in_progress" || local.Reading != nil || backhaul.reads != 1 || local.RuntimeOrder.Series != managedSeries || local.RuntimeOrder.Sequence != 3 {
		t.Fatal("Backhaul contention lost", local)
	}
	step(bh.Key(), linkSpec.Key())
	readTypedSpool(t, ctx, sp, linkSpec.Key())
	if c.nodePending != pending || calls.Load() != 1 || c.nodeContext != nil {
		t.Fatal("blocked node acquisition replaced or deadline not accounted")
	}
	close(release)
	// Wait only for this known in-flight result; preserve the real
	// acquisition times, completed fields, and cooperative cancellation.
	for len(pending) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("node result not returned")
		case <-time.After(time.Millisecond):
		}
	}
	step(linkSpec.Key(), linkSpec.Key())
	raw = readTypedSpool(t, ctx, sp, protocol.TelemetryNodeResource)
	var node evidence.NodeResourceEvidence
	if json.Unmarshal(raw, &node) != nil || node.CounterSeries != c.nodeSeries || node.CounterSequence != 1 || node.SourceAnchor != oldAnchor || node.CPU.Value == nil || node.Network.Value == nil ||
		len(node.Filesystems) != 2 || node.Filesystems[0].Path != "/selected" ||
		node.Filesystems[0].Reading.Value == nil || node.Filesystems[1].Reading.Reason != "context_done" ||
		node.BootID.Value != nil || node.NetworkNamespace.Value != nil || node.MountNamespace.Value != nil || calls.Load() != 1 {
		t.Fatal("completed partial node evidence lost", node)
	}
	backhaul.readErr = unix.EIO
	step(linkSpec.Key(), bh.Key())
	raw = readTypedSpool(t, ctx, sp, bh.Key())
	local = evidence.ManagedBackhaulEvidence{}
	if json.Unmarshal(raw, &local) != nil || local.Reading == nil || local.Failure == nil ||
		local.Failure.Stage != "observation.backhaul.runtime" || local.Failure.Class != "system" || local.Reason != "adapter_observation_failed" || local.RuntimeOrder.Series != managedSeries || local.RuntimeOrder.Sequence != 5 {
		t.Fatal("typed Backhaul failure lost", local)
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("monitoring changed management receipts", err)
	}
}

func TestTypedTelemetryNodeShutdownAndJournalFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	path := filepath.Join(t.TempDir(), "spool")
	sp := openSpool(t, path, 1<<20)
	defer func() { sp.Close() }()
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{BackhaulRuntime: true, NodeResources: &NodeResourceSelection{}})
	if err != nil {
		t.Fatal(err)
	}
	// An actual disposable journal failure should not prevent independent
	// node sampling. Force the managed-key query to fail without effects.
	if err = j.db.Close(); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	var calls atomic.Int32
	c.observeNode = func(ctx context.Context, node, epoch string, paths []string) (evidence.NodeResourceEvidence, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return observeNodeResources(ctx, node, epoch, paths, fixtureNodeSource())
	}
	worker, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.Run(worker) }()
	defer stop()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("journal failure starved independent node source")
	}
	stop()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("blocked node prevented collector shutdown")
	}
	pending := c.nodePending
	if pending == nil || calls.Load() != 1 {
		t.Fatal("unexpected outstanding acquisition count")
	}
	sp.Close()
	close(release)
	select {
	case <-pending:
	case <-ctx.Done():
		t.Fatal("late acquisition did not terminate")
	}
	sp = openSpool(t, path, 1<<20)
	stats, err := sp.Stats(ctx)
	if err != nil || stats.LastSequence != 0 || stats.QueuedBytes != 0 {
		t.Fatal("late native result wrote after shutdown", stats, err)
	}
}

func TestTypedTelemetryMixedSpoolReplay(t *testing.T) {
	ctx := context.Background()
	legacy := fixtureObservation()
	node, err := observeNodeResources(ctx, "node-a", "epoch-a", []string{"/fixture/\xff"}, fixtureNodeSource())
	if err != nil {
		t.Fatal(err)
	}
	bh := evidence.ManagedBackhaulEvidence{Node: "node-a", Epoch: "epoch-a", Resource: "backhaul:fixture", StartedAt: legacy.StartedAt,
		ObservedAt: legacy.ObservedAt, PeerState: "unmeasured", ServiceState: "unmeasured", Reason: "effect_in_progress"}
	samples := []evidence.TelemetrySample{legacy, node, bh}
	raw := make([][]byte, len(samples))
	var size int64
	for i, sample := range samples {
		raw[i], err = json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		size += int64(len(raw[i]))
	}
	path := filepath.Join(t.TempDir(), "spool")
	sp := openSpool(t, path, size)
	defer func() { sp.Close() }()
	for i, sample := range samples {
		stats, lost, err := sp.Append(ctx, sample)
		if err != nil || lost || stats.LastSequence != int64(i+1) {
			t.Fatal("typed append", stats, lost, err)
		}
	}
	// All types share the original FIFO and immutable pending snapshot.
	head, fresh, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
	if err != nil || !fresh || !send || string(head.Observation) != string(raw[0]) {
		t.Fatal("legacy bytes changed", err)
	}
	sp.Close()
	sp = openSpool(t, path, size)
	again, fresh, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
	if err != nil || fresh || !send || !reflect.DeepEqual(head, again) {
		t.Fatal("mixed exact pending restart", err)
	}
	if err = sp.completeDelivery(ctx, head.TelemetryPosition); err != nil {
		t.Fatal(err)
	}
	for i, key := range []string{node.Resource, bh.Resource} {
		if got := readTypedSpool(t, ctx, sp, key); string(got) != string(raw[i+1]) {
			t.Fatal("typed bytes changed on replay")
		}
	}
	invalid := node
	invalid.Node = "foreign"
	if _, _, err = sp.Append(ctx, invalid); err == nil {
		t.Fatal("foreign node sample accepted")
	}
	invalid = node
	invalid.Resource = legacy.Resource
	if _, _, err = sp.Append(ctx, invalid); err == nil {
		t.Fatal("type/resource mismatch accepted")
	}
	stats, err := sp.Stats(ctx)
	if err != nil || stats.LastSequence != 3 || stats.Dropped != 0 || stats.QueuedBytes != 0 {
		t.Fatal("invalid sample changed accounting", stats, err)
	}
}

func TestTypedTelemetryPeerAdvertisementAdvisory(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	sample, err := observeNodeResources(ctx, "node-a", "epoch-a", nil, fixtureNodeSource())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = sp.Append(ctx, sample); err != nil {
		t.Fatal(err)
	}
	var accept atomic.Bool
	var attempts atomic.Int32
	syncer := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p protocol.TelemetryPublication
		if json.NewDecoder(r.Body).Decode(&p) != nil || p.Validate() != nil {
			http.Error(w, "bad fixture", 400)
			return
		}
		attempts.Add(1)
		if !accept.Load() {
			http.Error(w, "not admitted", 422)
			return
		}
		json.NewEncoder(w).Encode(p.TelemetryPosition)
	}))
	oldKinds := []string{protocol.TelemetrySTL}
	syncer.telemetryCapabilities.Store(&telemetryPeerCapabilities{kinds: oldKinds})
	head, err := sp.publication(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{}); !errors.Is(err, httpStatus(422)) ||
		!strings.Contains(err.Error(), "did not advertise node telemetry") {
		t.Fatal("compatibility diagnosis missing", err)
	}
	retained, err := sp.publication(ctx)
	if err != nil || !reflect.DeepEqual(head, retained) {
		t.Fatal("non-admission removed record", err)
	}
	// Missing advertisement alone must not block a working peer. No
	// additional admission restriction is introduced by capability discovery.
	accept.Store(true)
	ack, err := syncer.publishTelemetry(ctx, sp, protocol.TelemetryPosition{})
	if err != nil || ack != head.TelemetryPosition || attempts.Load() != 2 {
		t.Fatal("advertisement incorrectly gated delivery", ack, err)
	}
	if !slices.Equal(protocol.TelemetryKinds(), []string{"stl", "backhaul", "frp", "node", "route", "capabilities", "probe"}) {
		t.Fatal("implemented kind inventory")
	}
}
