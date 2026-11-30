package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type evidenceEngine struct {
	*fakeEngine
	reads                         int
	drift, unavailable, noReading bool
}

func (a *evidenceEngine) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	a.reads++
	if a.unavailable {
		return engine.Observation{}, errors.New("read unavailable")
	}
	o, e := a.fakeEngine.Inspect(ctx, v)
	if o.Present {
		o.Owned = true
		o.Exact = !a.drift
		if !a.noReading {
			zero := uint64(0)
			o.PassiveLink = &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("fixture-artifact")), Interface: "test", IfIndex: 6, Ingress: engine.DirectionCounters{Bytes: &zero}}
		}
	}
	return o, e
}

func TestManagedLinkEvidenceIsolation(t *testing.T) {
	ctx := context.Background()
	a := &evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	observe := func(want, reason string, reading bool) {
		t.Helper()
		got, e := j.ObserveManagedLink(ctx, v.Key())
		if e != nil || got.LocalState != want || got.Reason != reason || got.PeerState != "unmeasured" || (got.Reading != nil) != reading || got.ObservedAt.Before(got.StartedAt) {
			t.Fatalf("observation %+v err=%v", got, e)
		}
	}
	observe("unknown", "not_managed", false)
	if a.reads != 0 {
		t.Fatal("unmanaged read")
	}
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	before, e := j.Outbox(ctx)
	if e != nil {
		t.Fatal(e)
	}
	reads := a.reads
	got, e := j.ObserveManagedLink(ctx, v.Key())
	if e != nil || got.LocalState != "verified" || got.PeerState != "unmeasured" || got.Reading == nil || got.Reading.Ingress.Bytes == nil || *got.Reading.Ingress.Bytes != 0 || got.Node != "node-a" || got.Epoch != "epoch-a" || got.Resource != v.Key() || got.Local != v.Link.Local || got.Peer != v.Link.Peer || got.Fence == nil || *got.Fence != 0 || a.reads != reads+1 {
		t.Fatalf("observation %+v err=%v", got, e)
	}
	func() {
		unlock := j.lockResource(v.Key(), true)
		defer unlock()
		reads := a.reads
		observe("unknown", "effect_in_progress", false)
		if a.reads != reads {
			t.Fatal("contended read")
		}
	}()
	a.noReading = true
	observe("verified", "passive_reading_unavailable", false)
	a.noReading = false
	a.drift = true
	observe("present_unverified", "native_identity_unverified", false)
	a.drift = false
	a.unavailable = true
	got, e = j.ObserveManagedLink(ctx, v.Key())
	if e == nil || got.LocalState != "unknown" || got.Reason != "adapter_observation_failed" || got.Reading != nil {
		t.Fatal("failed read must be unknown")
	}
	a.unavailable = false
	a.state[v.Key()] = false
	observe("absent", "", false)
	a.state[v.Key()] = true
	after, e := j.Outbox(ctx)
	if e != nil || !reflect.DeepEqual(before, after) || a.count != 1 {
		t.Fatal("observation changed operation state")
	}
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	reads = a.reads
	observe("unknown", "not_managed", false)
	if reads != a.reads {
		t.Fatal("removed link sampled")
	}
	a.fail = true
	execute(t, j, cmd("lost", "ensure", v, 0), "remote", "uncertain")
	reads = a.reads
	observe("unknown", "pending_effect", false)
	if reads != a.reads {
		t.Fatal("pending effect sampled")
	}
}

func TestManagedLinkCounterLineage(t *testing.T) {
	ctx := context.Background()
	adapter := &evidenceEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, adapter)
	defer func() { j.Close() }()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	sibling := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	sample := func(v protocol.Resource) evidence.ManagedLinkEvidence {
		t.Helper()
		got, err := j.ObserveManagedLink(ctx, v.Key())
		if err != nil || got.LocalState != "verified" || got.CounterSeries == "" || got.CounterSequence == 0 ||
			got.BootID == "" || got.NetworkNamespace == "" || got.CounterWindow == nil || got.CounterWindow.EndNS < got.CounterWindow.StartNS ||
			!protocol.ValidDigest(got.SpecSHA256) || got.Reading == nil || got.Reading.Ingress.Bytes == nil || *got.Reading.Ingress.Bytes != 0 ||
			got.PeerState != "unmeasured" {
			t.Fatalf("sample=%+v err=%v", got, err)
		}
		raw, _ := json.Marshal(v)
		if got.SpecSHA256 != protocol.Digest(raw) {
			t.Fatal("wrong managed spec digest")
		}
		return got
	}
	same := func(a, b evidence.ManagedLinkEvidence) {
		t.Helper()
		if a.CounterSeries != b.CounterSeries || b.CounterSequence != a.CounterSequence+1 {
			t.Fatalf("unexpected lineage transition: %s/%d -> %s/%d", a.CounterSeries, a.CounterSequence, b.CounterSeries, b.CounterSequence)
		}
		got := evidence.DeriveLinkCounterInterval(&a, &b)
		if got.State != "estimated" || got.Continuity != "inferred" || got.Ingress.Bytes.Delta == nil || *got.Ingress.Bytes.Delta != 0 || got.Ingress.Packets.Delta != nil {
			t.Fatalf("valid adjacent zero sample: %+v", got)
		}
	}
	changed := func(a, b evidence.ManagedLinkEvidence) {
		t.Helper()
		if a.CounterSeries == b.CounterSeries || b.CounterSequence != 1 {
			t.Fatal("old lineage reused across boundary")
		}
		got := evidence.DeriveLinkCounterInterval(&a, &b)
		if got.State != "discontinuity" || got.Ingress.Bytes.Delta != nil {
			t.Fatalf("cross-lineage rate: %+v", got)
		}
	}
	retired := func(v protocol.Resource) {
		t.Helper()
		if _, ok := j.counterSeries.Load(v.Key()); ok {
			t.Fatal("retired lineage retained")
		}
	}
	gap, err := j.ObserveManagedLink(ctx, v.Key())
	if err != nil || gap.Reason != "not_managed" || gap.CounterSeries != "" {
		t.Fatalf("unmanaged=%+v %v", gap, err)
	}
	retired(v)
	execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a, b := sample(v), sample(v)
	same(a, b)
	other := sample(sibling)
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || adapter.count != 2 {
		t.Fatal("observations changed durable effects/receipts", err)
	}
	execute(t, j, cmd("noop", "ensure", v, 0), "remote", "verified")
	c := sample(v)
	same(b, c)
	execute(t, j, cmd("inspect", "inspect", v, 0), "remote", "verified")
	d := sample(v)
	same(c, d)
	execute(t, j, cmd("stale", "remove", v, 1), "remote", "rejected")
	e := sample(v)
	same(d, e)
	// A successful repair after an external disappearance executes Ensure.
	adapter.state[v.Key()] = false
	execute(t, j, cmd("repair", "ensure", v, 0), "remote", "verified")
	repaired := sample(v)
	changed(e, repaired)
	same(other, sample(sibling))
	// Same resource, same spec, same fence, same synthetic ifindex. Even
	// if post-recreation counters increase, the earlier series is retired.
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
	retired(v)
	execute(t, j, cmd("recreate", "ensure", v, 0), "remote", "verified")
	recreated := sample(v)
	changed(repaired, recreated)
	// Explicit re-adoption changes the sampling context, not native
	// state; an independent link's sampling lineage remains unchanged.
	nativeEffects := adapter.count
	execute(t, j, cmd("readopt", "adopt", v, 0), "remote", "verified")
	readopted := sample(v)
	changed(recreated, readopted)
	if adapter.count != nativeEffects {
		t.Fatal("adopt performed native ensure")
	}
	// Read gaps retire the lineage; they are not a link-down assertion.
	unlock := j.lockResource(v.Key(), true)
	gap, err = j.ObserveManagedLink(ctx, v.Key())
	unlock()
	if err != nil || gap.Reason != "effect_in_progress" || gap.Reading != nil {
		t.Fatalf("contention=%+v %v", gap, err)
	}
	retired(v)
	afterGap := sample(v)
	changed(readopted, afterGap)
	adapter.noReading = true
	gap, err = j.ObserveManagedLink(ctx, v.Key())
	adapter.noReading = false
	if err != nil || gap.Reason != "passive_reading_unavailable" || gap.CounterSeries != "" {
		t.Fatalf("gap=%+v %v", gap, err)
	}
	retired(v)
	afterNoReading := sample(v)
	changed(afterGap, afterNoReading)
	adapter.unavailable = true
	gap, err = j.ObserveManagedLink(ctx, v.Key())
	adapter.unavailable = false
	if err == nil || gap.Reason != "adapter_observation_failed" {
		t.Fatalf("error gap=%+v %v", gap, err)
	}
	retired(v)
	afterError := sample(v)
	changed(afterNoReading, afterError)
	// Fence changes independently of the native counter lineage.
	execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
	fenced := sample(v)
	if fenced.CounterSeries != afterError.CounterSeries || *fenced.Fence != 1 || evidence.DeriveLinkCounterInterval(&afterError, &fenced).State != "discontinuity" {
		t.Fatal("authority fence not isolated")
	}
	// Reopen exactly the same durable journal: no counter continuity
	// assertion survives the process-local sampler incarnation.
	j.Close()
	j = open(t, path, adapter)
	restarted := sample(v)
	changed(fenced, restarted)
	// A failed effect may have changed native state. Invalidate before
	// admission returns and do not measure unresolved ownership.
	adapter.state[v.Key()] = false
	adapter.fail = true
	execute(t, j, cmd("uncertain", "ensure", v, 1), "local", "uncertain")
	retired(v)
	gap, err = j.ObserveManagedLink(ctx, v.Key())
	if err != nil || gap.Reason != "pending_effect" || gap.Reading != nil {
		t.Fatalf("pending=%+v %v", gap, err)
	}
	retired(v)
}

// Explicit read-only integration with existing verified lab links. Seed
// managed intent in a disposable test SQLite Journal, never the installed
// Agent database; do not adopt or mutate native resources or send traffic.
func TestNativeManagedLinkCounterEvidence(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_LINK_COUNTERS") != "1" {
		t.Skip("requires existing authorized native STL lab links")
	}
	marker, err := os.ReadFile("/root/nodrix-stage-b/SCOPE")
	if err != nil || strings.TrimSpace(string(marker)) != "NODRIX Issue 1 Stage B task-owned guest" {
		t.Fatal("requires dedicated lab guest")
	}
	var specs []protocol.Resource
	if err = json.Unmarshal([]byte(os.Getenv("NODRIX_TEST_NATIVE_EVIDENCE_SPECS")), &specs); err != nil || len(specs) == 0 {
		t.Fatal("provide exact existing lab link specs", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	adapter := engine.STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), IP: os.Getenv("NODRIX_TEST_STL_IP"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	journal := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, journal, "native-fixture", "native-fixture", engine.Registry{"stl": adapter})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	for _, v := range specs {
		if v.Engine != "stl" || v.Validate() != nil {
			t.Fatal("invalid test spec")
		}
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = j.db.ExecContext(ctx, "INSERT INTO resources(key,managed,spec) VALUES(?,1,?)", v.Key(), raw); err != nil {
			t.Fatal(err)
		}
	}
	// Exercise the real bounded collector and its durable handoff with
	// the same existing read-only fixture, not another native producer.
	spool, err := OpenTelemetrySpool(ctx, journal, j.node, j.epoch, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if spool != nil {
			spool.Close()
		}
	}()
	collector, err := NewTelemetryCollector(j, spool, time.Millisecond, 5*time.Second, TelemetrySources{})
	if err != nil {
		t.Fatal(err)
	}
	// Explicitly opted-in, bounded private lab traffic BETWEEN the two
	// acquisition passes. Default native fixture remains passive.
	positiveResource := os.Getenv("NODRIX_TEST_NATIVE_COUNTER_PING_RESOURCE")
	var positiveLink *protocol.Link
	if positiveResource != "" {
		for _, v := range specs {
			if v.Key() == positiveResource {
				positiveLink = v.Link
			}
		}
		if positiveLink == nil {
			t.Fatal("positive-load resource must be one of the exact lab specs")
		}
	}
	cursor := ""
	for i := 0; i < 2*len(specs); i++ {
		if i == len(specs) && positiveLink != nil {
			local, _ := netip.ParsePrefix(positiveLink.Local)
			peer, _ := netip.ParsePrefix(positiveLink.Peer)
			if !local.Addr().IsPrivate() || !peer.Addr().IsPrivate() || !local.Contains(peer.Addr()) {
				t.Fatal("positive-load fixture requires the private lab link's peer")
			}
			// Eight IPv4 ICMP echo requests, 120 payload bytes each,
			// bounded by the fixture context. No new listener or route.
			raw, err := exec.CommandContext(ctx, "ping", "-4", "-n", "-I", local.Addr().String(), "-c", "8", "-i", "0.1", "-W", "1", "-s", "120", peer.Addr().String()).CombinedOutput()
			if err != nil {
				t.Fatalf("bounded private link fixture traffic: %v: %s", err, raw)
			}
			t.Logf("positive-load fixture ping: %s", raw)
		}
		var lost bool
		cursor, _, lost, err = collector.step(ctx, cursor)
		if err != nil || lost || cursor == "" {
			t.Fatalf("native collection failed: %s %v %v", cursor, lost, err)
		}
	}
	spool.Close()
	spool, err = OpenTelemetrySpool(ctx, journal, j.node, j.epoch, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	samples := make(map[string][]evidence.ManagedLinkEvidence)
	for i := int64(1); i <= int64(2*len(specs)); i++ {
		record, ok, err := spool.Peek(ctx)
		var sample evidence.ManagedLinkEvidence
		if err != nil || !ok || record.Sequence != i || json.Unmarshal(record.Payload, &sample) != nil {
			t.Fatalf("missing native buffered record %d: %+v %v", i, record, err)
		}
		samples[sample.Resource] = append(samples[sample.Resource], sample)
		if err = spool.Ack(ctx, record.Stream, record.Sequence); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range specs {
		pair := samples[v.Key()]
		if len(pair) != 2 {
			t.Fatalf("%s missing two acquisitions: %d", v.Key(), len(pair))
		}
		a, b := pair[0], pair[1]
		got := evidence.DeriveLinkCounterInterval(&a, &b)
		if got.State != "estimated" || got.Continuity != "inferred" || got.Elapsed == nil || got.Ingress.Bytes.Delta == nil || got.Egress.Bytes.Delta == nil || got.Ingress.Errors.Delta == nil || got.Egress.Errors.Delta == nil || a.PeerState != "unmeasured" || b.PeerState != "unmeasured" {
			t.Fatalf("%s sample a=%+v b=%+v interval=%+v", v.Key(), a, b, got)
		}
		t.Logf("backend=%s interface=%s index=%d elapsed_ns=%+v ingress_delta_bytes=%d egress_delta_bytes=%d continuity=%s", v.Link.Backend, b.Reading.Interface, b.Reading.IfIndex, *got.Elapsed, *got.Ingress.Bytes.Delta, *got.Egress.Bytes.Delta, got.Continuity)
		analysis, err := evidence.AnalyzeLinkCounterHistory(ctx, []evidence.ManagedLinkEvidence{b, a}, evidence.CounterRange{
			BootID: a.BootID, NetworkNamespace: a.NetworkNamespace,
			FromNS: a.CounterWindow.StartNS, UntilNS: b.CounterWindow.EndNS,
		})
		if err != nil || len(analysis.Intervals) != 1 || !reflect.DeepEqual(analysis.Intervals[0].Interval, got) ||
			analysis.Ingress.Bytes.Delta != strconv.FormatUint(*got.Ingress.Bytes.Delta, 10) ||
			analysis.Egress.Bytes.Delta != strconv.FormatUint(*got.Egress.Bytes.Delta, 10) ||
			analysis.Ingress.Bytes.Elapsed == nil || *analysis.Ingress.Bytes.Elapsed != *got.Elapsed ||
			analysis.Egress.Bytes.Elapsed == nil || *analysis.Egress.Bytes.Elapsed != *got.Elapsed {
			t.Fatal("central analytical derivation differs from native evidence", analysis, err)
		}
		if positiveResource == v.Key() {
			// All eight exchanges completed between acquisitions. Inner
			// IPv4 header + ICMP header + payload = 148 bytes per packet.
			// Background traffic can increase, never excuse missing
			// expected counters. Not receiver application goodput.
			const expectedBytes = 8 * (20 + 8 + 120)
			if *got.Ingress.Bytes.Delta < expectedBytes || *got.Egress.Bytes.Delta < expectedBytes ||
				got.Ingress.Packets.Delta == nil || *got.Ingress.Packets.Delta < 8 ||
				got.Egress.Packets.Delta == nil || *got.Egress.Packets.Delta < 8 {
				t.Fatal("native counters do not cover the completed fixture traffic", got)
			}
			t.Logf("positive-load native %s: expected >=%d bytes/8 packets each direction; ingress=%d bytes/%d packets, egress=%d bytes/%d packets, covered local bytes/s ingress=%.6f [%.6f,%.6f] egress=%.6f [%.6f,%.6f]",
				v.Link.Backend, expectedBytes, *got.Ingress.Bytes.Delta, *got.Ingress.Packets.Delta, *got.Egress.Bytes.Delta, *got.Egress.Packets.Delta,
				*analysis.Ingress.Bytes.PerSecond, *analysis.Ingress.Bytes.MinPerSecond, *analysis.Ingress.Bytes.MaxPerSecond,
				*analysis.Egress.Bytes.PerSecond, *analysis.Egress.Bytes.MinPerSecond, *analysis.Egress.Bytes.MaxPerSecond)
		}
	}
	stats, err := spool.Stats(ctx)
	if err != nil || stats.Dropped != 0 || stats.QueuedBytes != 0 || stats.LastSequence != int64(2*len(specs)) {
		t.Fatalf("unexpected spool result %+v %v", stats, err)
	}
	t.Logf("native telemetry durable reopen and exact ACK: %d observations", stats.LastSequence)
	var operations, claims int
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM operations").Scan(&operations); err != nil || operations != 0 {
		t.Fatal("unexpected operations", operations, err)
	}
	if err = j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims").Scan(&claims); err != nil || claims != 0 {
		t.Fatal("unexpected claims", claims, err)
	}
}
