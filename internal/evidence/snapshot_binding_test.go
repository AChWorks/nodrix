package evidence

import (
	"context"
	"encoding/json"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercise the same digest/decode/seal path as the real PG reader;
// synthetic fixtures have explicit publication refs and retain input order.
func retainedFixture[T TelemetrySample](t testing.TB, samples []T) RetainedSnapshot[T] {
	t.Helper()
	if len(samples) == 0 {
		t.Fatal("fixture requires scope")
	}
	id, _ := sampleIdentity(samples[0])
	b := NewRetainedBuilder[T](id.Node, id.Epoch, id.Resource)
	for i, v := range samples {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		ref := ObservationRef{Stream: "fixture", Sequence: int64(i + 1), PayloadSHA256: protocol.Digest(raw), ReceivedAt: time.Unix(int64(i+1), 0)}
		if err = b.Append(ref, raw); err != nil {
			t.Fatal(err)
		}
	}
	return b.Seal()
}
func assertSameProvenance(t *testing.T, a, b PublicationProvenance) {
	t.Helper()
	an, ae, ar := a.Scope()
	bn, be, br := b.Scope()
	if an != bn || ae != be || ar != br || a.Len() != b.Len() {
		t.Fatal("scope/count mismatch")
	}
	for i := 0; i < a.Len(); i++ {
		x, ok := a.Reference(i)
		y, ok2 := b.Reference(i)
		if !ok || !ok2 || x != y {
			t.Fatal("reference mismatch", i, x, y)
		}
	}
}
func TestSnapshotBindingGaugeAndFilesystem(t *testing.T) {
	ctx := context.Background()
	a := testNodeSample(1, 0)
	*a.Memory.Value.Available = 20
	f := cloneNodeSample(a).Filesystems[0]
	f.Path = "/different"
	f.Reading.Value.FreeBlocks = 90
	f.Reading.Value.AvailableBlocks = 80
	f.Reading.Value.FreeBytes = nodePtr(uint64(90 * 4096))
	f.Reading.Value.AvailableBytes = nodePtr(uint64(80 * 4096))
	a.Filesystems = append(a.Filesystems, f)
	b := cloneNodeSample(a)
	*b.Memory.Value.Available = 80
	b.Filesystems[0], b.Filesystems[1] = b.Filesystems[1], b.Filesystems[0]
	// Change values with the same query, sample count and exact path set.
	b.Filesystems[1].Reading.Value.FreeBlocks = 90
	b.Filesystems[1].Reading.Value.AvailableBlocks = 80
	b.Filesystems[1].Reading.Value.FreeBytes = nodePtr(uint64(90 * 4096))
	b.Filesystems[1].Reading.Value.AvailableBytes = nodePtr(uint64(80 * 4096))
	sa, sb := retainedFixture(t, []NodeResourceEvidence{a}), retainedFixture(t, []NodeResourceEvidence{b})
	ha, err := QualifyNodeHistory(ctx, sa, nil)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := QualifyNodeHistory(ctx, sb, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, metric := range []GaugeMetric{{Kind: "memory_unavailable"}, {Kind: "filesystem_used", Path: "/fs"}} {
		p := highPolicy(.5, .5)
		va, err := ha.EvaluateGaugeThresholds(ctx, metric, p)
		if err != nil || va.Assessments[0].State != "breach" {
			t.Fatal(va, err)
		}
		vb, err := hb.EvaluateGaugeThresholds(ctx, metric, p)
		if err != nil || vb.Assessments[0].State != "clear" {
			t.Fatal(vb, err)
		}
		assertSameProvenance(t, va.Provenance(), sa.Provenance())
		assertSameProvenance(t, vb.Provenance(), sb.Provenance())
		ra, _ := va.Provenance().Reference(0)
		rb, _ := vb.Provenance().Reference(0)
		if ra == rb {
			t.Fatal("different snapshots shared reference")
		}
		// Mutate every relevant inspection path, including nested pointers.
		obs := ha.Source().Observations()
		obs[0] = b
		*obs[0].Memory.Value.Available = 100
		av := ha.Analysis()
		av.Capacity[0] = hb.Analysis().Capacity[0]
		refs := ha.Source().References()
		refs[0] = rb
		va.Assessments[0].State = "clear"
		again, err := ha.EvaluateGaugeThresholds(ctx, metric, p)
		if err != nil || again.Assessments[0].State != "breach" {
			t.Fatal("foreign inspection view affected evaluation", again, err)
		}
		assertSameProvenance(t, again.Provenance(), sa.Provenance())
	}
}

func TestSnapshotBindingLinkWindowsOperandsAndIdentity(t *testing.T) {
	ctx := context.Background()
	r := historyRange(0, second)
	p := highPolicy(50, 50)
	m := CounterMetric{"ingress", "bytes"}
	a := []ManagedLinkEvidence{thresholdLink(1, 0, 0, 0), thresholdLink(2, second, second, 100)}
	ha, err := QualifyLinkHistory(ctx, retainedFixture(t, a), r)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		samples   []ManagedLinkEvidence
		qualified int
	}{
		{"shifted", []ManagedLinkEvidence{thresholdLink(1, 10*second, 10*second, 0), thresholdLink(2, 11*second, 11*second, 0)}, 0},
		{"same_windows_different_operands", []ManagedLinkEvidence{thresholdLink(1, 0, 0, 0), thresholdLink(2, second, second, 0)}, 1},
		{"same_windows_different_identity", []ManagedLinkEvidence{thresholdLink(1, 0, 0, 0), thresholdLink(2, second, second, 100)}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "same_windows_different_identity" {
				tc.samples[1].Reading.IfIndex++
			}
			hb, err := QualifyLinkHistory(ctx, retainedFixture(t, tc.samples), r)
			if err != nil {
				t.Fatal(err)
			}
			vb, err := hb.EvaluateIntervalThreshold(ctx, m, p)
			if err != nil || len(vb.Episodes) != 0 || vb.QualifiedIntervals != tc.qualified {
				t.Fatal(vb, err)
			}
			// Detached values can be replaced or mutated, never rebound.
			obs := ha.Source().Observations()
			copy(obs, tc.samples)
			view := ha.Analysis()
			view.Intervals = hb.Analysis().Intervals
			refs := ha.Source().References()
			copy(refs, hb.Source().References())
			va, err := ha.EvaluateIntervalThreshold(ctx, m, p)
			if err != nil || len(va.Episodes) != 1 || va.QualifiedIntervals != 1 || va.LastWindow.EndNS != second {
				t.Fatal(va, err)
			}
			assertSameProvenance(t, va.Provenance(), ha.Source().Provenance())
			assertSameProvenance(t, vb.Provenance(), hb.Source().Provenance())
		})
	}
	v, err := ha.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	*v.Intervals[0].Elapsed = ElapsedBounds{}
	v.LastWindow.EndNS = 0
	obs, _ := ha.Source().Observation(1)
	*obs.Reading.Ingress.Bytes = 0
	obs.CounterWindow.EndNS = 0
	view := ha.Analysis()
	*view.Intervals[0].Interval.Ingress.Bytes.Delta = 0
	again, err := ha.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil || len(again.Episodes) != 1 || *again.Intervals[0].Assessment.Estimate != 100 || again.LastWindow.EndNS != second {
		t.Fatal("returned pointer aliased bound data", again, err)
	}
	// Native order and publication indices differ after a retained refresh.
	hrev, err := QualifyLinkHistory(ctx, retainedFixture(t, []ManagedLinkEvidence{a[1], a[0]}), r)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := hrev.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil || rev.Episodes[0].OpenedAt != 0 || again.Episodes[0].OpenedAt != 1 {
		t.Fatal(rev, err)
	}
	oldRef, _ := again.Provenance().Reference(again.Episodes[0].OpenedAt)
	newRef, _ := rev.Provenance().Reference(rev.Episodes[0].OpenedAt)
	if oldRef.PayloadSHA256 != newRef.PayloadSHA256 || oldRef.Sequence == newRef.Sequence {
		t.Fatal("refreshed order confused publication provenance")
	}
}

func TestSnapshotBindingNodeIntervals(t *testing.T) {
	ctx := context.Background()
	r := testNodeRange()
	r.UntilNS = 8 * second
	a := []NodeResourceEvidence{testNodeSample(1, 0), testNodeSample(2, 5*second)}
	ha, err := QualifyNodeHistory(ctx, retainedFixture(t, a), &r)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		mutate    func([]NodeResourceEvidence)
		qualified int
	}{
		{"shifted_windows", func(x []NodeResourceEvidence) {
			for i := range x {
				for _, w := range []*BootTimeWindow{x[i].CPU.Value.CounterWindow, x[i].Network.Value.CounterWindow} {
					w.StartNS += 10 * second
					w.EndNS += 10 * second
				}
			}
		}, 0},
		{"different_operands", func(x []NodeResourceEvidence) {
			x[1].CPU.Value.Idle = nodePtr(uint64(1000))
			x[1].Network.Value.Interfaces[0].Ingress.Bytes = nodePtr(*x[0].Network.Value.Interfaces[0].Ingress.Bytes)
		}, 1},
		{"different_identity", func(x []NodeResourceEvidence) {
			x[1].CPU.Value.LogicalCPUIDs[1] = 9
			x[1].Network.Value.Interfaces[0].IfIndex = nodePtr(6)
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := ha.Source().Observations()
			tc.mutate(b)
			hb, err := QualifyNodeHistory(ctx, retainedFixture(t, b), &r)
			if err != nil {
				t.Fatal(err)
			}
			for _, mp := range []struct {
				m NodeIntervalMetric
				p ThresholdPolicy
			}{
				{NodeIntervalMetric{CPU: "execution"}, highPolicy(.5, .5)},
				{NodeIntervalMetric{Interface: "eth0", Counter: CounterMetric{"ingress", "bytes"}}, highPolicy(10, 10)},
			} {
				va, err := ha.EvaluateIntervalThreshold(ctx, mp.m, mp.p)
				if err != nil || len(va.Episodes) != 1 || va.QualifiedIntervals != 1 {
					t.Fatal(va, err)
				}
				vb, err := hb.EvaluateIntervalThreshold(ctx, mp.m, mp.p)
				if err != nil || len(vb.Episodes) != 0 || vb.QualifiedIntervals != tc.qualified {
					t.Fatal(vb, err)
				}
				assertSameProvenance(t, va.Provenance(), ha.Source().Provenance())
				assertSameProvenance(t, vb.Provenance(), hb.Source().Provenance())
			}
		})
	}
	// Detached typed nested evidence and qualified projections.
	x := ha.Source().Observations()
	*x[1].CPU.Value.User = 0
	x[1].CPU.Value.LogicalCPUIDs[0] = 99
	*x[1].Network.Value.Interfaces[0].Ingress.Bytes = 0
	*x[1].Network.Value.Interfaces[0].IfIndex = 99
	*x[1].Filesystems[0].Reading.Value.TotalBytes = 0
	v := ha.Analysis()
	v.CPU.Intervals[0].Reading.TotalTicks = "1"
	*v.CPU.Intervals[0].Elapsed = ElapsedBounds{}
	*(*v.Network.Intervals[0].Reading)[0].Ingress.Bytes.Delta = 0
	*v.Capacity[0].MemoryUnavailable.UsedBytes = 0
	if got, err := ha.EvaluateIntervalThreshold(ctx, NodeIntervalMetric{CPU: "execution"}, highPolicy(.5, .5)); err != nil || len(got.Episodes) != 1 {
		t.Fatal(got, err)
	}
	if got, err := ha.EvaluateIntervalThreshold(ctx, NodeIntervalMetric{Interface: "eth0", Counter: CounterMetric{"ingress", "bytes"}}, highPolicy(10, 10)); err != nil || len(got.Episodes) != 1 {
		t.Fatal(got, err)
	}
}
func TestRetainedSnapshotSealAndConcurrentEvaluation(t *testing.T) {
	ctx := context.Background()
	a := thresholdLink(1, 0, 0, 0)
	b := thresholdLink(2, second, second, 100)
	builder := NewRetainedBuilder[ManagedLinkEvidence](a.Node, a.Epoch, a.Resource)
	alias := builder
	for i, v := range []ManagedLinkEvidence{a, b} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		ref := ObservationRef{Stream: "fixture", Sequence: int64(i + 1), PayloadSHA256: protocol.Digest(raw)}
		if err = builder.Append(ref, raw); err != nil {
			t.Fatal(err)
		}
		// The builder must not retain aliases to the original raw bytes.
		for j := range raw {
			raw[j] = 0
		}
	}
	src := builder.Seal()
	raw, _ := json.Marshal(b)
	if err := alias.Append(ObservationRef{PayloadSHA256: protocol.Digest(raw)}, raw); err == nil {
		t.Fatal("copied builder appended after seal")
	}
	h, err := QualifyLinkHistory(ctx, src, historyRange(0, second))
	if err != nil {
		t.Fatal(err)
	}
	p := highPolicy(50, 50)
	m := CounterMetric{"ingress", "bytes"}
	want, err := h.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil || len(want.Episodes) != 1 {
		t.Fatal(want, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			v, err := h.EvaluateIntervalThreshold(ctx, m, p)
			if err != nil || !reflect.DeepEqual(v, want) {
				t.Error("concurrent policy result changed", err)
			}
			view := h.Analysis()
			*view.Intervals[0].Interval.Ingress.Bytes.Delta = 0
			obs, _ := src.Observation(1)
			*obs.Reading.Ingress.Bytes = 0
		})
	}
	wg.Wait()
}

func TestSnapshotBindingSamePayloadDifferentPublication(t *testing.T) {
	ctx := context.Background()
	a := testNodeSample(1, 0)
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	makeHistory := func(stream string, seq int64, received time.Time) QualifiedNodeHistory {
		t.Helper()
		b := NewRetainedBuilder[NodeResourceEvidence](a.Node, a.Epoch, a.Resource)
		ref := ObservationRef{Stream: stream, Sequence: seq, ReceivedAt: received, PayloadSHA256: protocol.Digest(raw)}
		if err := b.Append(ref, raw); err != nil {
			t.Fatal(err)
		}
		h, err := QualifyNodeHistory(ctx, b.Seal(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	x := makeHistory("before", 5, time.Unix(1, 0))
	y := makeHistory("after", 9, time.Unix(2, 0))
	m := GaugeMetric{Kind: "memory_unavailable"}
	p := highPolicy(.3, .3)
	v, err := x.EvaluateGaugeThresholds(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	w, err := y.EvaluateGaugeThresholds(ctx, m, p)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := v.Provenance().Reference(0)
	s, _ := w.Provenance().Reference(0)
	if r.PayloadSHA256 != s.PayloadSHA256 || r.Stream != "before" || r.Sequence != 5 || !r.ReceivedAt.Equal(time.Unix(1, 0)) ||
		s.Stream != "after" || s.Sequence != 9 || !s.ReceivedAt.Equal(time.Unix(2, 0)) || !reflect.DeepEqual(v.Assessments, w.Assessments) {
		t.Fatal("same raw bytes confused different publication identities", r, s)
	}
}
