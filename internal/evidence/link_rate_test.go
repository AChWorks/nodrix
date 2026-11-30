package evidence

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func counter(v uint64) *uint64 { return &v }

func rateSample(seq uint64, start, end int64) *ManagedLinkEvidence {
	fence := int64(7)
	return &ManagedLinkEvidence{
		Node: "node-a", Epoch: "epoch-a", Resource: "stl:lnk_11111111111111111111111111111111",
		Fence: &fence, Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
		SpecSHA256: protocol.Digest([]byte("spec")), CounterSeries: "series-a", CounterSequence: seq,
		BootID: "boot-a", NetworkNamespace: "net:[1]", CounterWindow: &BootTimeWindow{StartNS: start, EndNS: end},
		StartedAt: time.Unix(100, 0).Add(time.Duration(start)), ObservedAt: time.Unix(100, 0).Add(time.Duration(end)),
		LocalState: "verified", PeerState: "unmeasured",
		Reading: &engine.NativeLinkReading{
			Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-a", IfIndex: 12,
			Ingress: engine.DirectionCounters{Bytes: counter(1000), Packets: counter(50), Errors: counter(0)},
			Egress:  engine.DirectionCounters{Bytes: counter(2000), Packets: counter(60), Errors: counter(1)},
		},
	}
}

func ratePair() (*ManagedLinkEvidence, *ManagedLinkEvidence) {
	a, b := rateSample(1, int64(time.Second), 2*int64(time.Second)), rateSample(2, 4*int64(time.Second), 5*int64(time.Second))
	b.Reading.Ingress.Bytes = counter(1900)
	b.Reading.Ingress.Packets = counter(80)
	b.Reading.Egress.Bytes = counter(2600)
	b.Reading.Egress.Packets = counter(90)
	return a, b
}

func assertRate(t *testing.T, r CounterRate, delta uint64, estimate, min, max float64) {
	t.Helper()
	if r.State != "estimated" || r.Delta == nil || *r.Delta != delta || r.PerSecond == nil || r.MinPerSecond == nil || r.MaxPerSecond == nil ||
		math.Abs(*r.PerSecond-estimate) > 1e-9 || math.Abs(*r.MinPerSecond-min) > 1e-9 || math.Abs(*r.MaxPerSecond-max) > 1e-9 {
		t.Fatalf("rate=%+v want delta=%d estimate=%g min=%g max=%g", r, delta, estimate, min, max)
	}
}
func assertNoRates(t *testing.T, r LinkCounterInterval) {
	t.Helper()
	for _, v := range []CounterRate{r.Ingress.Bytes, r.Ingress.Packets, r.Ingress.Errors, r.Egress.Bytes, r.Egress.Packets, r.Egress.Errors} {
		if v.State == "estimated" || v.Delta != nil || v.PerSecond != nil || v.MinPerSecond != nil || v.MaxPerSecond != nil {
			t.Fatalf("fabricated rate: %+v", v)
		}
	}
}

func TestLinkCounterRatesAndAcquisitionBounds(t *testing.T) {
	a, b := ratePair()
	before, _ := json.Marshal([]*ManagedLinkEvidence{a, b})
	got := DeriveLinkCounterInterval(a, b)
	if got.State != "estimated" || got.Continuity != "inferred" || got.Reason != "" || got.Elapsed == nil ||
		*got.Elapsed != (ElapsedBounds{MinNS: 2 * int64(time.Second), EstimateNS: 3 * int64(time.Second), MaxNS: 4 * int64(time.Second)}) ||
		got.Node != b.Node || got.Epoch != b.Epoch || got.Resource != b.Resource || got.Series != b.CounterSeries ||
		got.FromSequence != 1 || got.ToSequence != 2 || !got.FromObservedAt.Equal(a.ObservedAt) || !got.ToObservedAt.Equal(b.ObservedAt) {
		t.Fatalf("interval=%+v", got)
	}
	assertRate(t, got.Ingress.Bytes, 900, 300, 225, 450)
	assertRate(t, got.Ingress.Packets, 30, 10, 7.5, 15)
	assertRate(t, got.Ingress.Errors, 0, 0, 0, 0)
	assertRate(t, got.Egress.Bytes, 600, 200, 150, 300)
	assertRate(t, got.Egress.Packets, 30, 10, 7.5, 15)
	assertRate(t, got.Egress.Errors, 0, 0, 0, 0)
	after, _ := json.Marshal([]*ManagedLinkEvidence{a, b})
	if !reflect.DeepEqual(before, after) {
		t.Fatal("derivation mutated input observations")
	}
	// UTC wall timestamps are not the denominator. A clock rollback is
	// explicit diagnostic evidence while the boot clock interval stays valid.
	b.StartedAt = a.StartedAt.Add(-time.Hour)
	b.ObservedAt = b.StartedAt.Add(time.Second)
	got = DeriveLinkCounterInterval(a, b)
	if !got.WallClockRegressed || got.State != "estimated" {
		t.Fatalf("wall clock rollback=%+v", got)
	}
	assertRate(t, got.Ingress.Bytes, 900, 300, 225, 450)
}

func TestLinkCounterPrecisionAndMissing(t *testing.T) {
	a, b := ratePair()
	a.Reading.Ingress.Bytes = counter(math.MaxUint64 - 9)
	b.Reading.Ingress.Bytes = counter(math.MaxUint64)
	a.Reading.Ingress.Packets = nil
	b.Reading.Egress.Bytes = nil
	b.Reading.Egress.Errors = nil
	got := DeriveLinkCounterInterval(a, b)
	assertRate(t, got.Ingress.Bytes, 9, 3, 2.25, 4.5)
	assertRate(t, got.Ingress.Errors, 0, 0, 0, 0)
	assertRate(t, got.Egress.Packets, 30, 10, 7.5, 15)
	for _, v := range []CounterRate{got.Ingress.Packets, got.Egress.Bytes, got.Egress.Errors} {
		if v.State != "unknown" || v.Reason != "counter_unavailable" || v.Delta != nil || v.PerSecond != nil {
			t.Fatalf("missing converted to rate: %+v", v)
		}
	}
	// No observations is different from a zero interface rate.
	a.Reading.Ingress, a.Reading.Egress = engine.DirectionCounters{}, engine.DirectionCounters{}
	got = DeriveLinkCounterInterval(a, b)
	if got.State != "unknown" || got.Reason != "counters_unavailable" || got.Continuity != "unknown" {
		t.Fatalf("all unavailable=%+v", got)
	}
	assertNoRates(t, got)
}

func TestLinkCounterDiscontinuity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field func(*ManagedLinkEvidence) **uint64
	}{
		{"rx_bytes", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Ingress.Bytes }},
		{"rx_packets", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Ingress.Packets }},
		{"rx_errors", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Ingress.Errors }},
		{"tx_bytes", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Egress.Bytes }},
		{"tx_packets", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Egress.Packets }},
		{"tx_errors", func(s *ManagedLinkEvidence) **uint64 { return &s.Reading.Egress.Errors }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := ratePair()
			*tc.field(a) = counter(math.MaxUint64)
			*tc.field(b) = counter(1)
			got := DeriveLinkCounterInterval(a, b)
			if got.State != "discontinuity" || got.Continuity != "discontinuity" || got.Reason != "counter_decreased_reset_or_wrap" {
				t.Fatalf("interval=%+v", got)
			}
			assertNoRates(t, got)
			decreasedCount := 0
			for _, v := range []CounterRate{got.Ingress.Bytes, got.Ingress.Packets, got.Ingress.Errors, got.Egress.Bytes, got.Egress.Packets, got.Egress.Errors} {
				if v.Reason == "counter_decreased_reset_or_wrap" {
					decreasedCount++
				} else if v.Reason != "sibling_counter_decreased" {
					t.Fatalf("sibling=%+v", v)
				}
			}
			if decreasedCount != 1 {
				t.Fatal("counter decrease lost")
			}
			// New baseline starts at the observed post-decrease sample.
			c := *b
			c.CounterSequence++
			c.CounterWindow = &BootTimeWindow{StartNS: 6 * int64(time.Second), EndNS: 7 * int64(time.Second)}
			next := DeriveLinkCounterInterval(b, &c)
			if next.State != "estimated" || next.Continuity != "inferred" {
				t.Fatalf("post-reset interval=%+v", next)
			}
		})
	}
}

func TestLinkCounterIdentityChanges(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ManagedLinkEvidence)
	}{
		{"node", func(s *ManagedLinkEvidence) { s.Node = "node-b" }},
		{"epoch", func(s *ManagedLinkEvidence) { s.Epoch = "epoch-b" }},
		{"resource", func(s *ManagedLinkEvidence) { s.Resource = "stl:lnk_22222222222222222222222222222222" }},
		{"fence", func(s *ManagedLinkEvidence) { *s.Fence++ }},
		{"spec", func(s *ManagedLinkEvidence) { s.SpecSHA256 = protocol.Digest([]byte("other-spec")) }},
		{"series", func(s *ManagedLinkEvidence) { s.CounterSeries = "series-b" }},
		{"boot", func(s *ManagedLinkEvidence) { s.BootID = "boot-b" }},
		{"namespace", func(s *ManagedLinkEvidence) { s.NetworkNamespace = "net:[2]" }},
		{"backend", func(s *ManagedLinkEvidence) { s.Backend = "ipip" }},
		{"local", func(s *ManagedLinkEvidence) { s.Local = "192.0.2.5/30" }},
		{"peer", func(s *ManagedLinkEvidence) { s.Peer = "192.0.2.6/30" }},
		{"artifact", func(s *ManagedLinkEvidence) { s.Reading.ArtifactSHA256 = protocol.Digest([]byte("other-artifact")) }},
		{"name", func(s *ManagedLinkEvidence) { s.Reading.Interface = "stl-b" }},
		{"ifindex", func(s *ManagedLinkEvidence) { s.Reading.IfIndex++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := ratePair()
			tc.change(b)
			got := DeriveLinkCounterInterval(a, b)
			if got.State != "discontinuity" || got.Reason != "counter_identity_changed" || got.Continuity != "discontinuity" {
				t.Fatalf("%+v", got)
			}
			assertNoRates(t, got)
		})
	}
}

func TestLinkCounterUnqualifiedSamples(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*ManagedLinkEvidence)
	}{
		{"absent", func(s *ManagedLinkEvidence) { s.LocalState = "absent" }},
		{"unknown", func(s *ManagedLinkEvidence) { s.LocalState = "unknown" }},
		{"reason", func(s *ManagedLinkEvidence) { s.Reason = "pending_effect" }},
		{"no_reading", func(s *ManagedLinkEvidence) { s.Reading = nil }},
		{"no_fence", func(s *ManagedLinkEvidence) { s.Fence = nil }},
		{"negative_fence", func(s *ManagedLinkEvidence) { *s.Fence = -1 }},
		{"bad_spec", func(s *ManagedLinkEvidence) { s.SpecSHA256 = "unverified" }},
		{"no_boot", func(s *ManagedLinkEvidence) { s.BootID = "" }},
		{"no_namespace", func(s *ManagedLinkEvidence) { s.NetworkNamespace = "" }},
		{"no_series", func(s *ManagedLinkEvidence) { s.CounterSeries = "" }},
		{"no_sequence", func(s *ManagedLinkEvidence) { s.CounterSequence = 0 }},
		{"bad_resource", func(s *ManagedLinkEvidence) { s.Resource = "stl:foreign" }},
		{"bad_index", func(s *ManagedLinkEvidence) { s.Reading.IfIndex = 0 }},
		{"source", func(s *ManagedLinkEvidence) { s.Reading.Source = "legacy" }},
		{"artifact", func(s *ManagedLinkEvidence) { s.Reading.ArtifactSHA256 = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := ratePair()
			tc.change(b)
			got := DeriveLinkCounterInterval(a, b)
			if got.State != "unknown" || got.Reason != "sample_identity_unverified" {
				t.Fatalf("%+v", got)
			}
			assertNoRates(t, got)
		})
	}
	a, b := ratePair()
	for _, got := range []LinkCounterInterval{DeriveLinkCounterInterval(nil, b), DeriveLinkCounterInterval(a, nil), DeriveLinkCounterInterval(nil, nil)} {
		if got.State != "unknown" || got.Reason != "sample_missing" {
			t.Fatalf("%+v", got)
		}
		assertNoRates(t, got)
	}
}

func TestLinkCounterSequenceAndClockBounds(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*ManagedLinkEvidence, *ManagedLinkEvidence)
	}{
		{"duplicate", "samples_not_adjacent", func(a, b *ManagedLinkEvidence) { b.CounterSequence = a.CounterSequence }},
		{"skipped", "samples_not_adjacent", func(a, b *ManagedLinkEvidence) { b.CounterSequence += 2 }},
		{"out_of_order", "samples_not_adjacent", func(a, b *ManagedLinkEvidence) { a.CounterSequence = 3 }},
		{"sequence_wrap", "samples_not_adjacent", func(a, b *ManagedLinkEvidence) { a.CounterSequence = math.MaxUint64; b.CounterSequence = 1 }},
		{"missing_window", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { b.CounterWindow = nil }},
		{"negative", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { a.CounterWindow.StartNS = -1 }},
		{"inverted", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { b.CounterWindow.EndNS = b.CounterWindow.StartNS - 1 }},
		{"overlap", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { b.CounterWindow.StartNS = a.CounterWindow.EndNS - 1 }},
		{"touch", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { b.CounterWindow.StartNS = a.CounterWindow.EndNS }},
		{"backwards", "counter_windows_unverified", func(a, b *ManagedLinkEvidence) { b.CounterWindow = &BootTimeWindow{StartNS: 1, EndNS: 2} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := ratePair()
			tc.change(a, b)
			got := DeriveLinkCounterInterval(a, b)
			if got.State != "unknown" || got.Reason != tc.reason {
				t.Fatalf("%+v", got)
			}
			assertNoRates(t, got)
		})
	}
	a, b := ratePair()
	a.CounterSequence, b.CounterSequence = math.MaxUint64-1, math.MaxUint64
	// Long intervals are averages, not arbitrarily rejected. Extreme
	// nonnegative int64 clock values do not overflow midpoint arithmetic.
	a.CounterWindow = &BootTimeWindow{StartNS: 0, EndNS: 1}
	b.CounterWindow = &BootTimeWindow{StartNS: 2, EndNS: math.MaxInt64}
	got := DeriveLinkCounterInterval(a, b)
	if got.State != "estimated" || got.Elapsed == nil || got.Elapsed.MinNS != 1 || got.Elapsed.MaxNS != math.MaxInt64 ||
		got.Elapsed.EstimateNS != 1+(math.MaxInt64-1)/2 || got.Ingress.Bytes.PerSecond == nil || math.IsInf(*got.Ingress.Bytes.MaxPerSecond, 0) {
		t.Fatalf("%+v", got)
	}
}
