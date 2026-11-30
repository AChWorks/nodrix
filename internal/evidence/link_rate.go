package evidence

import (
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// CounterRate is an estimate of the local interface count per second
// (bytes/s, packets/s or errors/s, according to the containing field).
// Bounds reflect the two acquisition windows, conditional on continuous
// counters; they are not confidence intervals or receiver goodput.
type CounterRate struct {
	State        string
	Reason       string
	Delta        *uint64
	PerSecond    *float64
	MinPerSecond *float64
	MaxPerSecond *float64
}

type DirectionRates struct {
	Bytes   CounterRate
	Packets CounterRate
	Errors  CounterRate
}

// ElapsedBounds preserves the possible time between two counter reads.
// A native inventory's exact acquisition instant is not known.
type ElapsedBounds struct {
	MinNS      int64
	EstimateNS int64
	MaxNS      int64
}

// LinkCounterInterval summarizes two adjacent observations of one local
// attachment. Retain the original samples for full identity and acquisition
// provenance. Wall times are diagnostic; the rate uses only boot-clock time.
// "inferred" continuity cannot exclude unseen external interface recreation,
// resets followed by growth, or multiple wraps between reads.
type LinkCounterInterval struct {
	Node               string
	Epoch              string
	Resource           string
	Series             string
	FromSequence       uint64
	ToSequence         uint64
	FromObservedAt     time.Time
	ToObservedAt       time.Time
	State              string
	Reason             string
	Continuity         string
	WallClockRegressed bool
	Elapsed            *ElapsedBounds
	Ingress            DirectionRates
	Egress             DirectionRates
}

func unknownDirection(reason string) DirectionRates {
	x := CounterRate{State: "unknown", Reason: reason}
	return DirectionRates{Bytes: x, Packets: x, Errors: x}
}

func linkSampleIdentity(s *ManagedLinkEvidence) bool {
	return s != nil && s.LocalState == "verified" && s.Reason == "" &&
		protocol.ValidID(s.Node) && protocol.ValidID(s.Epoch) &&
		strings.HasPrefix(s.Resource, "stl:") && protocol.ValidSTLLinkID(strings.TrimPrefix(s.Resource, "stl:")) &&
		s.Fence != nil && *s.Fence >= 0 && protocol.ValidDigest(s.SpecSHA256) &&
		s.CounterSeries != "" && s.CounterSequence > 0 && s.BootID != "" && s.NetworkNamespace != "" &&
		s.Backend != "" && s.Local != "" && s.Peer != "" &&
		s.Reading != nil && s.Reading.Source == engine.LinuxStats64Source &&
		protocol.ValidDigest(s.Reading.ArtifactSHA256) && s.Reading.Interface != "" && s.Reading.IfIndex > 0
}

func sameLinkCounterIdentity(a, b *ManagedLinkEvidence) bool {
	return a.Node == b.Node && a.Epoch == b.Epoch && a.Resource == b.Resource &&
		*a.Fence == *b.Fence && a.SpecSHA256 == b.SpecSHA256 &&
		a.CounterSeries == b.CounterSeries && a.BootID == b.BootID &&
		a.NetworkNamespace == b.NetworkNamespace &&
		a.Backend == b.Backend && a.Local == b.Local && a.Peer == b.Peer &&
		a.Reading.Source == b.Reading.Source && a.Reading.ArtifactSHA256 == b.Reading.ArtifactSHA256 &&
		a.Reading.Interface == b.Reading.Interface && a.Reading.IfIndex == b.Reading.IfIndex
}

func elapsedBounds(a, b *BootTimeWindow) *ElapsedBounds {
	if a == nil || b == nil || a.StartNS < 0 || b.StartNS < 0 ||
		a.EndNS < a.StartNS || b.EndNS < b.StartNS || b.StartNS <= a.EndNS {
		return nil
	}
	min, max := b.StartNS-a.EndNS, b.EndNS-a.StartNS
	return &ElapsedBounds{MinNS: min, EstimateNS: min + (max-min)/2, MaxNS: max}
}

func decreased(a, b *uint64) bool {
	return a != nil && b != nil && *b < *a
}

func directionDecreased(a, b engine.DirectionCounters) bool {
	return decreased(a.Bytes, b.Bytes) || decreased(a.Packets, b.Packets) || decreased(a.Errors, b.Errors)
}

func deriveCounter(a, b *uint64, elapsed *ElapsedBounds, discontinuity bool) CounterRate {
	if decreased(a, b) {
		return CounterRate{State: "discontinuity", Reason: "counter_decreased_reset_or_wrap"}
	}
	if a == nil || b == nil {
		return CounterRate{State: "unknown", Reason: "counter_unavailable"}
	}
	if discontinuity {
		return CounterRate{State: "discontinuity", Reason: "sibling_counter_decreased"}
	}
	// Subtract integers first: nearby uint64 values above 2^53 must
	// retain their exact difference, not be rounded to the same float.
	delta := *b - *a
	rate := func(ns int64) float64 { return float64(delta) * float64(time.Second) / float64(ns) }
	estimate, min, max := rate(elapsed.EstimateNS), rate(elapsed.MaxNS), rate(elapsed.MinNS)
	return CounterRate{State: "estimated", Delta: &delta, PerSecond: &estimate, MinPerSecond: &min, MaxPerSecond: &max}
}

func deriveDirection(a, b engine.DirectionCounters, e *ElapsedBounds, discontinuity bool) DirectionRates {
	return DirectionRates{
		Bytes:   deriveCounter(a.Bytes, b.Bytes, e, discontinuity),
		Packets: deriveCounter(a.Packets, b.Packets, e, discontinuity),
		Errors:  deriveCounter(a.Errors, b.Errors, e, discontinuity),
	}
}

func anyRate(d DirectionRates) bool {
	return d.Bytes.Delta != nil || d.Packets.Delta != nil || d.Errors.Delta != nil
}

// DeriveLinkCounterInterval never performs IO or modifies observations.
// It cannot interpolate missing readings, infer a rollover modulus, or
// determine peer health. Feed every acquisition (including gaps) to the
// eventual history consumer. The sample sequence also detects omitted or
// repeated qualified reads from this process-local series. No fixed cadence
// or maximum interval is imposed; rates average the entire bounded interval.
func DeriveLinkCounterInterval(previous, current *ManagedLinkEvidence) LinkCounterInterval {
	out := LinkCounterInterval{State: "unknown", Continuity: "unknown"}
	if previous != nil {
		out.FromSequence, out.FromObservedAt = previous.CounterSequence, previous.ObservedAt
	}
	if current != nil {
		out.Node, out.Epoch, out.Resource, out.Series = current.Node, current.Epoch, current.Resource, current.CounterSeries
		out.ToSequence, out.ToObservedAt = current.CounterSequence, current.ObservedAt
	}
	unavailable := func(reason string) LinkCounterInterval {
		out.Reason = reason
		out.Ingress, out.Egress = unknownDirection(reason), unknownDirection(reason)
		return out
	}
	if previous == nil || current == nil {
		return unavailable("sample_missing")
	}
	out.WallClockRegressed = previous.ObservedAt.Before(previous.StartedAt) ||
		current.ObservedAt.Before(current.StartedAt) || current.ObservedAt.Before(previous.ObservedAt)
	if !linkSampleIdentity(previous) || !linkSampleIdentity(current) {
		return unavailable("sample_identity_unverified")
	}
	if !sameLinkCounterIdentity(previous, current) {
		out.State, out.Continuity = "discontinuity", "discontinuity"
		return unavailable("counter_identity_changed")
	}
	// Avoid uint64 overflow and reject duplicates, reverse order, or a
	// skipped acquisition even if the available windows are ordered.
	if current.CounterSequence <= previous.CounterSequence ||
		current.CounterSequence-previous.CounterSequence != 1 {
		return unavailable("samples_not_adjacent")
	}
	out.Elapsed = elapsedBounds(previous.CounterWindow, current.CounterWindow)
	if out.Elapsed == nil {
		return unavailable("counter_windows_unverified")
	}
	a, b := previous.Reading, current.Reading
	discontinuity := directionDecreased(a.Ingress, b.Ingress) || directionDecreased(a.Egress, b.Egress)
	out.Ingress = deriveDirection(a.Ingress, b.Ingress, out.Elapsed, discontinuity)
	out.Egress = deriveDirection(a.Egress, b.Egress, out.Elapsed, discontinuity)
	if discontinuity {
		out.State, out.Continuity, out.Reason = "discontinuity", "discontinuity", "counter_decreased_reset_or_wrap"
	} else if anyRate(out.Ingress) || anyRate(out.Egress) {
		out.State, out.Continuity = "estimated", "inferred"
	} else {
		out.Reason = "counters_unavailable"
	}
	return out
}
