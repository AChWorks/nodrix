package evidence

import (
	"context"
	"errors"
)

// IncidentEndpoint binds the native window to the exact first-receipt
// publication, not a query-local index or a re-encoded sample.
type IncidentEndpoint struct {
	Reference      ObservationRef
	Window         BootTimeWindow
	NativeSeries   string
	NativeSequence uint64
}

func SamePublication(a, b ObservationRef) bool {
	return a.Stream == b.Stream && a.Sequence == b.Sequence &&
		a.PayloadSHA256 == b.PayloadSHA256 && a.ReceivedAt.Equal(b.ReceivedAt)
}
func (a IncidentEndpoint) Same(b IncidentEndpoint) bool {
	return a.Window == b.Window && a.NativeSeries == b.NativeSeries && a.NativeSequence == b.NativeSequence && SamePublication(a.Reference, b.Reference)
}

// IncidentEdge is a detached, qualified interval classification. Known
// identity does not imply an unambiguous threshold or proven continuity.
type IncidentEdge struct {
	From, To      IncidentEndpoint
	State, Reason string
	IdentityKnown bool
}

// IncidentEvidence is the immutable internal view of one exact qualified
// history. It reuses the threshold edge builder and native ordering.
type IncidentEvidence struct {
	source         PublicationProvenance
	dispositions   []SampleDisposition
	edges          []thresholdEdge
	order          []int
	nativeIdentity func(int) (string, uint64)
}

func buildIncidentEvidence(ctx context.Context, source PublicationProvenance, dispositions []SampleDisposition, edges []thresholdEdge, nativeIdentity func(int) (string, uint64)) (IncidentEvidence, error) {
	order, err := qualifiedThresholdOrder(ctx, edges)
	if err != nil {
		return IncidentEvidence{}, err
	}
	if len(dispositions) != source.Len() {
		return IncidentEvidence{}, errors.New("incident evidence alignment mismatch")
	}
	return IncidentEvidence{source, dispositions, edges, order, nativeIdentity}, nil
}

func (h QualifiedLinkHistory) IncidentEvidence(ctx context.Context, m CounterMetric, p ThresholdPolicy) (IncidentEvidence, error) {
	if h.source.data == nil {
		return IncidentEvidence{}, errors.New("qualified link snapshot required")
	}
	edges, _, err := h.intervalThresholdEdges(ctx, m, p)
	if err != nil {
		return IncidentEvidence{}, err
	}
	return buildIncidentEvidence(ctx, h.source.Provenance(), h.analysis.Samples, edges, func(i int) (string, uint64) {
		sample := &h.source.data.samples[i]
		return sample.CounterSeries, sample.CounterSequence
	})
}
func (h QualifiedNodeHistory) IncidentEvidence(ctx context.Context, m NodeIntervalMetric, p ThresholdPolicy) (IncidentEvidence, error) {
	if h.source.data == nil || h.analysis.queryRange == nil {
		return IncidentEvidence{}, errors.New("qualified native node interval snapshot required")
	}
	edges, _, err := h.intervalThresholdEdges(ctx, m, p)
	if err != nil {
		return IncidentEvidence{}, err
	}
	var dispositions []SampleDisposition
	if m.CPU != "" {
		dispositions = h.analysis.CPU.Samples
	} else {
		dispositions = h.analysis.Network.Samples
	}
	return buildIncidentEvidence(ctx, h.source.Provenance(), dispositions, edges, func(i int) (string, uint64) {
		sample := &h.source.data.samples[i]
		return sample.CounterSeries, sample.CounterSequence
	})
}

func (v IncidentEvidence) Len() int { return len(v.order) }
func (v IncidentEvidence) Edge(i int) IncidentEdge {
	e := v.edges[v.order[i]]
	a, _ := v.source.Reference(e.from)
	b, _ := v.source.Reference(e.to)
	as, aq := v.nativeIdentity(e.from)
	bs, bq := v.nativeIdentity(e.to)
	return IncidentEdge{
		From: IncidentEndpoint{a, *e.a, as, aq}, To: IncidentEndpoint{b, *e.b, bs, bq},
		State: e.assessment.State, Reason: e.assessment.Reason, IdentityKnown: e.identityKnown,
	}
}

// AnchorStatus revisits a previously processed interval using the full
// current retained inventory, including excluded and ambiguous pairs.
// A pruned prefix can retain its exact final anchor; missing or ambiguous
// final anchors cannot authorize continuation. A previously qualified
// interval whose exact endpoints are still retained must remain qualified.
func (v IncidentEvidence) AnchorStatus(ctx context.Context, prior IncidentEdge) (string, error) {
	from, to := -1, -1
	for i := 0; i < v.source.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		ref, _ := v.source.Reference(i)
		if SamePublication(ref, prior.From.Reference) {
			from = i
		}
		if SamePublication(ref, prior.To.Reference) {
			to = i
		}
	}
	if to < 0 {
		return "anchor_not_retained", nil
	}
	if v.dispositions[to].Domain != "selected" || v.dispositions[to].Predecessor == "ambiguous" {
		return "anchor_ambiguous", nil
	}
	if from < 0 {
		return "prefix_not_retained", nil
	}
	for _, e := range v.edges {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if e.from == from && e.to == to {
			if e.exclusion == "" && e.identityKnown && e.assessment.State == prior.State {
				return "retained", nil
			}
			return "anchor_no_longer_qualified", nil
		}
	}
	return "anchor_no_longer_qualified", nil
}

// IncidentElapsed uses the same telescoping native-window calculation as
// the retrospective evaluator. It never sums interior uncertainty twice.
func IncidentElapsed(first, last IncidentEndpoint) *ElapsedBounds {
	return elapsedBounds(&first.Window, &last.Window)
}
