package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ObservationRef identifies original committed bytes, not a re-encoding.
// Scope is owned by the containing retained snapshot.
type ObservationRef struct {
	Stream        string
	Sequence      int64
	PayloadSHA256 string
	ReceivedAt    time.Time
}

// PublicationProvenance is a cheap immutable reference view, shared by
// the source, its qualified analysis and each evaluation. It preserves
// scope and first receipt without duplicating the raw inventory or
// creating a durable incident identity.
type PublicationProvenance struct {
	node, epoch, resource string
	references            []ObservationRef
}

func (p PublicationProvenance) Scope() (node, epoch, resource string) {
	return p.node, p.epoch, p.resource
}
func (p PublicationProvenance) Len() int { return len(p.references) }
func (p PublicationProvenance) Reference(i int) (ObservationRef, bool) {
	if i < 0 || i >= len(p.references) {
		return ObservationRef{}, false
	}
	return p.references[i], true
}
func (s RetainedSnapshot[T]) Provenance() PublicationProvenance {
	if s.data == nil {
		return PublicationProvenance{}
	}
	return PublicationProvenance{s.data.node, s.data.epoch, s.data.resource, s.data.references}
}

type retainedData[T TelemetrySample] struct {
	node, epoch, resource string
	samples               []T
	references            []ObservationRef
	sealed                bool
}

// RetainedBuilder is a single-producer construction handle, used serially
// before publication. Copies share the same one-way seal. Append decodes
// verified bytes directly into private ownership, with no input aliases.
type RetainedBuilder[T TelemetrySample] struct{ data *retainedData[T] }

// RetainedSnapshot owns the decoded observations and publication references.
// Sealed contents are read-only and can be evaluated concurrently; detached
// inspection cannot mutate them. Neither needs another PostgreSQL read.
type RetainedSnapshot[T TelemetrySample] struct{ data *retainedData[T] }

func NewRetainedBuilder[T TelemetrySample](node, epoch, resource string) RetainedBuilder[T] {
	return RetainedBuilder[T]{&retainedData[T]{node: node, epoch: epoch, resource: resource, samples: []T{}, references: []ObservationRef{}}}
}
func (b RetainedBuilder[T]) Append(ref ObservationRef, raw []byte) error {
	if b.data == nil || b.data.sealed {
		return errors.New("retained snapshot builder unavailable or sealed")
	}
	sample, err := DecodeRetainedObservation[T](b.data.node, b.data.epoch, b.data.resource, ref, raw)
	if err != nil {
		return err
	}
	b.data.samples = append(b.data.samples, sample)
	b.data.references = append(b.data.references, ref)
	return nil
}

func verifyRetainedDigest(ref ObservationRef, raw []byte) error {
	digest := sha256.Sum256(raw)
	var encoded [sha256.Size * 2]byte
	hex.Encode(encoded[:], digest[:])
	if string(encoded[:]) != ref.PayloadSHA256 {
		return diagnostic.Known("counter_history.verify_digest", "integrity", errors.New("retained observation payload digest mismatch"))
	}
	return nil
}

func verifyRetainedScope(node, epoch, resource string, id TelemetryIdentity, kind string) error {
	if kind == "" || kind != protocol.TelemetryKind(resource) || id.Node != node || id.Epoch != epoch || id.Resource != resource {
		return diagnostic.Known("counter_history.verify_scope", "integrity", errors.New("retained observation scope mismatch"))
	}
	return nil
}

// DecodeRetainedIdentity verifies the exact bytes and their common
// acquisition/scope projection. Admission has already validated the
// typed observation. A selection-only reader need not allocate or
// certify every historical engine inventory. Decode the selected
// publication fully before interpreting its local runtime components.
func DecodeRetainedIdentity(node, epoch, resource string, ref ObservationRef, raw []byte) (TelemetryIdentity, error) {
	var id TelemetryIdentity
	if err := verifyRetainedDigest(ref, raw); err != nil {
		return id, err
	}
	// Node acquisition is serialized independently of managed engine reads.
	// The node collector assigns this pair before sampling, not at delivery.
	var header struct {
		*TelemetryIdentity
		Series   string `json:"counter_series"`
		Sequence uint64 `json:"counter_sequence"`
	}
	header.TelemetryIdentity = &id
	var dst any = &id
	if resource == protocol.TelemetryNodeResource {
		dst = &header
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return TelemetryIdentity{}, diagnostic.Wrap("counter_history.decode_observation", err)
	}
	if err := verifyRetainedScope(node, epoch, resource, id, protocol.TelemetryKind(id.Resource)); err != nil {
		return TelemetryIdentity{}, err
	}
	if resource == protocol.TelemetryNodeResource {
		order := protocol.RuntimeOrder{Series: header.Series, Sequence: header.Sequence}
		if order.Valid() {
			id.RuntimeOrder = order
		}
	}
	if err := id.validateTime(); err != nil {
		return TelemetryIdentity{}, diagnostic.Known("runtime_selection.decode_identity", "integrity", err)
	}
	return id, nil
}

// DecodeRetainedObservation verifies the exact bytes and typed scope.
// A single-publication consumer owns its new value without copying an
// entire history or publishing a mutable view of a sealed snapshot.
func DecodeRetainedObservation[T TelemetrySample](node, epoch, resource string, ref ObservationRef, raw []byte) (T, error) {
	var sample T
	if err := verifyRetainedDigest(ref, raw); err != nil {
		return sample, err
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		return sample, diagnostic.Wrap("counter_history.decode_observation", err)
	}
	id, kind := sampleIdentity(sample)
	if err := verifyRetainedScope(node, epoch, resource, id, kind); err != nil {
		return sample, err
	}
	return sample, nil
}
func (b RetainedBuilder[T]) Seal() RetainedSnapshot[T] {
	if b.data == nil {
		return RetainedSnapshot[T]{}
	}
	if !b.data.sealed {
		b.data.sealed = true
	}
	return RetainedSnapshot[T](b)
}
func (s RetainedSnapshot[T]) Len() int {
	if s.data == nil {
		return 0
	}
	return len(s.data.samples)
}
func (s RetainedSnapshot[T]) Reference(i int) (ObservationRef, bool) {
	return s.Provenance().Reference(i)
}
func (s RetainedSnapshot[T]) References() []ObservationRef {
	if s.data == nil {
		return nil
	}
	return slices.Clone(s.data.references)
}
func (s RetainedSnapshot[T]) Observation(i int) (T, bool) {
	if i < 0 || i >= s.Len() {
		var zero T
		return zero, false
	}
	return cloneSample(s.data.samples[i]), true
}

// Observations is an explicit detached inspection view. Consumers
// needing a single row should use Observation; evaluation uses neither.
func (s RetainedSnapshot[T]) Observations() []T {
	if s.data == nil {
		return nil
	}
	out := make([]T, s.Len())
	for i, v := range s.data.samples {
		out[i] = cloneSample(v)
	}
	return out
}

// The existing derivation algorithms run once on the same owned source.
// Their standalone analytical output remains available for raw analytics;
// only the bound form can produce advisory decisions.
type QualifiedLinkHistory struct {
	source   RetainedSnapshot[ManagedLinkEvidence]
	analysis LinkCounterHistory
}

func QualifyLinkHistory(ctx context.Context, s RetainedSnapshot[ManagedLinkEvidence], r CounterRange) (QualifiedLinkHistory, error) {
	if s.data == nil || !s.data.sealed {
		return QualifiedLinkHistory{}, errors.New("sealed link source snapshot required")
	}
	v, err := AnalyzeLinkCounterHistory(ctx, s.data.samples, r)
	if err != nil {
		return QualifiedLinkHistory{}, err
	}
	return QualifiedLinkHistory{source: s, analysis: v}, nil
}
func (h QualifiedLinkHistory) Source() RetainedSnapshot[ManagedLinkEvidence] { return h.source }
func (h QualifiedLinkHistory) Analysis() LinkCounterHistory                  { return cloneLinkHistory(h.analysis) }
func (h QualifiedLinkHistory) Range() CounterRange                           { return h.analysis.queryRange }
func (h QualifiedLinkHistory) EvaluateIntervalThreshold(ctx context.Context, m CounterMetric, p ThresholdPolicy) (ThresholdTimeline, error) {
	if h.source.data == nil {
		return ThresholdTimeline{}, errors.New("qualified link snapshot required")
	}
	v, err := h.evaluateIntervalThreshold(ctx, m, p)
	if err != nil {
		return ThresholdTimeline{}, err
	}
	v.provenance = h.source.Provenance()
	return v, nil
}

type QualifiedNodeHistory struct {
	source   RetainedSnapshot[NodeResourceEvidence]
	analysis NodeResourceHistory
}

func QualifyNodeHistory(ctx context.Context, s RetainedSnapshot[NodeResourceEvidence], r *NodeCounterRange) (QualifiedNodeHistory, error) {
	if s.data == nil || !s.data.sealed {
		return QualifiedNodeHistory{}, errors.New("sealed node source snapshot required")
	}
	v, err := AnalyzeNodeResourceHistory(ctx, s.data.samples, r)
	if err != nil {
		return QualifiedNodeHistory{}, err
	}
	return QualifiedNodeHistory{source: s, analysis: v}, nil
}
func (h QualifiedNodeHistory) Source() RetainedSnapshot[NodeResourceEvidence] { return h.source }
func (h QualifiedNodeHistory) Analysis() NodeResourceHistory                  { return cloneNodeHistory(h.analysis) }
func (h QualifiedNodeHistory) Range() *NodeCounterRange {
	if h.analysis.queryRange == nil {
		return nil
	}
	r := h.analysis.queryRange.Clone()
	return &r
}

type GaugeThresholdResult struct {
	Assessments []ThresholdAssessment
	provenance  PublicationProvenance
}

func (v GaugeThresholdResult) Provenance() PublicationProvenance { return v.provenance }
func (h QualifiedNodeHistory) EvaluateGaugeThresholds(ctx context.Context, m GaugeMetric, p ThresholdPolicy) (GaugeThresholdResult, error) {
	if h.source.data == nil {
		return GaugeThresholdResult{}, errors.New("qualified node snapshot required")
	}
	v, err := h.evaluateGaugeThresholds(ctx, m, p)
	if err != nil {
		return GaugeThresholdResult{}, err
	}
	return GaugeThresholdResult{Assessments: v, provenance: h.source.Provenance()}, nil
}
func (h QualifiedNodeHistory) EvaluateIntervalThreshold(ctx context.Context, m NodeIntervalMetric, p ThresholdPolicy) (ThresholdTimeline, error) {
	if h.source.data == nil || h.analysis.queryRange == nil {
		return ThresholdTimeline{}, errors.New("qualified native node interval snapshot required")
	}
	v, err := h.evaluateIntervalThreshold(ctx, m, p)
	if err != nil {
		return ThresholdTimeline{}, err
	}
	v.provenance = h.source.Provenance()
	return v, nil
}
