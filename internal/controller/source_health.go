package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exact source selection, not a "latest" read by receipt order or Agent
// wall time. It addresses existing raw history in a single indexed lookup.
type SourceObservationQuery struct {
	Node, Epoch, Resource, Stream string
	Sequence                      int64
	PayloadSHA256                 string
}

type SourceObservationAssessment struct {
	Query                     SourceObservationQuery
	Reference                 CounterObservationRef
	Observation               evidence.TelemetrySample
	Source                    evidence.SourceFreshness
	Receipt                   evidence.ReceiptFreshness
	NodeEnrolled, NodeRevoked bool
}

// ReadSourceObservation independently qualifies source and receipt age.
// It neither chooses a current observation nor proves that no subsequent
// event occurred. Legacy records and other clock incarnations stay usable
// as history without fabricating freshness or rejecting ingestion.
func (s *Store) ReadSourceObservation(ctx context.Context, q SourceObservationQuery, sourceMaxAge, receiptMaxAge time.Duration) (SourceObservationAssessment, error) {
	if !protocol.ValidID(q.Node) || q.Epoch != s.epoch || protocol.TelemetryKind(q.Resource) == "" ||
		!protocol.ValidID(q.Stream) || q.Sequence <= 0 || !protocol.ValidDigest(q.PayloadSHA256) || sourceMaxAge <= 0 || receiptMaxAge <= 0 {
		return SourceObservationAssessment{}, diagnostic.Known("source_health.validate", "validation", errors.New("exact observation identity, current epoch and positive age policies required"))
	}
	switch protocol.TelemetryKind(q.Resource) {
	case protocol.TelemetrySTL:
		return readSourceObservation[evidence.ManagedLinkEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	case protocol.TelemetryFRP:
		return readSourceObservation[evidence.ManagedFRPEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	case protocol.TelemetryBackhaul:
		return readSourceObservation[evidence.ManagedBackhaulEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	case protocol.TelemetryRoute:
		return readSourceObservation[evidence.ManagedRouteEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	case protocol.TelemetryProbe:
		return readSourceObservation[evidence.ProbeEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	case protocol.TelemetryCapabilities:
		return readSourceObservation[evidence.CapabilityEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	default:
		return readSourceObservation[evidence.NodeResourceEvidence](ctx, s, q, sourceMaxAge, receiptMaxAge)
	}
}

func readSourceObservation[T evidence.TelemetrySample](ctx context.Context, s *Store, q SourceObservationQuery, sourceMaxAge, receiptMaxAge time.Duration) (SourceObservationAssessment, error) {
	return readSourceObservationFrom[T](ctx, s, s.db, q, sourceMaxAge, receiptMaxAge)
}

func readSourceObservationFrom[T evidence.TelemetrySample](ctx context.Context, s *Store, reader rowReader, q SourceObservationQuery, sourceMaxAge, receiptMaxAge time.Duration) (SourceObservationAssessment, error) {
	out := SourceObservationAssessment{Query: q}
	ref := CounterObservationRef{Stream: q.Stream, Sequence: q.Sequence}
	var raw []byte
	var receiptClock string
	var dbNow time.Time
	err := reader.QueryRow(ctx, `SELECT o.received_at,o.payload,o.payload_sha256,COALESCE(o.receipt_clock,''),clock_timestamp(),n.enrolled,n.revoked
FROM telemetry_observations o JOIN nodes n ON n.id=o.node
WHERE o.node=$1 AND o.epoch=$2 AND o.stream=$3 AND o.sequence=$4 AND o.resource=$5`,
		q.Node, q.Epoch, q.Stream, q.Sequence, q.Resource).Scan(&ref.ReceivedAt, &raw, &ref.PayloadSHA256, &receiptClock, &dbNow, &out.NodeEnrolled, &out.NodeRevoked)
	if err != nil {
		return SourceObservationAssessment{}, diagnostic.Wrap("source_health.read_exact_observation", err)
	}
	return qualifySourceObservation[T](ctx, s, out, ref, raw, receiptClock, dbNow, sourceMaxAge, receiptMaxAge)
}

func qualifySourceObservation[T evidence.TelemetrySample](ctx context.Context, s *Store, out SourceObservationAssessment, ref CounterObservationRef, raw []byte, receiptClock string, dbNow time.Time, sourceMaxAge, receiptMaxAge time.Duration) (SourceObservationAssessment, error) {
	var now int64
	var clockOK bool
	if s.sourceClock != nil {
		now, clockOK = s.sourceClock.now()
	}
	return qualifySourceObservationAt[T](ctx, s, out, ref, raw, receiptClock, dbNow, sourceMaxAge, receiptMaxAge, now, clockOK)
}

// The retained-selection reader captures one elapsed-clock evaluation
// instant before traversing history. Every selected candidate is
// qualified against that same instant, not its position in the read loop.
func qualifySourceObservationAt[T evidence.TelemetrySample](ctx context.Context, s *Store, out SourceObservationAssessment, ref CounterObservationRef, raw []byte, receiptClock string, dbNow time.Time, sourceMaxAge, receiptMaxAge time.Duration, now int64, clockOK bool) (SourceObservationAssessment, error) {
	q := out.Query
	if ref.PayloadSHA256 != q.PayloadSHA256 {
		return SourceObservationAssessment{}, diagnostic.Known("source_health.verify_publication", "integrity", errors.New("exact observation digest mismatch"))
	}
	v, err := evidence.DecodeRetainedObservation[T](q.Node, q.Epoch, q.Resource, ref, raw)
	if err != nil {
		return SourceObservationAssessment{}, err
	}
	id, err := evidence.TelemetrySampleIdentity(v)
	if err != nil {
		return SourceObservationAssessment{}, err
	}
	before, after := s.sourceClockBounds(q, id.SourceAnchor, receiptClock)
	out.Source, err = evidence.AssessSourceFreshness(now, clockOK, before, after, sourceMaxAge)
	if err != nil {
		return SourceObservationAssessment{}, err
	}
	out.Receipt, err = evidence.AssessReceiptFreshness(ref.ReceivedAt, dbNow, receiptMaxAge)
	if err != nil {
		return SourceObservationAssessment{}, err
	}
	out.Reference, out.Observation = ref, v
	return out, ctx.Err()
}

// Verify exactly the same proof domains for single-publication freshness
// and retained ordering. Consumers independently qualify the clock bounds.
func (s *Store) sourceClockBounds(q SourceObservationQuery, anchor protocol.SourceAnchor, receiptClock string) (before, after *int64) {
	if ns, ok := s.sourceClock.verify(string(anchor), pollClockScope(q.Node, q.Epoch)...); ok {
		before = &ns
	}
	if ns, ok := s.sourceClock.verify(receiptClock, receiptClockScope(q.Node, q.Epoch, q.Resource, q.Stream, q.Sequence, q.PayloadSHA256)...); ok {
		after = &ns
	}
	return
}

type RuntimeObservationHealth struct {
	SourceObservationAssessment
	Local                               evidence.LocalRuntimeAssessment
	RecentLocalState, RecentLocalReason string
}

// ReadRuntimeObservationHealth qualifies a specific local observation
// against the caller's exact expected intent. It does not select a current
// revision, establish peer/service health, or authorize any action.
func (s *Store) ReadRuntimeObservationHealth(ctx context.Context, e evidence.RuntimeExpectation, q SourceObservationQuery, sourceMaxAge, receiptMaxAge time.Duration) (RuntimeObservationHealth, error) {
	if err := e.Validate(); err != nil || q.Node != e.Node || q.Epoch != e.Epoch || q.Resource != e.Resource {
		return RuntimeObservationHealth{}, diagnostic.Known("source_health.validate_expectation", "validation", errors.New("matching exact runtime expectation required"))
	}
	v, err := s.ReadSourceObservation(ctx, q, sourceMaxAge, receiptMaxAge)
	if err != nil {
		return RuntimeObservationHealth{}, err
	}
	return assessRuntimeObservation(v, e)
}

func assessRuntimeObservation(v SourceObservationAssessment, e evidence.RuntimeExpectation) (RuntimeObservationHealth, error) {
	var err error
	out := RuntimeObservationHealth{SourceObservationAssessment: v, RecentLocalState: "unknown", RecentLocalReason: "source_freshness_unqualified"}
	switch sample := v.Observation.(type) {
	case evidence.ManagedLinkEvidence:
		out.Local, err = evidence.AssessSTLLocalRuntime(sample, e)
	case evidence.ManagedBackhaulEvidence:
		out.Local, err = evidence.AssessBackhaulLocalRuntime(sample, e)
	case evidence.ManagedFRPEvidence:
		out.Local, err = evidence.AssessFRPLocalRuntime(sample, e)
	}
	if err != nil {
		return RuntimeObservationHealth{}, err
	}
	switch {
	case v.NodeRevoked:
		out.RecentLocalReason = "node_revoked"
	case !v.NodeEnrolled:
		out.RecentLocalReason = "node_not_enrolled"
	case v.Source.State == "recent":
		out.RecentLocalState, out.RecentLocalReason = out.Local.State, out.Local.Reason
	}
	return out, nil
}
