package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// These methods evaluate one already-read history snapshot. A consumer
// can evaluate multiple policies/metrics without another DB query. The
// results are aligned to the original raw observation/reference indices;
// a query-local episode is not a persisted incident or delivery identity.
type GaugeThresholdEvaluation struct {
	Metric evidence.GaugeMetric
	Policy evidence.ThresholdPolicy
	evidence.GaugeThresholdResult
	DurationState string // not_measured for point gauges
}

func (h NodeResourceHistory) EvaluateGaugeThresholds(ctx context.Context, m evidence.GaugeMetric, p evidence.ThresholdPolicy) (GaugeThresholdEvaluation, error) {
	v, err := h.qualified.EvaluateGaugeThresholds(ctx, m, p)
	if err != nil {
		return GaugeThresholdEvaluation{}, diagnostic.Wrap("node_health.gauge_threshold", err)
	}
	return GaugeThresholdEvaluation{Metric: m, Policy: p, GaugeThresholdResult: v, DurationState: "not_measured"}, nil
}

type IntervalThresholdEvaluation[M any] struct {
	Metric   M
	Policy   evidence.ThresholdPolicy
	Timeline evidence.ThresholdTimeline
}

func (h NodeResourceHistory) EvaluateIntervalThreshold(ctx context.Context, m evidence.NodeIntervalMetric, p evidence.ThresholdPolicy) (IntervalThresholdEvaluation[evidence.NodeIntervalMetric], error) {
	v, err := h.qualified.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil {
		return IntervalThresholdEvaluation[evidence.NodeIntervalMetric]{}, diagnostic.Wrap("node_health.interval_threshold", err)
	}
	return IntervalThresholdEvaluation[evidence.NodeIntervalMetric]{Metric: m, Policy: p, Timeline: v}, nil
}
func (h CounterHistory) EvaluateIntervalThreshold(ctx context.Context, m evidence.CounterMetric, p evidence.ThresholdPolicy) (IntervalThresholdEvaluation[evidence.CounterMetric], error) {
	v, err := h.qualified.EvaluateIntervalThreshold(ctx, m, p)
	if err != nil {
		return IntervalThresholdEvaluation[evidence.CounterMetric]{}, diagnostic.Wrap("link_health.interval_threshold", err)
	}
	return IntervalThresholdEvaluation[evidence.CounterMetric]{Metric: m, Policy: p, Timeline: v}, nil
}

// RuntimeHealthHistory is a passive historical assessment for one exact
// expected managed revision, not a new current-health oracle. It retains
// each publication separately; neither receipt order nor Agent wall
// timestamps certify which observation represents the present state.
type RuntimeHealthObservation struct {
	Reference   CounterObservationRef
	Observation evidence.TelemetrySample
	Local       evidence.LocalRuntimeAssessment
	Receipt     evidence.ReceiptFreshness
}
type RuntimeHealthHistory struct {
	Expectation   evidence.RuntimeExpectation
	ReceiptMaxAge time.Duration
	SnapshotAt    time.Time
	Streams       []TelemetryStreamState
	Observations  []RuntimeHealthObservation
}

func (s *Store) ReadRuntimeHealthHistory(ctx context.Context, e evidence.RuntimeExpectation, maxReceiptAge time.Duration) (RuntimeHealthHistory, error) {
	if err := e.Validate(); err != nil {
		return RuntimeHealthHistory{}, diagnostic.Known("runtime_health.validate_expectation", "validation", err)
	}
	if e.Epoch != s.epoch || maxReceiptAge <= 0 {
		return RuntimeHealthHistory{}, diagnostic.Known("runtime_health.validate_scope", "validation", errors.New("current epoch and positive receipt-age policy required"))
	}
	switch protocol.TelemetryKind(e.Resource) {
	case protocol.TelemetrySTL:
		return readRuntimeHealth(ctx, s, e, maxReceiptAge, evidence.AssessSTLLocalRuntime)
	case protocol.TelemetryBackhaul:
		return readRuntimeHealth(ctx, s, e, maxReceiptAge, evidence.AssessBackhaulLocalRuntime)
	case protocol.TelemetryFRP:
		return readRuntimeHealth(ctx, s, e, maxReceiptAge, evidence.AssessFRPLocalRuntime)
	default:
		return RuntimeHealthHistory{}, diagnostic.Known("runtime_health.validate_kind", "validation", errors.New("unsupported local runtime observation kind"))
	}
}
func readRuntimeHealth[T evidence.TelemetrySample](ctx context.Context, s *Store, e evidence.RuntimeExpectation, maxAge time.Duration,
	assess func(T, evidence.RuntimeExpectation) (evidence.LocalRuntimeAssessment, error)) (RuntimeHealthHistory, error) {
	snapshot, err := readCounterSnapshot[T](ctx, s, e.Node, e.Resource)
	if err != nil {
		return RuntimeHealthHistory{}, err
	}
	out := RuntimeHealthHistory{Expectation: e, ReceiptMaxAge: maxAge, SnapshotAt: snapshot.SnapshotAt, Streams: snapshot.Streams, Observations: make([]RuntimeHealthObservation, snapshot.Source.Len())}
	for i := 0; i < snapshot.Source.Len(); i++ {
		if err := ctx.Err(); err != nil {
			return RuntimeHealthHistory{}, err
		}
		v, _ := snapshot.Source.Observation(i)
		local, err := assess(v, e)
		if err != nil {
			return RuntimeHealthHistory{}, diagnostic.Wrap("runtime_health.assess", err)
		}
		ref, _ := snapshot.Source.Reference(i)
		receipt, err := evidence.AssessReceiptFreshness(ref.ReceivedAt, snapshot.SnapshotAt, maxAge)
		if err != nil {
			return RuntimeHealthHistory{}, diagnostic.Wrap("runtime_health.receipt_freshness", err)
		}
		out.Observations[i] = RuntimeHealthObservation{Reference: ref, Observation: v, Local: local, Receipt: receipt}
	}
	return out, ctx.Err()
}
