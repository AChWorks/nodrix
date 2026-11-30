package evidence

import (
	"context"
	"errors"
	"math"
	"math/big"
	"sort"
	"strconv"
	"time"
)

// ThresholdPolicy is explicit caller policy, not admission or action policy.
// Direction high enters at >= Trigger and clears at < Recover; low enters
// at <= Trigger and clears at > Recover. Equal thresholds disable the
// hysteresis band without overlapping entry and recovery predicates.
// Durations concern consecutive *interval averages*, not proof that the
// instantaneous signal stayed on one side of a threshold.
type ThresholdPolicy struct {
	Direction           string
	Trigger, Recover    float64
	OpenFor, RecoverFor time.Duration
	Severity            string
}

func (p ThresholdPolicy) Validate() error {
	finite := func(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }
	if !finite(p.Trigger) || !finite(p.Recover) || p.OpenFor < 0 || p.RecoverFor < 0 || p.Severity == "" {
		return errors.New("finite thresholds, nonnegative durations and explicit severity required")
	}
	if p.Direction == "high" && p.Recover <= p.Trigger || p.Direction == "low" && p.Recover >= p.Trigger {
		return nil
	}
	return errors.New("threshold direction and recovery boundary disagree")
}

type ThresholdAssessment struct {
	State, Reason, Unit string
	Estimate, Min, Max  *float64
}

// Compare exact ratios from qualified derived operands, not rounded
// displayed percentages/rates. Decimal spelling of the policy float is
// the threshold contract (e.g. 0.8 is exactly 4/5).
type metricBand struct {
	unit               string
	estimate, min, max *big.Rat
}

func exactRatio(n, d *big.Int) *big.Rat {
	if n == nil || d == nil || n.Sign() < 0 || d.Sign() <= 0 {
		return nil
	}
	return new(big.Rat).SetFrac(n, d)
}
func decimalThreshold(v float64) *big.Rat {
	r, _ := new(big.Rat).SetString(strconv.FormatFloat(v, 'g', -1, 64))
	return r
}
func scalarBand(n, d *big.Int, unit string) *metricBand {
	r := exactRatio(n, d)
	if r == nil {
		return nil
	}
	return &metricBand{unit, r, r, r}
}
func rateBand(r CounterRate, e *ElapsedBounds, unit string) *metricBand {
	if r.State != "estimated" || r.Delta == nil || e == nil || e.MinNS <= 0 || e.EstimateNS < e.MinNS || e.MaxNS < e.EstimateNS {
		return nil
	}
	n := new(big.Int).Mul(new(big.Int).SetUint64(*r.Delta), big.NewInt(int64(time.Second)))
	return &metricBand{unit, exactRatio(n, big.NewInt(e.EstimateNS)), exactRatio(n, big.NewInt(e.MaxNS)), exactRatio(n, big.NewInt(e.MinNS))}
}
func unknownThreshold(unit, reason string) ThresholdAssessment {
	return ThresholdAssessment{State: "unknown", Reason: reason, Unit: unit}
}

// Compile once per policy evaluation, not once per retained interval.
type thresholdComparison struct {
	direction        string
	trigger, recover *big.Rat
}

func compileThreshold(p ThresholdPolicy) thresholdComparison {
	return thresholdComparison{p.Direction, decimalThreshold(p.Trigger), decimalThreshold(p.Recover)}
}
func (p thresholdComparison) assessBand(b *metricBand, unit, reason string) ThresholdAssessment {
	if b == nil {
		return unknownThreshold(unit, nonemptyReason(reason, "metric_unavailable"))
	}
	f := func(r *big.Rat) *float64 { v, _ := r.Float64(); return &v }
	out := ThresholdAssessment{State: "unknown", Reason: "threshold_uncertain", Unit: b.unit, Estimate: f(b.estimate), Min: f(b.min), Max: f(b.max)}
	trigger, recover := p.trigger, p.recover
	var breach, clear, hold bool
	if p.direction == "high" {
		breach = b.min.Cmp(trigger) >= 0
		clear = b.max.Cmp(recover) < 0
		hold = b.min.Cmp(recover) >= 0 && b.max.Cmp(trigger) < 0
	} else {
		breach = b.max.Cmp(trigger) <= 0
		clear = b.min.Cmp(recover) > 0
		hold = b.max.Cmp(recover) <= 0 && b.min.Cmp(trigger) > 0
	}
	switch {
	case breach:
		out.State, out.Reason = "breach", "threshold_met"
	case clear:
		out.State, out.Reason = "clear", "recovery_boundary_met"
	case hold:
		out.State, out.Reason = "hold", "hysteresis_band"
	}
	return out
}

// IncidentEpisode is a retrospective, query-local episode, not a
// durable incident ID, notification or live health state. Indices point
// into the exact retained snapshot. Missing evidence never resolves it.
type IncidentEpisode struct {
	FirstFrom, OpenedAt, LastEvidence int
	OpenElapsed                       ElapsedBounds
	RecoveryFrom, ResolvedAt          *int
	RecoveryElapsed                   *ElapsedBounds
	State                             string // open, recovery_pending, unconfirmed, resolved
	EvidenceGap                       bool
	UnconfirmedReason                 string
	UnconfirmedAt                     *int
}
type ThresholdInterval struct {
	From, To       int
	Elapsed        *ElapsedBounds
	Assessment     ThresholdAssessment
	Exclusion      string
	Decision       string // historical condition/pending/incident decision
	Episode        *int   // index into this result, not a durable identifier
	PendingElapsed *ElapsedBounds
}
type ThresholdTimeline struct {
	provenance          PublicationProvenance
	Intervals           []ThresholdInterval // aligned to existing analytical intervals
	Episodes            []IncidentEpisode
	LastWindow          *BootTimeWindow // most recent qualified metric endpoint in this query
	UnobservedTailMinNS *int64
	QualifiedIntervals  int
}

// Provenance resolves indices against the original immutable publication
// snapshot, even after a different history read or retention change.
func (v ThresholdTimeline) Provenance() PublicationProvenance { return v.provenance }

type thresholdEdge struct {
	from, to      int
	a, b          *BootTimeWindow
	elapsed       *ElapsedBounds
	assessment    ThresholdAssessment
	exclusion     string
	identityKnown bool
}
type thresholdRun struct {
	from, to   int
	start, end *BootTimeWindow
}

func extendRun(run *thresholdRun, e thresholdEdge) *thresholdRun {
	if run == nil || run.to != e.from {
		return &thresholdRun{e.from, e.to, e.a, e.b}
	}
	run.to, run.end = e.to, e.b
	return run
}
func runElapsed(r *thresholdRun) *ElapsedBounds {
	if r == nil {
		return nil
	}
	// Shared uncertain endpoint windows telescope; do not sum each
	// edge's lower bound and count the interior uncertainty twice.
	return elapsedBounds(r.start, r.end)
}

// Both historical and durable consumers use precisely the same eligible
// native edges and ordering. No receipt-order or reconstructed rate path.
func qualifiedThresholdOrder(ctx context.Context, edges []thresholdEdge) ([]int, error) {
	order := make([]int, 0, len(edges))
	for i, e := range edges {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if e.exclusion != "" {
			continue
		}
		actual := elapsedBounds(e.a, e.b)
		if e.elapsed == nil || actual == nil || *actual != *e.elapsed {
			return nil, errors.New("qualified interval timing mismatch")
		}
		order = append(order, i)
	}
	sort.Slice(order, func(i, j int) bool { return edges[order[i]].a.StartNS < edges[order[j]].a.StartNS })
	return order, ctx.Err()
}

// Use only the analytical consumer's qualified timeline, never receipt
// order or selected samples alone. Exclusions remain visible but cannot
// create a duration or recovery. Comparable identity changes end the
// former episode as unresolved. Missing acquisition/metric identity or
// a discontinuity ends a run
// without resolving it. An ambiguous bound on an otherwise qualified
// measurement only interrupts the pending duration, not the episode.
func evaluateThresholdTimeline(ctx context.Context, edges []thresholdEdge, until int64, p ThresholdPolicy, sameIdentity func(int, int) bool) (ThresholdTimeline, error) {
	out := ThresholdTimeline{Intervals: make([]ThresholdInterval, len(edges)), Episodes: []IncidentEpisode{}}
	// Own returned elapsed values in one contiguous backing array rather
	// than allocating one object for every interval or exposing the
	// immutable qualified analysis's pointers.
	elapsedView := make([]ElapsedBounds, len(edges))
	order, err := qualifiedThresholdOrder(ctx, edges)
	if err != nil {
		return ThresholdTimeline{}, err
	}
	for i, e := range edges {
		if err := ctx.Err(); err != nil {
			return ThresholdTimeline{}, err
		}
		out.Intervals[i] = ThresholdInterval{From: e.from, To: e.to, Elapsed: nil, Assessment: e.assessment, Exclusion: e.exclusion, Decision: "unknown"}
		if e.elapsed != nil {
			elapsedView[i] = *e.elapsed
			out.Intervals[i].Elapsed = &elapsedView[i]
		}
	}
	var opening, recovering *thresholdRun
	active, last := -1, -1
	// The active anchor is the source of the last known comparable
	// condition, not an unqualified sample with missing identity.
	anchor := -1
	markGap := func(reason string, at *int) {
		opening, recovering = nil, nil
		if active >= 0 {
			out.Episodes[active].State = "unconfirmed"
			out.Episodes[active].EvidenceGap = true
			out.Episodes[active].UnconfirmedReason = reason
			out.Episodes[active].UnconfirmedAt = at
		}
	}
	for _, i := range order {
		if err := ctx.Err(); err != nil {
			return ThresholdTimeline{}, err
		}
		e := edges[i]
		v := &out.Intervals[i]
		if last >= 0 && edges[last].to != e.from {
			at := e.from
			markGap("acquisition_gap", &at)
			active, anchor = -1, -1
		}
		if !e.identityKnown {
			at := e.to
			markGap("metric_unqualified", &at)
			active, anchor = -1, -1
		}
		if e.identityKnown && anchor >= 0 && !sameIdentity(anchor, e.to) {
			at := e.to
			markGap("measurement_identity_changed", &at)
			active, anchor = -1, -1
		}
		if e.identityKnown {
			out.QualifiedIntervals++
			out.LastWindow = e.b
			anchor = e.to
		}
		switch e.assessment.State {
		case "breach":
			recovering = nil
			if active < 0 {
				opening = extendRun(opening, e)
				v.PendingElapsed = runElapsed(opening)
				v.Decision = "pending"
				if v.PendingElapsed != nil && v.PendingElapsed.MinNS >= int64(p.OpenFor) {
					active = len(out.Episodes)
					out.Episodes = append(out.Episodes, IncidentEpisode{FirstFrom: opening.from, OpenedAt: e.to, LastEvidence: e.to, OpenElapsed: *v.PendingElapsed, State: "open"})
					opening = nil
				}
			}
			if active >= 0 {
				out.Episodes[active].State = "open"
				out.Episodes[active].UnconfirmedReason = ""
				out.Episodes[active].UnconfirmedAt = nil
				out.Episodes[active].LastEvidence = e.to
				v.Decision = "open"
			}
		case "clear":
			opening = nil
			v.Decision = "clear"
			if active >= 0 {
				recovering = extendRun(recovering, e)
				v.PendingElapsed = runElapsed(recovering)
				ep := &out.Episodes[active]
				ep.LastEvidence = e.to
				ep.State = "recovery_pending"
				ep.UnconfirmedReason = ""
				ep.UnconfirmedAt = nil
				v.Decision = ep.State
				if v.PendingElapsed != nil && v.PendingElapsed.MinNS >= int64(p.RecoverFor) {
					from, to := recovering.from, e.to
					ep.RecoveryFrom, ep.ResolvedAt = &from, &to
					ep.RecoveryElapsed = v.PendingElapsed
					ep.State = "resolved"
					v.Decision = ep.State
					k := active
					v.Episode = &k
					active = -1
					recovering = nil
				}
			}
		case "hold":
			opening, recovering = nil, nil
			v.Decision = "hold"
			if active >= 0 {
				ep := &out.Episodes[active]
				if ep.State != "unconfirmed" {
					ep.State = "open"
				}
				ep.LastEvidence = e.to
				v.Decision = ep.State
			}
		default:
			at := e.to
			markGap(e.assessment.Reason, &at)
			if active >= 0 {
				v.Decision = "unconfirmed"
			}
		}
		if active >= 0 {
			k := active
			v.Episode = &k
		}
		last = i
	}
	if out.LastWindow == nil {
		return out, ctx.Err()
	}
	// This is only the provably uncovered tail; the actual endpoint
	// within its native acquisition window is not known.
	out.LastWindow = copyValue(out.LastWindow)
	tail := max(int64(0), until-out.LastWindow.EndNS)
	out.UnobservedTailMinNS = &tail
	if tail > 0 {
		markGap("unobserved_tail", nil)
	}
	return out, ctx.Err()
}
