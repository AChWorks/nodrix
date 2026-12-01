package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// RetainedSelection concerns only the retained snapshot for an exact
// resource, not uninterrupted sampling, the presently active authority
// revision, or live peer/service health. Candidate is an independent
// exact observation even when incomparable history prevents selection.
type RetainedSelection struct {
	SnapshotAt                    time.Time
	RetainedCount, UnorderedCount int64
	NodeEnrolled, NodeRevoked     bool
	State, Reason                 string
	ContinuityState               string
}

// RuntimeSelection preserves the existing local runtime and JSON projection.
type RuntimeSelection struct {
	Expectation evidence.RuntimeExpectation
	RetainedSelection
	Candidate                                           *RuntimeObservationHealth
	SelectedRecentLocalState, SelectedRecentLocalReason string
}

// Only the complete retained resource scope participates in ordering.
// Expected specification/fence qualifies the result, never filters history.
type retainedScope struct{ Node, Epoch, Resource string }

// A missing or unqualified elapsed bound is -1, not zero. Only the
// shared qualified HMAC clock domain and authenticated serial collector
// positions provide order; publication and wall-clock order do not.
type runtimePosition struct {
	ref           CounterObservationRef
	order         protocol.RuntimeOrder
	before, after int64
}

type runtimeCohort struct {
	count, missing, topCount                                 int64
	top                                                      runtimePosition
	maxAfter, nextAfter, earlierBefore, topBefore, maxBefore int64
}

func newRuntimeCohort() *runtimeCohort {
	return &runtimeCohort{maxAfter: -1, nextAfter: -1, earlierBefore: -1, topBefore: -1, maxBefore: -1}
}

func (g *runtimeCohort) add(p runtimePosition) {
	g.count++
	if p.after < 0 {
		g.missing++
	}
	g.maxAfter = max(g.maxAfter, p.after)
	g.maxBefore = max(g.maxBefore, p.before)
	if g.count == 1 {
		g.top, g.topCount, g.topBefore = p, 1, p.before
		return
	}
	if p.order.Valid() {
		// One series is ordered by acquisition, even if an older sample
		// was received later or its counter lineage ended.
		switch {
		case p.order.Sequence > g.top.order.Sequence:
			g.earlierBefore = max(g.earlierBefore, g.topBefore)
			g.top, g.topCount, g.topBefore = p, 1, p.before
		case p.order.Sequence == g.top.order.Sequence:
			g.topCount++
			g.topBefore = max(g.topBefore, p.before)
		default:
			g.earlierBefore = max(g.earlierBefore, p.before)
		}
		return
	}
	// Legacy/unordered rows are independent. The highest *verified*
	// receipt is only a possible winner, never sufficient order proof.
	switch {
	case p.after > g.top.after:
		g.nextAfter = max(g.nextAfter, g.top.after)
		g.top, g.topCount = p, 1
	case p.after == g.top.after:
		g.topCount++
		g.nextAfter = max(g.nextAfter, p.after)
	default:
		g.nextAfter = max(g.nextAfter, p.after)
	}
}

// within returns whether the head is unique within this cohort and
// whether unknown receipt evidence leaves other possible heads.
func (g *runtimeCohort) within() (ok, partial bool) {
	if g.topCount != 1 {
		return false, false
	}
	if g.count == 1 {
		return true, false
	}
	if g.top.order.Valid() {
		// A lower ordinal whose proven start is after the claimed latest
		// receipt contradicts serial acquisition. Never resolve by ordinal.
		if g.top.after >= 0 && g.earlierBefore > g.top.after {
			return false, false
		}
		return true, false
	}
	if g.top.before < 0 || g.top.after < 0 || g.top.before <= g.nextAfter || g.maxBefore > g.top.after {
		return false, false
	}
	return true, g.missing > 0
}

type runtimeFrontier struct {
	groups              map[string]*runtimeCohort
	retained, unordered int64
}

func (f *runtimeFrontier) add(p runtimePosition) {
	if f.groups == nil {
		f.groups = make(map[string]*runtimeCohort)
	}
	key := ""
	if p.order.Valid() {
		key = p.order.Series
	} else {
		f.unordered++
	}
	g := f.groups[key]
	if g == nil {
		g = newRuntimeCohort()
		f.groups[key] = g
	}
	g.add(p)
	f.retained++
}

// selectHead keeps only one position per collector incarnation, plus
// aggregate bounds for the unordered cohort. To prove a head across
// different incarnations, its pre-acquisition anchor must strictly
// follow every other cohort's verified receipt. This is deliberately
// sufficient rather than exhaustive: overlapping bounds and missing
// proofs cannot be ordered by arrival. Linear in cohorts, not pairwise.
func (f runtimeFrontier) selectHead() (p runtimePosition, state, reason string) {
	if f.retained == 0 {
		return p, "no_retained", "no_retained_observation"
	}
	var owner, beforeOwner string
	maxAfter, nextAfter := int64(-1), int64(-1)
	maxBefore, nextBefore := int64(-1), int64(-1)
	var missing int64
	for k, g := range f.groups {
		missing += g.missing
		if g.maxBefore > maxBefore {
			nextBefore, maxBefore, beforeOwner = maxBefore, g.maxBefore, k
		} else {
			nextBefore = max(nextBefore, g.maxBefore)
		}
		if g.maxAfter > maxAfter {
			nextAfter, maxAfter, owner = maxAfter, g.maxAfter, k
		} else {
			nextAfter = max(nextAfter, g.maxAfter)
		}
	}
	found := false
	for k, g := range f.groups {
		ok, partial := g.within()
		if !ok {
			continue
		}
		outside := f.retained - g.count
		if outside > 0 {
			latestOther := maxAfter
			if k == owner {
				latestOther = nextAfter
			}
			latestOtherStart := maxBefore
			if k == beforeOwner {
				latestOtherStart = nextBefore
			}
			// Both bounds for this candidate must be coherent. Missing
			// proof outside the cohort is not silently discarded.
			if g.top.before < 0 || g.top.after < 0 || g.top.before <= latestOther || latestOtherStart > g.top.after {
				continue
			}
			partial = partial || missing > g.missing
		}
		if found {
			return runtimePosition{}, "ambiguous_retained", "multiple_possible_heads"
		}
		found, p = true, g.top
		switch {
		case partial:
			state, reason = "partial_retained", "incomparable_history"
		case f.retained == 1:
			state, reason = "unique_retained", "only_retained_observation"
		case outside == 0 && g.top.order.Valid():
			state, reason = "unique_retained", "serial_acquisition_order"
		default:
			state, reason = "unique_retained", "causal_acquisition_order"
		}
	}
	if !found {
		return runtimePosition{}, "ambiguous_retained", "acquisition_order_unqualified"
	}
	return p, state, reason
}

func (s *Store) runtimePositionAt(e retainedScope, ref CounterObservationRef, id evidence.TelemetryIdentity, receipt string, now int64, clockOK bool) runtimePosition {
	p := runtimePosition{ref: ref, order: id.RuntimeOrder, before: -1, after: -1}
	if !clockOK || now < 0 {
		return p
	}
	q := SourceObservationQuery{Node: e.Node, Epoch: e.Epoch, Resource: e.Resource, Stream: ref.Stream, Sequence: ref.Sequence, PayloadSHA256: ref.PayloadSHA256}
	before, after := s.sourceClockBounds(q, id.SourceAnchor, receipt)
	if after != nil && *after <= now {
		p.after = *after
	}
	if before != nil && *before <= now && (p.after < 0 || *before <= p.after) {
		p.before = *before
	}
	return p
}

// ReadRuntimeSelection is on-demand and does not retain another
// measurement store. A single read-only repeatable-read snapshot binds
// enrollment, all retained positions, and the exact selected raw bytes.
// Streaming the scope avoids materializing a full history. There is no
// row/series limit; the caller's existing context governs cancellation.
func (s *Store) ReadRuntimeSelection(ctx context.Context, e evidence.RuntimeExpectation, sourceMaxAge, receiptMaxAge time.Duration) (RuntimeSelection, error) {
	if err := e.Validate(); err != nil || e.Epoch != s.epoch || sourceMaxAge <= 0 || receiptMaxAge <= 0 {
		return RuntimeSelection{}, diagnostic.Known("runtime_selection.validate", "validation", errors.New("exact runtime expectation, current epoch and positive age policies required"))
	}
	switch protocol.TelemetryKind(e.Resource) {
	case protocol.TelemetrySTL:
		return readRuntimeSelection[evidence.ManagedLinkEvidence](ctx, s, e, sourceMaxAge, receiptMaxAge)
	default:
		return readRuntimeSelection[evidence.ManagedBackhaulEvidence](ctx, s, e, sourceMaxAge, receiptMaxAge)
	}
}

func readRuntimeSelection[T evidence.TelemetrySample](ctx context.Context, s *Store, e evidence.RuntimeExpectation, sourceMaxAge, receiptMaxAge time.Duration) (RuntimeSelection, error) {
	scope := retainedScope{e.Node, e.Epoch, e.Resource}
	selection, candidate, err := readRetainedSelection[T](ctx, s, scope, sourceMaxAge, receiptMaxAge)
	if err != nil {
		return RuntimeSelection{}, err
	}
	out := RuntimeSelection{Expectation: e, RetainedSelection: selection, SelectedRecentLocalState: "unknown", SelectedRecentLocalReason: "retained_selection_unqualified"}
	if candidate == nil {
		return out, ctx.Err()
	}
	health, err := assessRuntimeObservation(*candidate, e)
	if err != nil {
		return RuntimeSelection{}, err
	}
	out.Candidate = &health
	if selection.State == "unique_retained" {
		out.SelectedRecentLocalState, out.SelectedRecentLocalReason = health.RecentLocalState, health.RecentLocalReason
	}
	return out, ctx.Err()
}

// Both runtime and directed route consumers use the same complete-scope
// snapshot, causal proof and exact publication read. No extra history index,
// store or per-candidate revision filtering is introduced.
func readRetainedSelection[T evidence.TelemetrySample](ctx context.Context, s *Store, e retainedScope, sourceMaxAge, receiptMaxAge time.Duration) (RetainedSelection, *SourceObservationAssessment, error) {
	out := RetainedSelection{ContinuityState: "unmeasured"}
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, "SELECT enrolled,revoked,clock_timestamp() FROM nodes WHERE id=$1", e.Node).Scan(&out.NodeEnrolled, &out.NodeRevoked, &out.SnapshotAt); err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.read_node", err)
	}
	var now int64
	var clockOK bool
	if s.sourceClock != nil {
		now, clockOK = s.sourceClock.now()
	}
	rows, err := tx.Query(ctx, `SELECT stream,sequence,received_at,payload_sha256,COALESCE(receipt_clock,''),payload
FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND resource=$3`, e.Node, e.Epoch, e.Resource)
	if err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.query", err)
	}
	defer rows.Close()
	var f runtimeFrontier
	for rows.Next() {
		if err = ctx.Err(); err != nil {
			return RetainedSelection{}, nil, err
		}
		var ref CounterObservationRef
		var receipt string
		var raw []byte
		if err = rows.Scan(&ref.Stream, &ref.Sequence, &ref.ReceivedAt, &ref.PayloadSHA256, &receipt, &raw); err != nil {
			return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.scan", err)
		}
		id, err := evidence.DecodeRetainedIdentity(e.Node, e.Epoch, e.Resource, ref, raw)
		if err != nil {
			return RetainedSelection{}, nil, err
		}
		f.add(s.runtimePositionAt(e, ref, id, receipt, now, clockOK))
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.iterate", err)
	}
	out.RetainedCount, out.UnorderedCount = f.retained, f.unordered
	pos, state, reason := f.selectHead()
	out.State, out.Reason = state, reason
	if state != "unique_retained" && state != "partial_retained" {
		if err = tx.Commit(ctx); err != nil {
			return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.commit_snapshot", err)
		}
		return out, nil, ctx.Err()
	}
	var raw []byte
	var receipt string
	if err = tx.QueryRow(ctx, `SELECT payload,COALESCE(receipt_clock,'') FROM telemetry_observations
WHERE node=$1 AND epoch=$2 AND resource=$3 AND stream=$4 AND sequence=$5`, e.Node, e.Epoch, e.Resource, pos.ref.Stream, pos.ref.Sequence).Scan(&raw, &receipt); err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.read_selected", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return RetainedSelection{}, nil, diagnostic.Wrap("runtime_selection.commit_snapshot", err)
	}
	q := SourceObservationQuery{Node: e.Node, Epoch: e.Epoch, Resource: e.Resource, Stream: pos.ref.Stream, Sequence: pos.ref.Sequence, PayloadSHA256: pos.ref.PayloadSHA256}
	v, err := qualifySourceObservation[T](ctx, s, SourceObservationAssessment{Query: q, NodeEnrolled: out.NodeEnrolled, NodeRevoked: out.NodeRevoked}, pos.ref, raw, receipt, out.SnapshotAt, sourceMaxAge, receiptMaxAge)
	if err != nil {
		return RetainedSelection{}, nil, err
	}
	return out, &v, ctx.Err()
}
