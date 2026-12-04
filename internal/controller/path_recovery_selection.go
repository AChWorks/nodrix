package controller

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/jackc/pgx/v5"
)

// This checkpoint is private to the existing recovery attempt. It is not
// a new scheduler, effect reservation or grant. Once known competing
// managed changes supersede a switch's local FIB proof, only causally new
// native selection and independently qualified payload can complete it.
type recoverySelectionCheckpoint struct {
	HistorySHA256 string
	Frontier      int64
	Clock         string
}

type recoverySelectionProof struct {
	EffectID      string
	HistorySHA256 string
	Observation   SourceObservationQuery
}

type recoverySelectionResult struct {
	checkpointChanged bool
	frontier          int64
	proofs            []recoverySelectionProof
}

func (v RecoveryRouteAttempt) selectionClockScope(history string, frontier int64) []string {
	return []string{"nodrix-recovery-selection-v1", v.Anchor.Epoch, v.Anchor.WriterGeneration, v.Anchor.ScopeID, v.Anchor.PlanID, history, strconv.FormatInt(frontier, 10)}
}

// The existing node writer locks cover remote admission/receipt and local
// evidence intake. Consider later admissions even before they have a receipt,
// plus earlier admissions whose resolution overlaps the original selection.
// Include the exact target/guard identities as in route effect ownership.
func competingRecoveryRouteHistory(ctx context.Context, tx pgx.Tx, effect RoutePlanChild) (remote, local json.RawMessage, unresolved bool, err error) {
	c, t := effect.Command, effect.Command.RouteTransition
	var pendingRemote, pendingLocal bool
	err = tx.QueryRow(ctx, `WITH original AS (SELECT seq,created_at FROM jobs WHERE id=$1)
SELECT coalesce(jsonb_agg(jsonb_build_array(j.id,j.seq,j.state,j.fingerprint,j.finished_at) ORDER BY j.seq),'[]'::jsonb),
 coalesce(bool_or(j.state IN ('queued','dispatched','uncertain')),false)
FROM jobs j CROSS JOIN original o WHERE j.node=$2 AND j.id<>$1 AND j.resource LIKE 'route:%'
 AND (j.command->'resource'->'route'->>'destination'=$3 OR j.resource IN ($4,$5) OR 'route:'||(j.command->'route_transition'->'guard'->>'instance') IN ($4,$5))
 AND coalesce(j.command->>'writer_generation','')=$6 AND j.command->>'epoch'=$7
 AND j.command->>'action' IN ('ensure','adopt','remove','route_switch','repair','reconcile')
 AND (j.seq>o.seq OR j.finished_at>=o.created_at OR j.state IN ('queued','dispatched','uncertain'))`,
		c.ID, c.Node, c.Resource.Route.Destination, c.Resource.Key(), t.Guard.Key(), c.WriterGeneration, c.Epoch).Scan(&remote, &pendingRemote)
	if err != nil {
		return
	}
	// Local receipt publication can arrive after an offline effect. Do not
	// claim it executed at receipt time; it invalidates older selection
	// evidence when newly known in the managed destination scope.
	err = tx.QueryRow(ctx, `WITH original AS (SELECT created_at FROM jobs WHERE id=$1)
SELECT coalesce(jsonb_agg(jsonb_build_array(l.id,l.command,l.receipt,l.received_at) ORDER BY l.id),'[]'::jsonb),
 coalesce(bool_or(l.receipt->>'state'='uncertain'),false)
FROM local_evidence l CROSS JOIN original o WHERE l.node=$2 AND l.command->'resource'->>'engine'='route'
 AND (l.command->'resource'->'route'->>'destination'=$3 OR l.receipt->>'resource' IN ($4,$5) OR 'route:'||(l.command->'route_transition'->'guard'->>'instance') IN ($4,$5))
 AND l.command->>'epoch'=$6 AND l.command->>'action' NOT IN ('inspect','measure','route_prepare')
 AND l.received_at>=o.created_at`, c.ID, c.Node, c.Resource.Route.Destination, c.Resource.Key(), t.Guard.Key(), c.Epoch).Scan(&local, &pendingLocal)
	return remote, local, pendingRemote || pendingLocal, err
}

// The caller holds the same sorted node writer locks used by managed route
// admission and receipt processing. Keep normal, unaffected completion on
// its existing fast path, without requiring extra telemetry.
func (s *Store) recoverySelectionBoundary(ctx context.Context, tx pgx.Tx, at time.Time, v RecoveryRouteAttempt) (recoverySelectionResult, error) {
	var out recoverySelectionResult
	type change struct {
		EffectID      string
		Remote, Local json.RawMessage
	}
	var changes []change
	var affected []RoutePlanChild
	for _, effect := range v.Route.Effects {
		remote, local, unresolved, err := competingRecoveryRouteHistory(ctx, tx, effect)
		if err != nil {
			return out, err
		}
		if unresolved {
			return out, routePlanConflict("recovery.completion.competing_effect_unresolved")
		}
		if string(remote) != "[]" || string(local) != "[]" {
			changes = append(changes, change{effect.Command.ID, remote, local})
			affected = append(affected, effect)
		}
	}
	if len(affected) == 0 {
		return out, nil
	}
	history := recoveryDigest(changes)
	var raw []byte
	anchorID := v.Route.Preparation[0].Command.ID
	if err := tx.QueryRow(ctx, "SELECT recovery_selection FROM jobs WHERE id=$1", anchorID).Scan(&raw); err != nil {
		return out, err
	}
	var mark recoverySelectionCheckpoint
	var bound int64
	var ok bool
	if len(raw) > 0 && json.Unmarshal(raw, &mark) == nil && mark.HistorySHA256 == history && mark.Frontier > 0 {
		bound, ok = s.sourceClock.verify(mark.Clock, v.selectionClockScope(history, mark.Frontier)...)
	}
	if !ok {
		mark = recoverySelectionCheckpoint{HistorySHA256: history}
		if err := tx.QueryRow(ctx, "SELECT coalesce(max(seq),0) FROM jobs").Scan(&mark.Frontier); err != nil {
			return out, err
		}
		mark.Clock = s.sourceClock.stamp(v.selectionClockScope(history, mark.Frontier)...)
		if mark.Clock == "" {
			return out, routePlanConflict("recovery.completion.selection_clock_unqualified")
		}
		tag, err := tx.Exec(ctx, "UPDATE jobs SET recovery_selection=$2 WHERE id=$1 AND recovery_completion IS NULL", anchorID, mark)
		if err != nil {
			return out, err
		}
		if tag.RowsAffected() != 1 {
			return out, routePlanConflict("recovery.completion.selection_checkpoint")
		}
		out.checkpointChanged = true
		return out, nil
	}
	out.frontier = mark.Frontier
	for _, effect := range affected {
		c, t := effect.Command, effect.Command.RouteTransition
		resource, fence := c.Resource, c.Fence
		if c.RemovesResource() {
			resource, fence = t.Guard, t.GuardFence
		}
		want := evidence.DirectedRouteIntent{Node: evidence.NodeRef{Node: c.Node, Epoch: c.Epoch}, Resource: resource, Fence: fence}
		rows, err := readRetainedSelections[evidence.ManagedRouteEvidence](ctx, s, tx, at, []retainedScope{{c.Node, c.Epoch, resource.Key()}}, v.Anchor.Policy.MaxAge, v.Anchor.Policy.MaxAge)
		if err != nil {
			return out, err
		}
		row := rows[0]
		if row.selection.State != "unique_retained" || row.position == nil || row.position.before <= bound || row.position.after < row.position.before || row.candidate == nil || row.candidate.Source.State != "recent" || row.candidate.Receipt.State != "recent" {
			return out, routePlanConflict("recovery.completion.selection_recheck_required")
		}
		sample, ok := row.candidate.Observation.(evidence.ManagedRouteEvidence)
		if !ok {
			return out, routePlanConflict("recovery.completion.selection_evidence")
		}
		got, err := want.AssessRetainedRoute(&sample)
		if err != nil {
			return out, err
		}
		attachment := recoveryPreparedAttachment(v.Route, c.Node)
		if got.State != "selected" || got.LinkDown || attachment == nil || sample.Reading == nil || sample.Reading.Selection == nil || sample.Reading.Selection.Device != attachment.Name {
			return out, routePlanConflict("recovery.completion.selection_unqualified")
		}
		out.proofs = append(out.proofs, recoverySelectionProof{EffectID: c.ID, HistorySHA256: history, Observation: row.candidate.Query})
	}
	return out, nil
}

// All path children were admitted atomically under their endpoint writer
// locks. A new run must follow the checkpoint frontier, not merely arrive
// after it (an older buffered receipt cannot satisfy this requirement).
func (r recoverySelectionResult) checkRun(ctx context.Context, tx pgx.Tx, run PathRunView) error {
	if r.frontier == 0 {
		return nil
	}
	ids := make([]string, 0, len(run.Children))
	for _, child := range run.Children {
		ids = append(ids, child.Command.ID)
	}
	var earliest int64
	if err := tx.QueryRow(ctx, "SELECT coalesce(min(seq),0) FROM jobs WHERE id=ANY($1)", ids).Scan(&earliest); err != nil {
		return err
	}
	if earliest <= r.frontier {
		return routePlanConflict("recovery.completion.payload_precedes_selection_checkpoint")
	}
	return nil
}
