package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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

// A submission-time baseline of exact, scoped operation/receipt content.
// No per-effect event log or new mutable generation counter is needed:
// remote admission/receipt and local receipt changes already have durable
// identities and are serialized by the node writer locks. The digest
// format is versioned so a changed representation cannot silently qualify
// the old native selection. Retain only the small baseline and the IDs
// of already-known local uncertainty, not a second copy of history.
const recoveryEffectHistoryVersion = 1

type recoveryEffectHistory struct {
	EffectID       string
	Version        int
	SHA256         string
	LocalUncertain []string `json:",omitempty"`
}

// An absent baseline is a legacy submission, not evidence of no change.
// The caller must require fresh selection and payload for every effect.
func validRecoveryEffectHistory(h []recoveryEffectHistory, effects []RoutePlanChild) bool {
	if h == nil {
		return true
	}
	if len(h) != len(effects) {
		return false
	}
	for i, v := range h {
		if v.EffectID != effects[i].Command.ID || v.Version != recoveryEffectHistoryVersion || !protocol.ValidDigest(v.SHA256) || !slices.IsSorted(v.LocalUncertain) {
			return false
		}
		for j, id := range v.LocalUncertain {
			if !protocol.ValidID(id) || j > 0 && v.LocalUncertain[j-1] == id {
				return false
			}
		}
	}
	return true
}

// Include all known matching history, not just records with a later
// transaction timestamp. Immutable command identities and the current
// receipt content distinguish newly admitted work and advanced outcomes
// even if PostgreSQL time regresses or is tied. Previously admitted
// unresolved remote jobs remain capable of effects. Previously known
// local uncertainty is historical at the switch boundary; newly known
// uncertain local outcomes must first be reconciled.
func readRecoveryEffectHistory(ctx context.Context, tx pgx.Tx, effect RoutePlanChild) (h recoveryEffectHistory, pendingRemote bool, err error) {
	c, t := effect.Command, effect.Command.RouteTransition
	h.EffectID, h.Version = c.ID, recoveryEffectHistoryVersion
	// Hash the ordered rows incrementally: do not aggregate or retain
	// an unbounded history JSON array in PostgreSQL or Controller memory.
	sum := sha256.New()
	add := func(raw []byte) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(raw)))
		sum.Write(size[:])
		sum.Write(raw)
	}
	add([]byte("nodrix-recovery-effect-history-v1"))
	add([]byte("remote"))
	rows, err := tx.Query(ctx, `SELECT jsonb_build_array(j.id,j.seq,j.state,j.fingerprint,j.receipt),j.state IN ('queued','dispatched','uncertain')
FROM jobs j WHERE j.node=$2 AND j.id<>$1 AND j.resource LIKE 'route:%'
 AND (j.command->'resource'->'route'->>'destination'=$3 OR j.resource IN ($4,$5) OR 'route:'||(j.command->'route_transition'->'guard'->>'instance') IN ($4,$5))
 AND coalesce(j.command->>'writer_generation','')=$6 AND j.command->>'epoch'=$7
 AND j.command->>'action' IN ('ensure','adopt','remove','route_switch','repair','reconcile') ORDER BY j.seq`,
		c.ID, c.Node, c.Resource.Route.Destination, c.Resource.Key(), t.Guard.Key(), c.WriterGeneration, c.Epoch)
	if err != nil {
		return h, false, err
	}
	defer rows.Close()
	var raw pgtype.DriverBytes
	for rows.Next() {
		var pending bool
		if err = rows.Scan(&raw, &pending); err != nil {
			return h, false, err
		}
		add(raw)
		pendingRemote = pendingRemote || pending
	}
	if err = rows.Err(); err != nil {
		return h, false, err
	}
	rows.Close()
	add([]byte("local"))
	rows, err = tx.Query(ctx, `SELECT jsonb_build_array(l.id,l.command,l.receipt),l.id,l.receipt->>'state'='uncertain'
FROM local_evidence l WHERE l.node=$1 AND l.command->'resource'->>'engine'='route'
 AND (l.command->'resource'->'route'->>'destination'=$2 OR l.receipt->>'resource' IN ($3,$4) OR 'route:'||(l.command->'route_transition'->'guard'->>'instance') IN ($3,$4))
 AND l.command->>'epoch'=$5 AND l.command->>'action' NOT IN ('inspect','measure','route_prepare') ORDER BY l.id COLLATE "C"`,
		c.Node, c.Resource.Route.Destination, c.Resource.Key(), t.Guard.Key(), c.Epoch)
	if err != nil {
		return h, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var uncertain bool
		if err = rows.Scan(&raw, &id, &uncertain); err != nil {
			return h, false, err
		}
		add(raw)
		if uncertain {
			h.LocalUncertain = append(h.LocalUncertain, id)
		}
	}
	if err = rows.Err(); err != nil {
		return h, false, err
	}
	rows.Close()
	h.SHA256 = hex.EncodeToString(sum.Sum(nil))
	return
}

// The caller holds the same sorted node writer locks used by managed route
// admission and receipt processing. Keep normal, unaffected completion on
// its existing fast path, without requiring extra telemetry.
func (s *Store) recoverySelectionBoundary(ctx context.Context, tx pgx.Tx, at time.Time, v RecoveryRouteAttempt) (recoverySelectionResult, error) {
	var out recoverySelectionResult
	var changes []recoveryEffectHistory
	var affected []RoutePlanChild
	for i, effect := range v.Route.Effects {
		current, pendingRemote, err := readRecoveryEffectHistory(ctx, tx, effect)
		if err != nil {
			return out, err
		}
		var baseline recoveryEffectHistory
		if v.Submission.EffectHistory != nil {
			baseline = v.Submission.EffectHistory[i]
		}
		if pendingRemote {
			return out, routePlanConflict("recovery.completion.competing_effect_unresolved")
		}
		for _, id := range current.LocalUncertain {
			if !slices.Contains(baseline.LocalUncertain, id) {
				return out, routePlanConflict("recovery.completion.competing_effect_unresolved")
			}
		}
		if baseline.SHA256 != current.SHA256 || baseline.Version != current.Version {
			changes = append(changes, current)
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
