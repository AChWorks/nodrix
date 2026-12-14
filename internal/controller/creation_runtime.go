package controller

import (
	"context"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// Discovery is only a scheduling hint. The exact plan, frontier, ordinary
// receipts, current owner and dependencies are rechecked under the normal
// admission transaction. Complete, superseded and pending plans need no
// application-side scan of their historical commands.
type creationRuntimeCandidate struct {
	ID, Actor, Origin string
	Revision          int64
}

func (s *Store) creationRuntimeCandidates(ctx context.Context, after string) ([]creationRuntimeCandidate, error) {
	rows, err := s.db.Query(ctx, `
SELECT p.workflow_id,p.revision,coalesce(p.selection->>'actor',''),p.selection->>'origin'
FROM creation_workflow_plans p
JOIN creation_workflow_stages st ON st.workflow_id=p.workflow_id AND st.revision=p.admitted_through
WHERE p.workflow_id>$1 AND p.retirement IS NULL AND p.deletion IS NULL AND p.selection->>'origin' IN ('local-owner','panel-owner','api-client','human-account')
AND p.selection->>'epoch'=$2 AND p.selection->>'writer_generation'=$3
AND CASE WHEN jsonb_typeof(p.selection->'stages')='array'
          AND jsonb_typeof(p.selection->'base_stage_revision')='number'
    THEN p.admitted_through::numeric < (p.selection->>'base_stage_revision')::numeric+jsonb_array_length(p.selection->'stages')
    ELSE false END
AND NOT EXISTS (SELECT 1 FROM creation_workflow_plans newer WHERE newer.workflow_id=p.workflow_id AND newer.revision>p.revision)
AND (CASE WHEN jsonb_typeof(p.selection->'base_stage_revision')='number'
    THEN p.admitted_through::numeric = (p.selection->>'base_stage_revision')::numeric ELSE false END OR NOT EXISTS (
 SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(st.selection->'operations')='array'
  THEN st.selection->'operations' ELSE '[]'::jsonb END) op
 LEFT JOIN jobs j ON j.id=op->>'id'
 WHERE j.state IS DISTINCT FROM 'verified'
))
ORDER BY p.workflow_id LIMIT 64`, after, s.epoch, s.writerGeneration)
	if err != nil {
		return nil, diagnostic.Wrap("creation.runtime.discover", err)
	}
	defer rows.Close()
	var out []creationRuntimeCandidate
	for rows.Next() {
		var c creationRuntimeCandidate
		if err = rows.Scan(&c.ID, &c.Revision, &c.Actor, &c.Origin); err != nil {
			return nil, diagnostic.Wrap("creation.runtime.read", err)
		}
		out = append(out, c)
	}
	return out, diagnostic.Wrap("creation.runtime.read", rows.Err())
}

// RunOwnerCreationPlans is driven by the existing Controller lifecycle,
// including after process restart. No additional effect queue, persisted
// permission, native retry or transport-specific rule.
// Each scan is keyset-paged, and each independent workflow uses the same
// configured management request budget. A blocked workflow does not
// prevent another selected workflow from progressing.
func (s *Store) RunOwnerCreationPlans(ctx context.Context, owner func(uint32) bool, requestTimeout time.Duration) {
	s.RunCreationPlans(ctx, owner, "", requestTimeout)
}

// RunCreationPlans shares the existing Controller scheduler across delegated,
// local and configured human Web principals. A Web session is used to
// confirm intent, never as the durable worker's credential. The configured
// panel identity is the same immutable loaded generation used by login;
// removal/replacement takes effect on Controller configuration reload.
func (s *Store) RunCreationPlans(ctx context.Context, owner func(uint32) bool, panelOwner string, requestTimeout time.Duration) {
	if requestTimeout <= 0 {
		return
	}
	config := &creationCleanupAuthority{owner: owner, panelOwner: panelOwner}
	s.creationCleanupAuthority.Store(config)
	defer s.creationCleanupAuthority.CompareAndSwap(config, nil)
	previous := map[string]string{}
	var discoveryFailure string
	for ctx.Err() == nil {
		current := map[string]string{}
		after := ""
		scanned := true
		for ctx.Err() == nil {
			readCtx, cancel := context.WithTimeout(ctx, requestTimeout)
			batch, err := s.creationRuntimeCandidates(readCtx, after)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				d := diagnostic.Describe(err)
				key := d.Stage + "|" + d.Class + "|" + d.SQLState
				if key != discoveryFailure {
					slog.WarnContext(ctx, "creation plan discovery unavailable", d.Attrs()...)
				}
				discoveryFailure, scanned = key, false
				break
			}
			discoveryFailure = ""
			if len(batch) == 0 {
				break
			}
			for _, c := range batch {
				if ctx.Err() != nil {
					return
				}
				attempt, cancel := context.WithTimeout(ctx, requestTimeout)
				progress, err := s.advanceCreationPlan(attempt, c.ID, c.Actor, c.Revision, c.Origin, creationHumanAuthorizer(c.Origin, c.Actor, owner, panelOwner))
				cancel()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					d := diagnostic.Describe(err)
					key := d.Stage + "|" + d.Class + "|" + d.SQLState
					current[c.ID] = key
					if previous[c.ID] != key {
						slog.WarnContext(ctx, "creation stage admission unavailable", append([]any{"workflow", c.ID, "plan_revision", c.Revision}, d.Attrs()...)...)
					}
				} else if progress.State == "admitted" {
					slog.InfoContext(ctx, "reviewed creation stage admitted", "workflow", c.ID, "plan_revision", c.Revision, "stage_revision", progress.StageRevision)
				}
				after = c.ID
			}
		}
		if scanned {
			previous = current
		} else {
			// An incomplete discovery pass cannot prove that an omitted
			// failure has cleared.
			for id, key := range current {
				previous[id] = key
			}
		}
		// Scheduling cadence, not a workflow limit or effect timeout.
		// Use the existing cancellation-aware wait primitive.
		if !backupScheduleWait(ctx, time.Second) {
			return
		}
	}
}
