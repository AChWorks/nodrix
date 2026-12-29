package controller

import (
	"context"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only a newly committed receipt triggers this follow-up. It cannot change
// the outcome of creation or replay an old plan after a grant change.
func (s *Store) inspectAfterCreation(ctx context.Context, operation string, auth creationCleanupAuthority) error {
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT st.workflow_id FROM creation_workflow_stages st
 WHERE st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',$1::text))
 AND NOT EXISTS(SELECT 1 FROM creation_workflow_stages newer WHERE newer.workflow_id=st.workflow_id AND newer.revision>st.revision)`, operation)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if len(ids) != 1 {
		return creationPlanIntegrity()
	}
	id := ids[0]
	if err = lockCreationWorkflow(ctx, tx, id); err != nil {
		return err
	}
	plans, h, err := s.readCreationPlansFrom(ctx, tx, id)
	if err != nil || len(plans) == 0 {
		return err
	}
	plan := plans[len(plans)-1].CreationPlanRecord
	if plan.Pair == nil || s.creationPlanProgress(plan, h).State != "complete" {
		return nil
	}
	matched := false
	for _, child := range h.Stages[len(h.Stages)-1].Children {
		if child.Reference.ID == operation {
			matched = true
		}
	}
	if !matched {
		return nil
	}
	var commands []protocol.Command
	var deps []InspectSelection
	var principal accessPrincipal
	scoped := scopedCreationOrigin(plan.Origin)
	if scoped {
		principal, err = s.delegatedCreationPrincipal(ctx, tx, plan, true, nil)
		if err != nil {
			return err
		}
	}
	for _, member := range creationPairMembers(plans, h) {
		sel := member.Selection
		if member.Relation != "operation" || member.Admission != "verified" || !nativeListResource(sel.Resource) {
			continue
		}
		record, err := s.readInspectionRecordFrom(ctx, tx, sel)
		if err != nil {
			return err
		}
		if !record.Spec.IsEngineInstance() {
			continue
		}
		if scoped {
			if err = principal.require("inspect", sel.Node, sel.Resource, ""); err != nil {
				return err
			}
			if err = principal.resource("inspect", sel.Node, "", record.Spec); err != nil {
				return err
			}
		}
		// Concurrent final receipts converge on the same ordinary jobs.
		key := "check-" + protocol.Digest([]byte(id+"|"+sel.OperationID+"|"+sel.WriterGeneration))
		cmd, err := s.prepareEnqueue(protocol.Command{ID: key, Node: sel.Node, Resource: record.Spec, Fence: sel.Fence, Epoch: sel.Epoch, WriterGeneration: sel.WriterGeneration, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}, plan.Actor)
		if err != nil {
			return err
		}
		commands = append(commands, cmd)
		deps = append(deps, sel)
	}
	if len(commands) == 0 {
		return nil
	}
	if !scoped {
		authorize := creationHumanAuthorizer(plan.Origin, plan.Actor, auth.owner, auth.panelOwner)
		if err = authorizeCreationStage(ctx, authorize, CreationPlannedStage{ID: id, Commands: commands}); err != nil {
			return err
		}
	}
	if err = s.enqueueCommandsTx(ctx, tx, commands, deps); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
