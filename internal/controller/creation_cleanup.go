package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type creationCleanupAuthority struct {
	owner      func(uint32) bool
	panelOwner string
}

var errCleanupInFlight = fmt.Errorf("automatic creation cleanup in flight: %w", ErrConflict)

func cleanupConflictMessage(node, resource string) string {
	return fmt.Sprintf("node %s resource %s: reviewed or automatic removal is in flight or its outcome is unresolved; inspect the resource and reconcile if needed, then refresh and retry or choose another resource", node, resource)
}

func IsCreationCleanupConflictDiagnostic(message string) bool {
	fields := strings.Fields(message)
	if len(fields) < 4 || fields[0] != "node" || fields[2] != "resource" {
		return false
	}
	node, key := fields[1], strings.TrimSuffix(fields[3], ":")
	engine, instance, ok := strings.Cut(key, ":")
	return ok && protocol.ValidID(node) && (engine == "stl" || engine == "frp" || engine == "backhaul") &&
		protocol.ValidID(instance) && message == cleanupConflictMessage(node, key)
}

// The current authority row and the ordinary Job are the only busy
// boundary. A historical writer or a different fence is not a lock on
// this incarnation. Readback, reconcile and explicit removal remain
// available; no timeout is treated as proof of outcome.
func checkCreationCleanupInFlight(ctx context.Context, q rowReader, node, resource string) error {
	if !strings.HasPrefix(resource, "stl:") && !strings.HasPrefix(resource, "frp:") && !strings.HasPrefix(resource, "backhaul:") {
		return nil
	}
	var busy bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs j JOIN resource_authority a ON a.node=j.node AND a.resource=j.resource
JOIN nodes n ON n.id=j.node JOIN controller_identity ci ON ci.singleton
WHERE j.node=$1 AND j.resource=$2 AND (j.command ? 'creation_cleanup' OR
 (j.command->>'action'='remove' AND EXISTS(SELECT 1 FROM creation_workflow_plans p WHERE p.deletion IS NOT NULL AND p.deletion->'steps' @> jsonb_build_array(jsonb_build_object('removal',jsonb_build_object('id',j.id))))))
AND j.state IN ('dispatched','uncertain') AND j.command->'fence'=to_jsonb(a.fence)
AND NOT a.local_authority AND coalesce(j.command->>'writer_generation','')=n.writer_generation
AND n.writer_generation=ci.writer_generation AND j.command->>'epoch'=ci.epoch)`, node, resource).Scan(&busy)
	if err != nil {
		return diagnostic.Wrap("creation.cleanup.current", err)
	}
	if busy {
		return diagnostic.WithDetail("creation.cleanup.in_flight", "conflict", cleanupConflictMessage(node, resource), errCleanupInFlight)
	}
	return nil
}

// Project the same explicit native dependencies already selected by the
// operation. Do not infer relationships from port numbers or addresses.
func commandCleanupUses(c protocol.Command) []accessPair {
	if c.CreationCleanup != nil || c.Action == "remove" || c.Action == "reconcile" || c.ReadOnlyOperation() {
		return nil
	}
	out := resourceAccessPairs(c.Node, c.Resource)
	if target := c.ConfigurationTarget(); target != nil {
		out = append(out, resourceAccessPairs(c.Node, *target)...)
	}
	if c.RouteTransition != nil {
		out = append(out, resourceAccessPairs(c.Node, c.RouteTransition.Guard)...)
	}
	if c.STLTuning != nil {
		for _, instance := range c.STLTuning.ExpectedDependents {
			out = append(out, accessPair{c.Node, "stl:" + instance})
		}
	}
	return out
}

// Serialize new logical use with dispatch using the existing node row
// lock, without requiring an enrolled/online node for catalog edits.
// Existing unchanged historical references remain usable as metadata.
func lockCleanupReferenceNodes(ctx context.Context, tx pgx.Tx, pairs []accessPair) error {
	var nodes []string
	for _, p := range pairs {
		if p.Resource == "" || strings.HasPrefix(p.Resource, "stl:") || strings.HasPrefix(p.Resource, "frp:") || strings.HasPrefix(p.Resource, "backhaul:") {
			nodes = append(nodes, p.Node)
		}
	}
	slices.Sort(nodes)
	for _, node := range slices.Compact(nodes) {
		if _, err := tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", node); err != nil {
			return err
		}
	}
	for _, p := range pairs {
		if err := checkCreationCleanupInFlight(ctx, tx, p.Node, p.Resource); err != nil {
			return err
		}
	}
	return nil
}

func creationCleanupCommand(plan CreationPlanRecord, j Job) (protocol.Command, bool) {
	if j.State != "verified" || j.Receipt == nil || j.Command.Actor != plan.Actor || j.Command.Epoch != plan.Epoch || j.Command.WriterGeneration != plan.WriterGeneration {
		return protocol.Command{}, false
	}
	proof, ok := j.Receipt.CleanupSelection(j.Command, plan.WorkflowID)
	if !ok {
		return protocol.Command{}, false
	}
	// Quick-pairing original material and unproven provider effects
	// are not automatically removable. Explicit native management stays.
	c := protocol.Command{ID: proof.OperationID(), Node: j.Command.Node, Epoch: plan.Epoch, WriterGeneration: plan.WriterGeneration, Fence: j.Command.Fence, Actor: plan.Actor, Action: "remove", Resource: j.Command.Resource, CreationCleanup: &proof}
	c.Version = c.WireVersion()
	return c, c.Validate() == nil
}

func creationCleanupCandidates(v CreationPlanView) []protocol.Command {
	if v.Plan.Pair == nil || v.History.Deletion != nil || v.Progress.State != "failed" || v.Progress.Failure == nil {
		return nil
	}
	// Only ordinary create-only workflows are eligible for automatic
	// compensation. General mixed mutation plans retain manual lifecycle.
	for _, st := range v.Plan.Stages {
		for _, c := range st.Commands {
			if c.Action != "ensure" {
				return nil
			}
		}
	}
	for _, st := range v.History.Stages {
		for _, ch := range st.Children {
			if ch.Job == nil || ch.Job.Command.Action != "ensure" {
				return nil
			}
		}
	}
	var out []protocol.Command
	seen := map[string]bool{}
	for _, st := range v.History.Stages {
		for _, ch := range st.Children {
			if c, ok := creationCleanupCommand(v.Plan, *ch.Job); ok && !seen[c.ID] && c.CreationCleanup.SourceOperation != v.Progress.Failure.OperationID {
				out = append(out, c)
				seen[c.ID] = true
			}
		}
	}
	return out
}

// Preserve current or explicitly shared intent. This check is repeated
// at dispatch under the same node lock as all new logical associations
// and ordinary jobs. The retained native proof is independently checked
// again by the Agent. Historical association evidence is conservative:
// an intentionally reused incarnation is never auto-removed later.
func cleanupMayDispatch(ctx context.Context, tx pgx.Tx, c protocol.Command) (bool, error) {
	g := c.CreationCleanup
	if g == nil {
		return false, nil
	}
	r, err := readCurrentResourceRecord(ctx, tx, c.Node, c.Resource.Key(), c.Fence)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if r.localAuthority || r.source != "central" || r.operation != g.SourceOperation || r.present == nil || !*r.present {
		return false, nil
	}
	current, err := r.resource(c.Resource.Key())
	if err != nil {
		return false, err
	}
	raw, _ := json.Marshal(current)
	want, _ := json.Marshal(c.Resource)
	if string(raw) != string(want) {
		return false, nil
	}
	var blocked bool
	err = tx.QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM jobs original JOIN jobs j ON j.node=original.node AND j.resource=original.resource AND j.seq>original.seq
 WHERE original.id=$1 AND j.command->>'action' NOT IN ('inspect','measure','route_prepare') AND j.state IN ('queued','dispatched','verified','uncertain'))
OR EXISTS(SELECT 1 FROM jobs j WHERE j.node=$2 AND j.resource=$3 AND j.state IN ('queued','dispatched','uncertain'))`, g.SourceOperation, c.Node, c.Resource.Key()).Scan(&blocked)
	if err != nil || blocked {
		return false, err
	}
	used, err := connectionRemovalUsed(ctx, tx, g.WorkflowID, c.Node, c.Resource, true)
	return !used, err
}

// Shared logical/native dependency arbitration for automatic compensation and
// explicitly reviewed connection removal. Callers hold the same node locks as
// reference admission when making an effect decision. The own-workflow flag
// distinguishes external reuse from the reverse ordering of its own effects.
func connectionRemovalUsed(ctx context.Context, tx pgx.Tx, workflow, node string, resource protocol.Resource, own bool) (bool, error) {
	var used bool
	err := tx.QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM jobs j WHERE j.node=$1 AND $4='stl' AND j.state IN ('queued','dispatched','uncertain')
 AND j.command->>'action'='stl_tune' AND j.command#>'{stl_tuning,expected_dependents}' @> jsonb_build_array($5::text))
OR EXISTS(SELECT 1 FROM connection_revisions r WHERE r.document->'members' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text)))
OR EXISTS(SELECT 1 FROM service_revisions r WHERE r.scope @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text)))
OR EXISTS(SELECT 1 FROM creation_workflow_plans p WHERE p.workflow_id<>$3 AND
 (p.selection->'stages' @> jsonb_build_array(jsonb_build_object('dependencies',jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text))))
 OR p.selection->'stages' @> jsonb_build_array(jsonb_build_object('commands',jsonb_build_array(jsonb_build_object('node',$1::text,'resource',jsonb_build_object('engine',$4::text,'instance',$5::text)))))))
OR EXISTS(SELECT 1 FROM creation_workflow_stages st JOIN jobs j ON st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',j.id))
 WHERE st.workflow_id<>$3 AND j.node=$1 AND j.resource=$2)
OR EXISTS(SELECT 1 FROM creation_workflow_stages st WHERE st.workflow_id<>$3 AND st.selection->'dependencies' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text)))
OR EXISTS(SELECT 1 FROM creation_workflow_stages st JOIN jobs dependent ON st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',dependent.id))
 LEFT JOIN desired live ON live.node=dependent.node AND live.resource=dependent.resource
 WHERE $6 AND st.workflow_id=$3 AND st.selection->'dependencies' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text))
 AND (dependent.node<>$1 OR dependent.resource<>$2) AND (dependent.state IN ('queued','dispatched','uncertain') OR live.present))
OR EXISTS(
 SELECT 1 FROM (
  SELECT node,spec FROM desired WHERE present AND (resource LIKE 'route:%' OR resource LIKE 'probe:%')
  UNION ALL SELECT node,spec FROM returned_state WHERE present AND (resource LIKE 'route:%' OR resource LIKE 'probe:%')
  UNION ALL SELECT node,command->'resource' FROM jobs WHERE state IN ('queued','dispatched','uncertain') AND (resource LIKE 'route:%' OR resource LIKE 'probe:%')
  UNION ALL SELECT node,command#>'{route_transition,guard}' FROM jobs WHERE state IN ('queued','dispatched','uncertain') AND command ? 'route_transition'
 ) d WHERE (d.node=$1 AND (
  d.spec#>'{route,attachment}' @> jsonb_build_object('engine',$4::text,'instance',$5::text)
  OR ($4='stl' AND d.spec#>>'{route,link_id}'=$5)))
 OR d.spec#>'{probe,spec,dependency}' @> jsonb_build_object('node',$1::text,'resource',$2::text)
 OR d.spec#>'{probe,spec,dependencies}' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text)))
OR EXISTS(SELECT 1 FROM jobs j WHERE j.state IN ('queued','dispatched','uncertain') AND j.command->>'action' IN ('path_measure','path_service_measure') AND
 (j.command#>'{path_workload,direction,sender,dependencies}' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text)) OR
 j.command#>'{path_workload,direction,receiver,dependencies}' @> jsonb_build_array(jsonb_build_object('node',$1::text,'resource',$2::text))))
`, node, resource.Key(), workflow, resource.Engine, resource.Instance, own).Scan(&used)
	return used, err
}

// Discover only current desired resources on the reporting node with
// optional fresh-creation proof and a potentially terminal partial pair.
// Exact history/ownership and current authorization are re-read under
// locks. No persisted second queue, automatic creation replay or scan of
// live hosts. No new cleanup Job is queued for an offline/old Agent.
func (s *Store) cleanupWorkflowHints(ctx context.Context, node string) ([]string, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT st.workflow_id FROM desired d JOIN jobs j ON j.id=d.operation_id
JOIN creation_workflow_stages st ON st.selection->'operations' @> jsonb_build_array(jsonb_build_object('id',j.id))
JOIN creation_workflow_plans p ON p.workflow_id=st.workflow_id
JOIN creation_workflow_stages last ON last.workflow_id=p.workflow_id AND last.revision=p.admitted_through
WHERE d.node=$1 AND p.retirement IS NULL AND p.deletion IS NULL AND d.present AND j.receipt ? 'creation_native_identity' AND p.selection ? 'pair'
AND p.selection->>'epoch'=$2 AND p.selection->>'writer_generation'=$3
AND NOT EXISTS(SELECT 1 FROM creation_workflow_plans newer WHERE newer.workflow_id=p.workflow_id AND newer.revision>p.revision)
AND EXISTS(SELECT 1 FROM jsonb_array_elements(last.selection->'operations') ref JOIN jobs bad ON bad.id=ref->>'id' WHERE bad.state='rejected')
AND EXISTS(SELECT 1 FROM jsonb_array_elements(last.selection->'operations') ref JOIN jobs good ON good.id=ref->>'id'
 JOIN jobs removed ON removed.node=good.node AND removed.resource=good.resource AND removed.seq>good.seq
 WHERE good.state='verified' AND removed.state='verified' AND removed.command->>'action'='remove' AND NOT (removed.command ? 'creation_cleanup') AND removed.receipt->>'observed'='absent')
AND NOT EXISTS(SELECT 1 FROM jobs done WHERE done.command#>>'{creation_cleanup,source_operation}'=j.id AND done.command#>>'{creation_cleanup,workflow_id}'=st.workflow_id)
ORDER BY st.workflow_id`, node, s.epoch, s.writerGeneration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) admitCleanupForPoll(ctx context.Context, node string, features []string) error {
	authority := s.creationCleanupAuthority.Load()
	if authority == nil || !slices.Contains(features, protocol.ResourceFeatureCreationCleanup) {
		return nil
	}
	ids, err := s.cleanupWorkflowHints(ctx, node)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err = s.admitCleanupWorkflow(ctx, node, id, features, *authority); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) admitCleanupWorkflow(ctx context.Context, node, id string, features []string, authority creationCleanupAuthority) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = lockCreationWorkflow(ctx, tx, id); err != nil {
		return err
	}
	v, err := s.readCreationPlanFrom(ctx, tx, id)
	if err != nil {
		return err
	}
	if v.History.Retirement != nil || v.History.Deletion != nil || v.Plan.WriterGeneration != s.writerGeneration || v.Plan.Epoch != s.epoch {
		return nil
	}
	var candidates []protocol.Command
	for _, c := range creationCleanupCandidates(v) {
		if c.Node != node || !c.ResourceFeatureSupported(features) {
			continue
		}
		exists, err := exactRetainedJob(ctx, tx, c)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if err = s.requireCommandSchema(ctx, tx, c); err != nil {
			return err
		}
		candidates = append(candidates, c)
	}
	if len(candidates) == 0 {
		return nil
	}
	// Current removal permission is independent of original creation.
	// Never convert the retained authorizer into a broader grant.
	var principal accessPrincipal
	if scopedCreationOrigin(v.Plan.Origin) {
		principal, err = s.delegatedCreationPrincipal(ctx, tx, v.Plan, true, nil)
		if errors.Is(err, ErrDenied) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	authorize := creationHumanAuthorizer(v.Plan.Origin, v.Plan.Actor, authority.owner, authority.panelOwner)
	if err = s.lockActiveNode(ctx, tx, node); errors.Is(err, ErrDenied) {
		return nil
	} else if err != nil {
		return err
	}
	var admitted []protocol.Command
	for _, c := range candidates {
		if scopedCreationOrigin(v.Plan.Origin) {
			if principal.command("operation_submit", c, true) != nil && principal.command("creation_confirm", c, true) != nil {
				continue
			}
		} else if authorizeCreationStage(ctx, authorize, CreationPlannedStage{ID: "cleanup", Commands: []protocol.Command{c}}) != nil {
			continue
		}
		ok, e := cleanupMayDispatch(ctx, tx, c)
		if e != nil {
			return e
		}
		if !ok {
			continue
		}
		raw, e := json.Marshal(c)
		if e != nil {
			return e
		}
		// Durable dispatch is the arbitration point: no queued auto
		// removal exists to race with a legitimate new use. An interrupted
		// poll response redelivers the same ordinary Job, never a new ID.
		if e = s.enqueueCommandTx(ctx, tx, c, raw); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "UPDATE jobs SET state='dispatched' WHERE id=$1 AND state='queued'", c.ID); e != nil {
			return e
		}
		admitted = append(admitted, c)
	}
	if len(admitted) == 0 {
		return nil
	}
	if err = tx.Commit(ctx); err == nil {
		s.recordEnqueuedSchemas(admitted)
	}
	return err
}

// Retained status is evidence, not a claim about an unobserved live
// provider. The original member selection remains visible and independent
// resources are never projected as automatically removed.
type CreationCleanupFinding struct {
	Node        string
	Resource    string
	OperationID string
	JobID       string
	State       string
	MessageKey  string
}

func observeCleanupFindings(ctx context.Context, tx pgx.Tx, plan CreationPlanRecord, history *CreationWorkflowView) error {
	failure := history.terminalFailure
	if failure == nil {
		return nil
	}
	v := CreationPlanView{Plan: plan, History: *history, Progress: CreationPlanProgress{State: "failed", Failure: failure}}
	eligible := map[string]protocol.Command{}
	for _, c := range creationCleanupCandidates(v) {
		eligible[c.CreationCleanup.SourceOperation] = c
	}
	seen := map[string]bool{}
	for _, st := range history.Stages {
		for _, ch := range st.Children {
			j := ch.Job
			if j == nil || j.State != "verified" || j.Command.Action != "ensure" || !j.Command.Resource.IsEngineInstance() || seen[j.Command.ID] {
				continue
			}
			seen[j.Command.ID] = true
			f := CreationCleanupFinding{Node: j.Command.Node, Resource: j.Command.Resource.Key(), OperationID: j.Command.ID, State: "preserved", MessageKey: "connection_cleanup_preserved"}
			if j.Command.ID == failure.OperationID {
				f.JobID, f.State, f.MessageKey = failure.RemovalOperationID, "verified", "connection_cleanup_removed"
			} else if c, ok := eligible[j.Command.ID]; ok {
				retained, err := readJob(ctx, tx, c.ID)
				if err == nil {
					if retained.Command.Fingerprint() != c.Fingerprint() || validatePreparedStageJob(retained) != nil {
						return creationPlanIntegrity()
					}
					f.JobID, f.State = c.ID, retained.State
					switch retained.State {
					case "verified":
						if retained.Receipt == nil || retained.Receipt.Observed != "absent" {
							return creationPlanIntegrity()
						}
						f.MessageKey = "connection_cleanup_removed"
					case "rejected":
						f.MessageKey = "connection_cleanup_preserved"
					default:
						f.MessageKey = "connection_cleanup_guidance"
					}
				} else if errors.Is(err, pgx.ErrNoRows) {
					if history.Retirement != nil {
						failure.Cleanup = append(failure.Cleanup, f)
						continue
					}
					may, err := cleanupMayDispatch(ctx, tx, c)
					if err != nil {
						return err
					}
					if may {
						f.State, f.MessageKey = "awaiting", "connection_cleanup_awaiting"
					}
				} else {
					return err
				}
			}
			failure.Cleanup = append(failure.Cleanup, f)
		}
	}
	return nil
}
