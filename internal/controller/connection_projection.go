package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// These projections retain at most one page of workflow histories at a time.
// The catalog remains the authority for exact detail; this reader uses the
// same validation, membership and retirement rules without per-child reads.
const projectedWorkflowBatch = 64

type projectedWorkflow struct {
	plans   []retainedCreationPlan
	history CreationWorkflowView
	name    *ConnectionRecord
}

func (s *Store) visitProjectedWorkflows(ctx context.Context, tx pgx.Tx, nodes []string, keys []accessPair, allow connectionAuthorize, visit func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error)) error {
	after := ""
	for {
		// An inventory page needs only plans which can contain one of its
		// selections. Include every revision: an admitted old stage can
		// remain a member after a correction. The latest pair node filter
		// is identical to the catalog's node filter.
		rows, err := tx.Query(ctx, `SELECT p.workflow_id FROM creation_workflow_plans p
 JOIN creation_workflow_plans initial ON initial.workflow_id=p.workflow_id AND initial.revision=1
 WHERE p.workflow_id>$1 AND p.selection ? 'pair'
 AND NOT EXISTS (SELECT 1 FROM creation_workflow_plans n WHERE n.workflow_id=p.workflow_id AND n.revision>p.revision)
 AND (coalesce(cardinality($3::text[]),0)=0 OR p.selection->'pair'->>'node_a'=ANY($3::text[]) OR p.selection->'pair'->>'node_b'=ANY($3::text[]))
 AND ($2::jsonb IS NULL OR (
   EXISTS (SELECT 1 FROM jsonb_to_recordset($2::jsonb) AS k(node text,resource text)
     WHERE k.node IN (p.selection->'pair'->>'node_a',p.selection->'pair'->>'node_b'))
   AND EXISTS (SELECT 1 FROM creation_workflow_plans h
     CROSS JOIN LATERAL jsonb_array_elements(h.selection->'stages') st
     CROSS JOIN LATERAL jsonb_to_recordset($2::jsonb) AS k(node text,resource text)
     WHERE h.workflow_id=p.workflow_id AND (
       EXISTS (SELECT 1 FROM jsonb_array_elements(st->'dependencies') d WHERE d->>'node'=k.node AND d->>'resource'=k.resource)
       OR EXISTS (SELECT 1 FROM jsonb_array_elements(st->'commands') c WHERE c->>'node'=k.node AND (c->'resource'->>'engine')||':'||(c->'resource'->>'instance')=k.resource)))))
 ORDER BY p.workflow_id LIMIT $4`, after, accessSQLScope(keys), nodes, projectedWorkflowBatch)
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
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		batch, err := s.readProjectedWorkflows(ctx, tx, ids)
		if err != nil {
			return err
		}
		for _, id := range ids {
			c, err := s.projectedConnection(id, batch[id])
			if err != nil {
				return err
			}
			if allow != nil {
				if err = allow(c.scope); errors.Is(err, ErrDenied) {
					continue
				} else if err != nil {
					return err
				}
			}
			next, err := visit(c.row, c.scope, c.members)
			if err != nil || !next {
				return err
			}
		}
		after = ids[len(ids)-1]
		if len(ids) < projectedWorkflowBatch {
			return nil
		}
	}
}

func (s *Store) projectedConnection(id string, w *projectedWorkflow) (connectionProjection, error) {
	v, err := s.creationPlanView(w.plans, w.history)
	if err != nil {
		return connectionProjection{}, err
	}
	if v.Plan.Pair == nil {
		return connectionProjection{}, pgx.ErrNoRows
	}
	members := creationPairMembers(w.plans, w.history)
	scope := connectionScope(id, v.Plan.Pair, memberSelections(members))
	name := w.plans[0].Name
	if name == "" {
		name = id
	}
	if w.name != nil {
		name = w.name.Name
	}
	retired := w.history.Retirement != nil || w.history.Deletion == nil && v.Progress.Failure != nil
	return connectionProjection{summarizeConnection(connectionWorkflow, id, name, v.Plan.Revision, retired, members, v.Plan.Pair, &v.Progress), members, scope}, nil
}

func memberSelections(members []CreationPairMember) []InspectSelection {
	out := make([]InspectSelection, 0, len(members))
	for _, m := range members {
		out = append(out, m.Selection)
	}
	return out
}

func (s *Store) readProjectedWorkflows(ctx context.Context, tx pgx.Tx, ids []string) (map[string]*projectedWorkflow, error) {
	out := make(map[string]*projectedWorkflow, len(ids))
	for _, id := range ids {
		out[id] = &projectedWorkflow{history: CreationWorkflowView{ID: id, Stages: []CreationStageView{}}}
	}
	rows, err := tx.Query(ctx, `SELECT workflow_id,revision,selection,selection_sha256 FROM creation_workflow_stages WHERE workflow_id=ANY($1::text[]) ORDER BY workflow_id,revision`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, fp string
		var revision int64
		var raw []byte
		if err = rows.Scan(&id, &revision, &raw, &fp); err != nil {
			rows.Close()
			return nil, err
		}
		h := &out[id].history
		if revision != h.Revision+1 {
			rows.Close()
			return nil, creationPlanIntegrity()
		}
		r, e := decodeCreationStage(raw, fp, id, revision)
		if e != nil {
			rows.Close()
			return nil, e
		}
		v := CreationStageView{Record: r, WriterState: "current", Children: []CreationStageChild{}}
		if r.Epoch != s.epoch || r.WriterGeneration != s.writerGeneration {
			v.WriterState = "historical"
		}
		h.Stages = append(h.Stages, v)
		h.Revision = revision
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	jobs := map[string]Job{}
	rows, err = tx.Query(ctx, `SELECT j.id,j.command,j.state,j.receipt,j.cancel_requested FROM jobs j WHERE j.id IN
 (SELECT op->>'id' FROM creation_workflow_stages st CROSS JOIN LATERAL jsonb_array_elements(st.selection->'operations') op WHERE st.workflow_id=ANY($1::text[]))`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id string
		var j Job
		var raw []byte
		if err = rows.Scan(&id, &j.Command, &j.State, &raw, &j.CancelRequested); err != nil {
			rows.Close()
			return nil, err
		}
		if len(raw) != 0 {
			j.Receipt = &protocol.Receipt{}
			if err = json.Unmarshal(raw, j.Receipt); err != nil {
				rows.Close()
				return nil, err
			}
		}
		jobs[id] = j
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, w := range out {
		for i := range w.history.Stages {
			stage := &w.history.Stages[i]
			for _, ref := range stage.Record.Operations {
				child := CreationStageChild{Reference: ref}
				if j, ok := jobs[ref.ID]; ok {
					child, err = validateCreationChild(stage.Record, ref, j)
					if err != nil {
						return nil, err
					}
				}
				stage.Children = append(stage.Children, child)
			}
			stage.EffectState = creationEffectState(stage.Children)
		}
	}
	rows, err = tx.Query(ctx, `SELECT workflow_id,revision,admitted_through,selection,selection_sha256,retirement,retirement_sha256,deletion,deletion_sha256 FROM creation_workflow_plans WHERE workflow_id=ANY($1::text[]) ORDER BY workflow_id,revision`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id, fp string
		var rev, through int64
		var raw, retirement, deletion []byte
		var retirementFP, deletionFP *string
		if err = rows.Scan(&id, &rev, &through, &raw, &fp, &retirement, &retirementFP, &deletion, &deletionFP); err != nil {
			rows.Close()
			return nil, err
		}
		w := out[id]
		r, e := decodeCreationPlan(raw, fp, id, rev)
		if e != nil {
			rows.Close()
			return nil, e
		}
		h := &w.history
		if h.Retirement != nil || h.Deletion != nil {
			rows.Close()
			return nil, creationPlanIntegrity()
		}
		h.Retirement, err = decodeConnectionRetirement(retirement, retirementFP, id, rev, through)
		if err == nil {
			h.Deletion, err = decodeConnectionDelete(deletion, deletionFP, id, rev, through)
		}
		if err != nil || h.Deletion == nil && h.Retirement != nil && h.Retirement.Mode == ConnectionRetirementDelete {
			rows.Close()
			if err != nil {
				return nil, err
			}
			return nil, creationPlanIntegrity()
		}
		w.plans = append(w.plans, retainedCreationPlan{r, through})
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, w := range out {
		if err = validateCreationPlanHistory(w.plans, w.history); err != nil {
			return nil, err
		}
		if w.history.Deletion != nil {
			if err = validateDeleteHistory(w.history); err != nil {
				return nil, err
			}
		}
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (workflow_id) workflow_id,revision,writer_generation,name,change_sha256,actor,created_at FROM connection_workflow_names WHERE workflow_id=ANY($1::text[]) ORDER BY workflow_id,revision DESC`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r := ConnectionRecord{Kind: connectionWorkflow}
		if err = rows.Scan(&r.ID, &r.Revision, &r.WriterGeneration, &r.Name, &r.changeDigest, &r.UpdatedBy, &r.UpdatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		r, err = validateWorkflowConnectionName(r)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out[r.ID].name = &r
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = projectedWorkflowFailures(ctx, tx, out); err != nil {
		return nil, err
	}
	return out, nil
}

// Only an exact, verified later ordinary removal makes a partial workflow
// terminal. The cleanup guidance is detail-only and does not decide counts
// or membership; no resource authority is changed by this projection.
func projectedWorkflowFailures(ctx context.Context, tx pgx.Tx, batch map[string]*projectedWorkflow) error {
	type candidate struct {
		ID          string          `json:"id"`
		Fingerprint string          `json:"fingerprint"`
		Epoch       string          `json:"epoch"`
		Writer      string          `json:"writer"`
		Fence       int64           `json:"fence"`
		Resource    json.RawMessage `json:"resource"`
	}
	var candidates []candidate
	for _, w := range batch {
		h := &w.history
		if len(w.plans) == 0 || w.plans[len(w.plans)-1].Pair == nil || h.Revision == 0 || creationHistoryMissing(*h) {
			continue
		}
		last := h.Stages[h.Revision-1]
		if last.EffectState != "partial" {
			continue
		}
		for _, child := range last.Children {
			j := child.Job
			if j == nil || j.State != "verified" || j.Command.Action != "ensure" || j.Receipt == nil || j.Receipt.Observed != "present" {
				continue
			}
			resource, err := j.Receipt.VerifiedResource(j.Command)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(resource)
			if err != nil {
				return err
			}
			c := j.Command
			candidates = append(candidates, candidate{c.ID, c.Fingerprint(), c.Epoch, c.WriterGeneration, c.Fence, raw})
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	type removal struct {
		command protocol.Command
		at      time.Time
		seq     int64
	}
	found := map[string]removal{}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (j.id) j.id,r.command,r.receipt,r.fingerprint,coalesce(r.finished_at,r.created_at),r.seq
 FROM jsonb_to_recordset($1::jsonb) AS c(id text,fingerprint text,epoch text,writer text,fence bigint,resource jsonb)
 JOIN jobs j ON j.id=c.id AND j.fingerprint=c.fingerprint
 JOIN jobs r ON r.node=j.node AND r.resource=j.resource AND r.seq>j.seq
 WHERE r.state='verified' AND r.command->>'action'='remove' AND NOT (r.command ? 'creation_cleanup')
 AND r.command->>'epoch'=c.epoch AND coalesce(r.command->>'writer_generation','')=c.writer
 AND r.command->'fence'=to_jsonb(c.fence) AND r.command->'resource'=c.resource AND r.receipt->>'observed'='absent'
 ORDER BY j.id,coalesce(r.finished_at,r.created_at),r.seq`, candidates)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, fingerprint string
		var r removal
		var receipt protocol.Receipt
		if err = rows.Scan(&id, &r.command, &receipt, &fingerprint, &r.at, &r.seq); err != nil {
			rows.Close()
			return err
		}
		if r.command.Validate() != nil || r.command.Fingerprint() != fingerprint || receipt.State != "verified" || receipt.ValidateFor(r.command, "remote") != nil || !receipt.Match(r.command) || receipt.Observed != "absent" {
			rows.Close()
			return creationPlanIntegrity()
		}
		found[id] = r
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	for _, w := range batch {
		h := &w.history
		if len(w.plans) == 0 || w.plans[len(w.plans)-1].Pair == nil || h.Revision == 0 || creationHistoryMissing(*h) {
			continue
		}
		last := h.Stages[h.Revision-1]
		if last.EffectState != "partial" {
			continue
		}
		var earliest removal
		for _, child := range last.Children {
			if child.Job == nil {
				continue
			}
			c := child.Job.Command
			r, ok := found[c.ID]
			if !ok {
				continue
			}
			if h.terminalFailure == nil || r.at.Before(earliest.at) || r.at.Equal(earliest.at) && r.seq < earliest.seq {
				earliest = r
				h.terminalFailure = &CreationFailureFinding{Reason: "verified_member_removed", Node: c.Node, Resource: c.Resource.Key(), OperationID: c.ID, RemovalOperationID: r.command.ID}
			}
		}
	}
	// Validate retained cleanup receipts as the detail reader does, without
	// calculating dispatch guidance (which cannot affect retirement).
	expected := map[string]protocol.Command{}
	checkCurrent := map[string]bool{}
	for _, w := range batch {
		h := w.history
		if h.terminalFailure == nil {
			continue
		}
		v := CreationPlanView{Plan: w.plans[len(w.plans)-1].CreationPlanRecord, History: h, Progress: CreationPlanProgress{State: "failed", Failure: h.terminalFailure}}
		for _, c := range creationCleanupCandidates(v) {
			expected[c.ID] = c
			checkCurrent[c.ID] = h.Retirement == nil
		}
	}
	if len(expected) == 0 {
		return nil
	}
	ids := make([]string, 0, len(expected))
	for id := range expected {
		ids = append(ids, id)
	}
	rows, err = tx.Query(ctx, `SELECT id,command,state,receipt,cancel_requested FROM jobs WHERE id=ANY($1::text[])`, ids)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		var j Job
		var raw []byte
		if err = rows.Scan(&id, &j.Command, &j.State, &raw, &j.CancelRequested); err != nil {
			rows.Close()
			return err
		}
		if len(raw) > 0 {
			j.Receipt = &protocol.Receipt{}
			if err = json.Unmarshal(raw, j.Receipt); err != nil {
				rows.Close()
				return err
			}
		}
		if j.Command.Fingerprint() != expected[id].Fingerprint() || validatePreparedStageJob(j) != nil ||
			j.State == "verified" && (j.Receipt == nil || j.Receipt.Observed != "absent") {
			rows.Close()
			return creationPlanIntegrity()
		}
		delete(checkCurrent, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	type currentCandidate struct {
		Node      string `json:"node"`
		Resource  string `json:"resource"`
		Operation string `json:"operation"`
		Fence     int64  `json:"fence"`
	}
	var current []currentCandidate
	for id, check := range checkCurrent {
		if check {
			c := expected[id]
			current = append(current, currentCandidate{c.Node, c.Resource.Key(), c.CreationCleanup.SourceOperation, c.Fence})
		}
	}
	if len(current) == 0 {
		return nil
	}
	rows, err = tx.Query(ctx, "SELECT k.resource,k.operation,"+currentResourceRecordFields+currentResourceRecordTables+`
 JOIN jsonb_to_recordset($1::jsonb) AS k(node text,resource text,operation text,fence bigint)
 ON k.node=a.node AND k.resource=a.resource AND k.fence=a.fence`, current)
	if err != nil {
		return err
	}
	for rows.Next() {
		var key, operation string
		var r currentResourceRecord
		if err = rows.Scan(&key, &operation, &r.spec, &r.present, &r.source, &r.operation, &r.localAuthority); err != nil {
			rows.Close()
			return err
		}
		if !r.localAuthority && r.source == "central" && r.operation == operation && r.present != nil && *r.present {
			if _, err = r.resource(key); err != nil {
				rows.Close()
				return err
			}
		}
	}
	rows.Close()
	return rows.Err()
}
