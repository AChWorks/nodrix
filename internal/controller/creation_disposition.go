package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// CreationFailureFinding describes a definitively invalidated attempt,
// not a network-health verdict or authorization to remove other members.
type CreationFailureFinding struct {
	Reason             string
	Node               string
	Resource           string
	OperationID        string
	RemovalOperationID string
	Cleanup            []CreationCleanupFinding `json:",omitempty"`
}

// A partial stage may be corrected only while its exact successful
// children still exist. A later verified removal of one of those
// children makes preserving that stage impossible. Derive the terminal
// disposition from retained immutable ordinary receipts rather than
// inventing an abandonment button or a second operation journal.
func (s *Store) observeCreationFailure(ctx context.Context, tx pgx.Tx, plans []retainedCreationPlan, history *CreationWorkflowView) error {
	if len(plans) == 0 || plans[len(plans)-1].Pair == nil || history.Revision == 0 || creationHistoryMissing(*history) {
		return nil
	}
	last := history.Stages[history.Revision-1]
	if last.EffectState != "partial" {
		return nil
	}
	// Select the earliest retained verified ordinary removal across
	// the partial stage, not the first member in presentation order or
	// the latest removal of its name after a later fresh creation.
	var firstTime time.Time
	var firstSeq int64
	for _, child := range last.Children {
		j := child.Job
		if j == nil || j.State != "verified" || j.Command.Action != "ensure" || j.Receipt == nil || j.Receipt.Observed != "present" {
			continue
		}
		c := j.Command
		resource, err := j.Receipt.VerifiedResource(c)
		if err != nil {
			return diagnostic.Wrap("creation.failure.verified_resource", err)
		}
		raw, err := json.Marshal(resource)
		if err != nil {
			return err
		}
		// Compare the exact resource, epoch, writer and fence. An unrelated
		// later incarnation, missing result, detach, or uncertain removal
		// must never become proof of absence.
		var removal protocol.Command
		var receipt protocol.Receipt
		var fingerprint string
		var finished time.Time
		var seq int64
		err = tx.QueryRow(ctx, `SELECT r.command,r.receipt,r.fingerprint,coalesce(r.finished_at,r.created_at),r.seq FROM jobs j JOIN jobs r
ON r.node=j.node AND r.resource=j.resource AND r.seq>j.seq
WHERE j.id=$1 AND j.fingerprint=$2 AND r.state='verified'
AND r.command->>'action'='remove' AND NOT (r.command ? 'creation_cleanup') AND r.command->>'epoch'=$3
AND coalesce(r.command->>'writer_generation','')=$4 AND r.command->'fence'=to_jsonb($5::bigint)
AND r.command->'resource'=$6::jsonb AND r.receipt->>'observed'='absent'
ORDER BY coalesce(r.finished_at,r.created_at),r.seq LIMIT 1`, c.ID, c.Fingerprint(), c.Epoch, c.WriterGeneration, c.Fence, raw).Scan(&removal, &receipt, &fingerprint, &finished, &seq)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return diagnostic.Wrap("creation.failure.removal", err)
		}
		if removal.Validate() != nil || removal.Fingerprint() != fingerprint || receipt.State != "verified" || receipt.ValidateFor(removal, "remote") != nil || !receipt.Match(removal) || receipt.Observed != "absent" {
			return creationPlanIntegrity()
		}
		if history.terminalFailure == nil || finished.Before(firstTime) || finished.Equal(firstTime) && seq < firstSeq {
			firstTime, firstSeq = finished, seq
			history.terminalFailure = &CreationFailureFinding{Reason: "verified_member_removed", Node: c.Node, Resource: c.Resource.Key(), OperationID: c.ID, RemovalOperationID: removal.ID}
		}
	}
	if history.terminalFailure != nil {
		return observeCleanupFindings(ctx, tx, plans[len(plans)-1].CreationPlanRecord, history)
	}
	return nil
}

// Same-writer ordinary correction must not treat an old successful Job
// as evidence that its member still exists. Include the exact retained
// dependency in the existing locked admission check; no new native
// operation, no automatic retry and no change to historical review shape.
func correctionRetainedDependencies(plan CreationPlanRecord, history CreationWorkflowView) []InspectSelection {
	if plan.Pair == nil || history.Revision == 0 {
		return nil
	}
	last := history.Stages[history.Revision-1]
	if last.EffectState != "partial" || last.Record.Epoch != plan.Epoch || last.Record.WriterGeneration != plan.WriterGeneration {
		return nil
	}
	var out []InspectSelection
	for _, child := range last.Children {
		if child.Job == nil || child.Job.State != "verified" {
			continue
		}
		c := child.Job.Command
		if c.Action != "ensure" {
			continue
		}
		out = append(out, InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID,
			Epoch: c.Epoch, WriterGeneration: c.WriterGeneration, Fence: c.Fence})
	}
	return out
}
