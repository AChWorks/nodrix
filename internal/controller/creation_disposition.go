package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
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

// Same-writer partial correction preserves the original verified Jobs.
// Its dependency, however, must describe the exact current retained
// member, not permanently require the historical successful Job ID.
func correctionRetainedJobs(pair *CreationPair, epoch, writer string, history CreationWorkflowView) []Job {
	if pair == nil || history.Revision == 0 {
		return nil
	}
	last := history.Stages[history.Revision-1]
	if last.EffectState != "partial" || last.Record.Epoch != epoch || last.Record.WriterGeneration != writer {
		return nil
	}
	var out []Job
	for _, ch := range last.Children {
		if ch.Job != nil && ch.Job.State == "verified" && ch.Job.Command.Action == "ensure" {
			out = append(out, *ch.Job)
		}
	}
	return out
}

func retainedCorrectionSelection(c protocol.Command) InspectSelection {
	return InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration, Fence: c.Fence}
}

var errRetainedMemberConflict = fmt.Errorf("retained creation member conflict: %w", ErrConflict)

const retainedMemberGuidance = "; inspect the current member, reconcile any unresolved effect, then refresh the correction review or select a new reviewed connection using the valid resource"

func correctionMemberConflict(c protocol.Command, reason string) error {
	return diagnostic.WithDetail("creation.correction.retained_member", "conflict",
		"node "+c.Node+" resource "+c.Resource.Key()+": "+reason+retainedMemberGuidance, errRetainedMemberConflict)
}

// Only authored, validated resource-selection diagnostics are exposed
// by the existing API and UI error paths.
func IsCreationRetainedMemberConflictDiagnostic(message string) bool {
	head, reason, ok := strings.Cut(message, ": ")
	if !ok {
		return false
	}
	fields := strings.Fields(head)
	if len(fields) != 4 || fields[0] != "node" || fields[2] != "resource" || !protocol.ValidID(fields[1]) {
		return false
	}
	engine, instance, ok := strings.Cut(fields[3], ":")
	if !ok || !protocol.ValidID(engine) || !protocol.ValidID(instance) || head != "node "+fields[1]+" resource "+fields[3] {
		return false
	}
	reason, ok = strings.CutSuffix(reason, retainedMemberGuidance)
	return ok && slices.Contains([]string{
		"retained managed selection or authority changed",
		"retained native configuration changed",
		"a retained member operation is pending or unresolved",
		"protected pairing selection changed",
		"retained origin evidence unavailable",
		"retained origin evidence changed",
		"retained origin configuration differs",
		"retained member incarnation or native configuration changed",
		"current selection is not a verified equivalent Ensure",
		"retained no-effect continuity is unqualified",
		"exact native continuity needs a current lifecycle inspection",
		"native incarnation could not be confirmed unchanged",
		"reviewed retained member selection changed",
	}, reason)
}

// Qualify an equivalent refreshed managed selection against the original
// verified effect. Native continuity is evidence, not a health claim.
// Legacy receipts retain their existing exact managed-record semantics;
// when a fresh native witness exists, do not substitute name/spec equality
// for that witness. A matching existing lifecycle inspection can establish
// the same incarnation for a peer which did not report Ensure continuity.
func correctionCurrentMember(ctx context.Context, tx pgx.Tx, original Job, remember func(InspectSelection)) (InspectSelection, error) {
	c := original.Command
	sel := retainedCorrectionSelection(c)
	conflict := func(reason string) (InspectSelection, error) { return sel, correctionMemberConflict(c, reason) }
	if original.Receipt == nil || validatePreparedStageJob(original) != nil {
		return sel, creationPlanIntegrity()
	}
	if err := checkCreationCleanupInFlight(ctx, tx, sel.Node, sel.Resource); err != nil {
		return sel, err
	}
	record, err := readCurrentResourceRecord(ctx, tx, sel.Node, sel.Resource, sel.Fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (record.localAuthority || record.source != "central" || record.present == nil || !*record.present) {
		return conflict("retained managed selection or authority changed")
	}
	if err != nil {
		return sel, err
	}
	expected, err := original.Receipt.VerifiedResource(c)
	if err != nil {
		return sel, err
	}
	current, err := record.resource(sel.Resource)
	if err != nil {
		return sel, err
	}
	want, _ := json.Marshal(expected)
	actual, _ := json.Marshal(current)
	if string(want) != string(actual) {
		return conflict("retained native configuration changed")
	}
	// Pending/uncertain work on this exact current authority cannot prove
	// continued validity. Independent resources are unaffected.
	var unresolved bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE node=$1 AND resource=$2 AND state IN ('queued','dispatched','uncertain')
 AND command->>'epoch'=$3 AND coalesce(command->>'writer_generation','')=$4 AND command->'fence'=to_jsonb($5::bigint)
 AND command->>'action' NOT IN ('inspect','measure','route_prepare'))`, c.Node, c.Resource.Key(), c.Epoch, c.WriterGeneration, c.Fence).Scan(&unresolved)
	if err != nil {
		return sel, err
	}
	if unresolved {
		return conflict("a retained member operation is pending or unresolved")
	}
	if record.operation == c.ID {
		return sel, checkStageDependency(ctx, tx, sel)
	}
	if remember != nil {
		remember(sel)
	}
	if c.QuickPairing != nil {
		return conflict("protected pairing selection changed")
	}
	// All later verified effects on this key must be compatible Ensure
	// observations. A remove/recreate, adoption, changed configuration,
	// authority transition or different native origin cannot be a refresh.
	anchor := c.Fingerprint()
	if protocol.ValidDigest(original.Receipt.EnsureContinuity) {
		anchor = original.Receipt.EnsureContinuity
	}
	witness := *original.Receipt
	if anchor != c.Fingerprint() {
		var origin Job
		var raw []byte
		var fp string
		err = tx.QueryRow(ctx, `SELECT command,state,receipt,fingerprint FROM jobs WHERE node=$1 AND resource=$2 AND fingerprint=$3`, c.Node, c.Resource.Key(), anchor).Scan(&origin.Command, &origin.State, &raw, &fp)
		if errors.Is(err, pgx.ErrNoRows) {
			return conflict("retained origin evidence unavailable")
		}
		if err != nil {
			return sel, err
		}
		origin.Receipt = &protocol.Receipt{}
		if json.Unmarshal(raw, origin.Receipt) != nil || origin.Command.Fingerprint() != fp || validatePreparedStageJob(origin) != nil || origin.State != "verified" ||
			origin.Command.Action != "ensure" || origin.Command.QuickPairing != nil || origin.Command.Node != c.Node || origin.Command.Epoch != c.Epoch || origin.Command.WriterGeneration != c.WriterGeneration || origin.Command.Fence != c.Fence ||
			protocol.ValidDigest(origin.Receipt.EnsureContinuity) {
			return conflict("retained origin evidence changed")
		}
		originSpec, _ := json.Marshal(origin.Command.Resource)
		if string(originSpec) != string(want) {
			return conflict("retained origin configuration differs")
		}
		witness = *origin.Receipt
	}
	rows, err := tx.Query(ctx, `SELECT j.command,j.state,j.receipt,j.fingerprint,j.seq FROM jobs original JOIN jobs j
 ON j.node=original.node AND j.resource=original.resource AND j.seq>original.seq
 WHERE original.id=$1 AND original.fingerprint=$2 AND j.state='verified' AND j.command->>'action' NOT IN ('inspect','measure','route_prepare','reconcile')
 ORDER BY j.seq`, c.ID, c.Fingerprint())
	if err != nil {
		return sel, err
	}
	found := false
	needNativeReadback := false
	var latestSeq int64
	for rows.Next() {
		var j Job
		var raw []byte
		var fp string
		var seq int64
		if err = rows.Scan(&j.Command, &j.State, &raw, &fp, &seq); err != nil {
			rows.Close()
			return sel, err
		}
		j.Receipt = &protocol.Receipt{}
		if json.Unmarshal(raw, j.Receipt) != nil || j.Command.Fingerprint() != fp || validatePreparedStageJob(j) != nil {
			rows.Close()
			return sel, creationPlanIntegrity()
		}
		q := j.Command
		resource, _ := json.Marshal(q.Resource)
		if q.Action != "ensure" || q.QuickPairing != nil || q.Node != c.Node || q.Epoch != c.Epoch || q.WriterGeneration != c.WriterGeneration || q.Fence != c.Fence ||
			string(resource) != string(want) || j.Receipt.HasCreationProof(q) || protocol.ValidDigest(j.Receipt.EnsureContinuity) && j.Receipt.EnsureContinuity != anchor {
			rows.Close()
			return conflict("retained member incarnation or native configuration changed")
		}
		if j.Receipt.EnsureContinuity == protocol.EnsureContinuityUnqualified || j.Receipt.EnsureContinuity == "" && witness.CreationNativeIdentity != "" {
			needNativeReadback = true
		}
		if remember != nil {
			remember(retainedCorrectionSelection(q))
		}
		if q.ID == record.operation {
			found = true
			latestSeq = seq
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return sel, err
	}
	if !found {
		return conflict("current selection is not a verified equivalent Ensure")
	}
	if needNativeReadback {
		if witness.CreationNativeIdentity == "" {
			return conflict("retained no-effect continuity is unqualified")
		}
		var raw []byte
		var inspection protocol.Command
		var fp string
		// A previously admitted exact lifecycle readback may qualify the
		// known incarnation. Do not enqueue a mandatory new probe.
		err = tx.QueryRow(ctx, `SELECT command,receipt,fingerprint FROM jobs
   WHERE node=$1 AND resource=$2 AND seq>$3 AND command->>'action'='inspect' AND command ? 'instance_lifecycle'
   ORDER BY seq DESC LIMIT 1`, c.Node, c.Resource.Key(), latestSeq).Scan(&inspection, &raw, &fp)
		if errors.Is(err, pgx.ErrNoRows) {
			return conflict("exact native continuity needs a current lifecycle inspection")
		}
		if err != nil {
			return sel, err
		}
		var observed protocol.Receipt
		inspected, _ := json.Marshal(inspection.Resource)
		if json.Unmarshal(raw, &observed) != nil || inspection.Validate() != nil || inspection.Fingerprint() != fp || observed.ValidateFor(inspection, "remote") != nil || observed.State != "verified" ||
			inspection.Epoch != c.Epoch || inspection.WriterGeneration != c.WriterGeneration || inspection.Fence != c.Fence || string(inspected) != string(want) ||
			observed.LocalAuthority || observed.DesiredLifecycle != protocol.InstanceActive || observed.NativeLifecycle != protocol.InstanceActive ||
			observed.NativeInstanceIdentity != witness.CreationNativeIdentity || observed.NativeInstanceRevision != witness.CreationNativeRevision {
			return conflict("native incarnation could not be confirmed unchanged")
		}
	}
	sel.OperationID = record.operation
	return sel, checkStageDependency(ctx, tx, sel)
}

// Preview binds refreshed evidence in the existing reviewed dependency
// list, hence the ordinary plan digest. Preserve the historical successful
// command and receipt; exact later references to that command follow the
// reviewed refreshed selection, not an inferred resource name.
func reviewCorrectionMembers(ctx context.Context, tx pgx.Tx, p *CreationPlanSubmission, epoch, writer string, history CreationWorkflowView) error {
	if len(p.Stages) == 0 {
		return nil
	}
	for _, j := range correctionRetainedJobs(p.Pair, epoch, writer, history) {
		if !slices.ContainsFunc(p.Stages[0].Commands, func(c protocol.Command) bool {
			return c.ID == j.Command.ID && c.Fingerprint() == j.Command.Fingerprint()
		}) {
			return creationConflict("correction_preserve_verified")
		}
		old := retainedCorrectionSelection(j.Command)
		var equivalent []InspectSelection
		selected, err := correctionCurrentMember(ctx, tx, j, func(sel InspectSelection) { equivalent = append(equivalent, sel) })
		if err != nil {
			return err
		}
		if samePairSelection(old, selected) {
			continue
		}
		for i := range p.Stages {
			deps := append([]InspectSelection{}, p.Stages[i].Dependencies...)
			for k, dep := range deps {
				if slices.ContainsFunc(equivalent, func(prior InspectSelection) bool { return samePairSelection(dep, prior) }) {
					deps[k] = selected
				}
			}
			p.Stages[i].Dependencies = deps
		}
		first := &p.Stages[0]
		found := false
		for _, dep := range first.Dependencies {
			if samePairSelection(dep, selected) {
				found = true
				break
			}
		}
		if !found {
			first.Dependencies = append(first.Dependencies, selected)
		}
	}
	return nil
}

// Under the existing sorted node lock, recheck the exact reviewed
// selection, even if a newer equally valid refresh has since completed.
// Never silently update a confirmed review or duplicate the old effect.
func confirmCorrectionMembers(ctx context.Context, tx pgx.Tx, plan CreationPlanRecord, history CreationWorkflowView) ([]InspectSelection, error) {
	var retained []InspectSelection
	for _, j := range correctionRetainedJobs(plan.Pair, plan.Epoch, plan.WriterGeneration, history) {
		old := retainedCorrectionSelection(j.Command)
		current, err := correctionCurrentMember(ctx, tx, j, nil)
		if err != nil {
			return nil, err
		}
		found := false
		for _, dep := range plan.Stages[0].Dependencies {
			if samePairSelection(dep, current) {
				found = true
				break
			}
		}
		if !samePairSelection(old, current) && !found {
			return nil, correctionMemberConflict(j.Command, "reviewed retained member selection changed")
		}
		if !found {
			retained = append(retained, current)
		}
	}
	return retained, nil
}
