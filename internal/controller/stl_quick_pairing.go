package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func pairingConflict(stage string) error {
	return diagnostic.Known("creation.quick_pairing."+stage, "conflict", ErrConflict)
}

func samePairingResource(a, b protocol.Resource) bool {
	x, e := json.Marshal(a)
	y, e2 := json.Marshal(b)
	return e == nil && e2 == nil && bytes.Equal(x, y)
}

func isPairingCreator(c protocol.Command) bool {
	return c.QuickPairing != nil && c.Action == "ensure" && c.Node == c.QuickPairing.Selection.Handoff.Sender
}

func pairingSourceMatches(c, source protocol.Command) bool {
	p := c.QuickPairing
	if p == nil || !isPairingCreator(source) || source.ID != p.SourceOperation ||
		source.Epoch != c.Epoch || !p.Selection.Equal(source.QuickPairing.Selection) {
		return false
	}
	if p.UsesHistoricalSource() {
		return source.WriterGeneration != c.WriterGeneration &&
			source.WriterGeneration == p.HistoricalSourceWriter &&
			source.Fingerprint() == p.HistoricalSourceFingerprint
	}
	return source.WriterGeneration == c.WriterGeneration
}

func pairingSourceResult(c protocol.Command, source Job) (protocol.Resource, error) {
	if !pairingSourceMatches(c, source.Command) || source.State != "verified" || source.Receipt == nil ||
		validatePreparedStageJob(source) != nil || source.Receipt.QuickPairingResource == nil {
		return protocol.Resource{}, pairingConflict("source_result")
	}
	v := *source.Receipt.QuickPairingResource
	if !c.QuickPairing.Selection.MatchesCommittedSender(v) {
		return protocol.Resource{}, pairingConflict("source_result")
	}
	return v, nil
}

// Validate that a reviewed reference belongs to its own earlier workflow
// stage, not to an arbitrary job ID or a same-stage unresolved output.
func validateQuickPairingReferences(plan CreationPlanRecord, history CreationWorkflowView) error {
	earlier := map[string]protocol.Command{}
	verified := map[string]bool{}
	for _, stage := range history.Stages {
		for _, child := range stage.Children {
			if child.Job != nil && child.Job.State == "verified" {
				earlier[child.Reference.ID] = child.Job.Command
				verified[child.Reference.ID] = true
			}
		}
	}
	for _, stage := range plan.Stages {
		for _, c := range stage.Commands {
			if c.Action == "ensure" && c.QuickPairing != nil && c.Node == c.QuickPairing.Selection.Handoff.Recipient {
				source, ok := earlier[c.QuickPairing.SourceOperation]
				if !ok || !pairingSourceMatches(c, source) || c.QuickPairing.UsesHistoricalSource() && !verified[source.ID] {
					return pairingConflict("reviewed_source")
				}
			}
		}
		for _, c := range stage.Commands {
			earlier[c.ID] = c
		}
	}
	return nil
}

func (p CreationPlanRecord) hasQuickPairing() bool {
	for _, stage := range p.Stages {
		for _, c := range stage.Commands {
			if c.QuickPairing != nil {
				return true
			}
		}
	}
	return false
}

// A verified creator is an ordinary managed dependency. Read the actual
// retained Job and transfer receipt, not a caller-supplied public key or
// a delivery success inferred from transport contact.
func (s *Store) pairingMaterial(ctx context.Context, tx pgx.Tx, c protocol.Command, source Job) (protocol.Resource, *protocol.HandoffReceipt, error) {
	v, err := pairingSourceResult(c, source)
	if err != nil {
		return v, nil, err
	}
	sel := InspectSelection{Node: source.Command.Node, Resource: v.Key(), Source: "central",
		OperationID: source.Command.ID, Fence: source.Command.Fence, Epoch: source.Command.Epoch, WriterGeneration: source.Command.WriterGeneration}
	if err = checkStageDependency(ctx, tx, sel); err != nil {
		return v, nil, err
	}
	current, err := readCurrentResourceRecord(ctx, tx, sel.Node, sel.Resource, sel.Fence)
	if err != nil {
		return v, nil, err
	}
	actual, err := current.resource(sel.Resource)
	if err != nil || !samePairingResource(actual, v) {
		return v, nil, pairingConflict("source_changed")
	}
	rec, err := readPairingOriginalHandoff(ctx, tx, c, source.Command)
	if err != nil {
		return v, nil, err
	}
	p := c.QuickPairing
	if !p.UsesHistoricalSource() {
		return v, rec.Receipt, nil
	}
	if err = s.checkHistoricalPairingSource(ctx, tx, source); err != nil {
		return v, nil, err
	}
	if p.RecoveryDelivery == nil {
		if rec.Receipt == nil {
			return v, nil, pairingConflict("historical_delivery_review")
		}
		return v, rec.Receipt, nil
	}
	d := *p.RecoveryDelivery
	rec, err = readPairingRecoveryHandoff(ctx, tx, d)
	if errors.Is(err, pgx.ErrNoRows) && d.WriterGeneration == s.writerGeneration {
		// A fresh reviewed delivery is prepared only after authorization.
		return v, nil, nil
	}
	if err != nil {
		return v, nil, err
	}
	if d.WriterGeneration != s.writerGeneration {
		if rec.Receipt == nil {
			return v, nil, pairingConflict("historical_delivery_review")
		}
		for _, node := range []string{d.Sender, d.Recipient} {
			if err = s.checkPairingWriterLineage(ctx, tx, node, d.WriterGeneration); err != nil {
				return v, nil, err
			}
		}
	}
	return v, rec.Receipt, nil
}

func (s *Store) checkQuickPairingAdmission(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	if c.QuickPairing == nil || c.Action != "ensure" {
		return nil
	}
	if isPairingCreator(c) {
		intent := protocol.HandoffIntent{HandoffSelection: c.QuickPairing.Selection.Handoff, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration, Actor: c.Actor}
		status, err := prepareHandoffTx(ctx, tx, intent)
		if err != nil {
			return err
		}
		if status.State != "waiting_source" {
			return pairingConflict("existing_delivery")
		}
		return nil
	}
	source, err := readJob(ctx, tx, c.QuickPairing.SourceOperation)
	if err != nil {
		return err
	}
	v, delivery, err := s.pairingMaterial(ctx, tx, c, source)
	if err != nil {
		return err
	}
	if delivery == nil || c.QuickPairing.Delivery == nil || *delivery != *c.QuickPairing.Delivery ||
		c.QuickPairing.Sender == nil || !samePairingResource(v, *c.QuickPairing.Sender) {
		return pairingConflict("concrete_delivery")
	}
	return nil
}

func pairingHistoryJob(history CreationWorkflowView, id string) *Job {
	for _, stage := range history.Stages {
		for _, child := range stage.Children {
			if child.Reference.ID == id {
				return child.Job
			}
		}
	}
	return nil
}

// Resolve only a typed earlier output reference into a concrete command
// before ordinary admission. The retained review is never overwritten.
func (s *Store) resolveCreationStage(ctx context.Context, tx pgx.Tx, plan CreationPlanRecord, i int, history CreationWorkflowView) (CreationStageRecord, []protocol.Command, bool, error) {
	stage := plan.Stages[i]
	commands := append([]protocol.Command{}, stage.Commands...)
	for index, c := range commands {
		if c.QuickPairing == nil || !c.QuickPairing.IsReference() {
			continue
		}
		source := pairingHistoryJob(history, c.QuickPairing.SourceOperation)
		if source == nil {
			return CreationStageRecord{}, nil, false, pairingConflict("source_history")
		}
		v, delivery, err := s.pairingMaterial(ctx, tx, c, *source)
		if err != nil {
			return CreationStageRecord{}, nil, false, err
		}
		if delivery == nil {
			return CreationStageRecord{}, nil, true, nil
		}
		p := *c.QuickPairing
		p.Sender, p.Delivery = &v, delivery
		c.QuickPairing = &p
		if err = c.Validate(); err != nil {
			return CreationStageRecord{}, nil, false, err
		}
		commands[index] = c
	}
	record, commands, err := plan.stageRecord(i, commands)
	return record, commands, false, err
}

// Historical plan review retains the reference fingerprint; the admitted
// stage retains the resolved command fingerprint. Verify their exact
// relation and prior source result without depending on live transfer
// rows (which may have been retired). Missing children remain unknown.
func (p CreationPlanRecord) expectedCreationStage(i int, prior CreationWorkflowView, actual CreationStageView) (CreationStageRecord, error) {
	stage := p.Stages[i]
	hasReference := false
	for _, c := range stage.Commands {
		if c.QuickPairing != nil && c.QuickPairing.IsReference() {
			hasReference = true
			break
		}
	}
	if !hasReference {
		record, _, err := p.stageRecord(i, stage.Commands)
		return record, err
	}
	historical := Store{epoch: p.Epoch, writerGeneration: p.WriterGeneration}
	record, commands, err := historical.prepareCreationStageMode(CreationStageSubmission{WorkflowID: p.WorkflowID,
		ExpectedRevision: p.BaseStageRevision + int64(i), StageID: stage.ID, Commands: stage.Commands, Dependencies: stage.Dependencies}, p.Actor, true)
	if err != nil {
		return record, err
	}
	record.PlanRevision = p.Revision
	if len(commands) != len(actual.Children) || len(record.Operations) != len(actual.Record.Operations) {
		return record, creationPlanIntegrity()
	}
	for j, c := range commands {
		if c.QuickPairing == nil || !c.QuickPairing.IsReference() {
			continue
		}
		child := actual.Children[j]
		if child.Reference.ID != c.ID || actual.Record.Operations[j] != child.Reference {
			return record, creationPlanIntegrity()
		}
		if child.Job == nil {
			// A missing retained child never permits new admission. Preserve
			// the immutable membership so history_missing remains readable.
			record.Operations[j] = child.Reference
			continue
		}
		resolved := child.Job.Command
		if resolved.QuickPairing == nil || resolved.QuickPairing.IsReference() || resolved.Validate() != nil {
			return record, creationPlanIntegrity()
		}
		ref := *resolved.QuickPairing
		ref.Sender, ref.Delivery = nil, nil
		normalized := resolved
		normalized.QuickPairing = &ref
		if normalized.Fingerprint() != c.Fingerprint() {
			return record, creationPlanIntegrity()
		}
		if source := pairingHistoryJob(prior, ref.SourceOperation); source != nil {
			v, err := pairingSourceResult(c, *source)
			if err != nil || !samePairingResource(v, *resolved.QuickPairing.Sender) ||
				(ref.RecoveryDelivery == nil && resolved.QuickPairing.Delivery.Binding.Intent.Actor != source.Command.Actor) {
				return record, creationPlanIntegrity()
			}
		} else if !creationHistoryMissing(prior) {
			return record, creationPlanIntegrity()
		}
		record.Operations[j].Fingerprint = resolved.Fingerprint()
	}
	return record, nil
}

var errPairingWaiting = diagnostic.Known("creation.quick_pairing.delivery_waiting", "conflict", errors.New("original native pairing delivery is still pending"))
