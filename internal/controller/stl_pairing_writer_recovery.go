package controller

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// An active enrollment alone does not attest that it is the same selected
// journal. Use the accepted per-node writer-handover chain, including the
// original unbound generation. UNION avoids an unbounded cycle on corrupt
// history. No old writer is reactivated.
func (s *Store) checkPairingWriterLineage(ctx context.Context, reader rowReader, node, prior string) error {
	if !protocol.ValidDigest(s.writerGeneration) || !protocol.ValidWriterGeneration(prior) || prior == s.writerGeneration {
		return pairingConflict("historical_writer")
	}
	var ok bool
	err := reader.QueryRow(ctx, `WITH RECURSIVE lineage(generation) AS (
SELECT $1::text
UNION
SELECT h.previous_generation FROM writer_handover_receipts h JOIN lineage l ON h.generation=l.generation
WHERE h.node=$2
)
SELECT EXISTS(SELECT 1 FROM lineage WHERE generation=$3)
AND EXISTS(SELECT 1 FROM nodes WHERE id=$2 AND enrolled AND NOT revoked AND writer_generation=$1)`, s.writerGeneration, node, prior).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return pairingConflict("historical_writer")
	}
	return nil
}

func (s *Store) reviewHistoricalPairingDependency(ctx context.Context, reader rowReader, dep InspectSelection, history CreationWorkflowView) (InspectSelection, error) {
	if dep.WriterGeneration == s.writerGeneration {
		return dep, nil
	}
	job := pairingHistoryJob(history, dep.OperationID)
	if job == nil || job.Command.QuickPairing == nil || dep.Source != "central" ||
		dep.Node != job.Command.Node || dep.Resource != job.Command.Resource.Key() ||
		dep.Fence != job.Command.Fence || dep.Epoch != job.Command.Epoch || dep.Epoch != s.epoch ||
		job.State != "verified" || job.Receipt == nil || validatePreparedStageJob(*job) != nil {
		return dep, nil // ordinary explicit dependency correction still applies
	}
	if err := s.checkPairingWriterLineage(ctx, reader, dep.Node, dep.WriterGeneration); err != nil {
		return dep, err
	}
	if err := s.checkPairingWriterEvidence(ctx, reader, *job); err != nil {
		return dep, err
	}
	if err := checkStageDependency(ctx, reader, dep); err != nil {
		return dep, err
	}
	current, err := readCurrentResourceRecord(ctx, reader, dep.Node, dep.Resource, dep.Fence)
	if err != nil {
		return dep, err
	}
	actual, err := current.resource(dep.Resource)
	if err != nil {
		return dep, err
	}
	want, err := job.Receipt.VerifiedResource(job.Command)
	if err != nil || !samePairingResource(actual, want) {
		return dep, pairingConflict("historical_dependency_changed")
	}
	dep.WriterGeneration = s.writerGeneration
	return dep, nil
}

// Save only exact settled pairing receipt digests whose result remains the
// selected journal's current managed specification. Do not copy native
// material or rewrite the restored Controller's historical desired rows.
func selectedPairingReceipts(resources map[string]recovery.ManagementAuthority, ops []recovery.SavedWriterOperation) map[string]string {
	out := map[string]string{}
	for _, op := range ops {
		if op.Evidence.Identity.Source != "remote" || op.Evidence.State != "verified" {
			continue
		}
		var c protocol.Command
		var r protocol.Receipt
		if json.Unmarshal(op.Command, &c) != nil || c.QuickPairing == nil ||
			json.Unmarshal(op.Receipt, &r) != nil || r.ValidateFor(c, "remote") != nil {
			continue
		}
		v, err := r.VerifiedResource(c)
		if err != nil {
			continue
		}
		state := resources[v.Key()]
		if state.Local == nil || !state.Local.Managed || state.LocalAuthority ||
			state.Local.Pending != nil || state.Fence != c.Fence {
			continue
		}
		raw, err := json.Marshal(v)
		if err != nil || state.Local.SpecSHA256 != protocol.Digest(raw) {
			continue
		}
		raw, err = json.Marshal(r)
		if err == nil {
			out[c.ID] = protocol.Digest(raw)
		}
	}
	return out
}

func (s *Store) checkPairingWriterEvidence(ctx context.Context, reader rowReader, job Job) error {
	if err := s.checkPairingWriterLineage(ctx, reader, job.Command.Node, job.Command.WriterGeneration); err != nil {
		return err
	}
	raw, err := json.Marshal(job.Receipt)
	if err != nil {
		return err
	}
	var digest string
	err = reader.QueryRow(ctx, "SELECT coalesce(pairing_receipts->>$3,'') FROM writer_handover_receipts WHERE generation=$1 AND node=$2",
		s.writerGeneration, job.Command.Node, job.Command.ID).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && digest != protocol.Digest(raw) {
		return pairingConflict("historical_source_not_current")
	}
	return err
}

func (s *Store) checkHistoricalPairingSource(ctx context.Context, reader rowReader, job Job) error {
	if err := s.checkPairingWriterEvidence(ctx, reader, job); err != nil {
		return err
	}
	return s.checkPairingWriterLineage(ctx, reader, job.Command.QuickPairing.Selection.Handoff.Recipient, job.Command.WriterGeneration)
}

func readPairingOriginalHandoff(ctx context.Context, reader rowReader, c, source protocol.Command) (handoffRecord, error) {
	rec, err := scanHandoff(reader.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", c.QuickPairing.Selection.Handoff.ID))
	if err != nil {
		return rec, err
	}
	intent := protocol.HandoffIntent{HandoffSelection: c.QuickPairing.Selection.Handoff,
		Epoch: source.Epoch, WriterGeneration: source.WriterGeneration, Actor: source.Actor}
	if rec.Intent != intent {
		return rec, pairingConflict("delivery_selection")
	}
	if rec.CanceledAt != nil {
		return rec, pairingConflict("delivery_canceled")
	}
	return rec, nil
}

func readPairingRecoveryHandoff(ctx context.Context, reader rowReader, intent protocol.HandoffIntent) (handoffRecord, error) {
	rec, err := scanHandoff(reader.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", intent.ID))
	if err != nil {
		return rec, err
	}
	if rec.Intent != intent {
		return rec, pairingConflict("recovery_delivery_selection")
	}
	if rec.CanceledAt != nil {
		return rec, pairingConflict("delivery_canceled")
	}
	return rec, nil
}

// A new review retains the exact original receipt if already received.
// Otherwise select a fresh recipient-bound delivery, not a new native
// creator or an edited historical transfer row. Preview has no effects.
func (s *Store) reviewHistoricalPairingDelivery(ctx context.Context, tx pgx.Tx, c protocol.Command, history CreationWorkflowView, workflow string, revision int64) (protocol.Command, error) {
	p := *c.QuickPairing
	source := pairingHistoryJob(history, p.SourceOperation)
	if source == nil {
		return c, pairingConflict("source_history")
	}
	if _, err := pairingSourceResult(c, *source); err != nil {
		return c, err
	}
	if err := s.checkHistoricalPairingSource(ctx, tx, *source); err != nil {
		return c, err
	}
	original, err := readPairingOriginalHandoff(ctx, tx, c, source.Command)
	if err != nil {
		return c, err
	}
	if original.Receipt != nil {
		p.RecoveryDelivery = nil
	} else {
		reuse := false
		if d := p.RecoveryDelivery; d != nil {
			prior, err := readPairingRecoveryHandoff(ctx, tx, *d)
			switch {
			case err == nil:
				reuse = prior.Receipt != nil || d.WriterGeneration == s.writerGeneration
			case errors.Is(err, pgx.ErrNoRows):
				// Unconfirmed preview or a transfer not yet prepared.
			default:
				return c, err
			}
		}
		if !reuse {
			sel := p.Selection.Handoff
			sel.ID = "recovery-" + protocol.Digest([]byte(workflow+"\x00"+strconv.FormatInt(revision, 10)+"\x00"+p.SourceOperation+"\x00"+s.writerGeneration))
			p.RecoveryDelivery = &protocol.HandoffIntent{HandoffSelection: sel, Epoch: s.epoch,
				WriterGeneration: s.writerGeneration, Actor: c.Actor, RecoveryOriginalID: p.Selection.Handoff.ID,
				RecoverySourceOperation: p.SourceOperation, RecoverySourceFingerprint: p.HistoricalSourceFingerprint,
				RecoverySourceWriter: p.HistoricalSourceWriter}
		}
	}
	c.QuickPairing = &p
	if err := c.ValidateReviewedPairing(); err != nil {
		return c, err
	}
	_, _, err = s.pairingMaterial(ctx, tx, c, *source)
	return c, err
}

func (stage CreationPlannedStage) hasRecoveryDelivery() bool {
	for _, c := range stage.Commands {
		if c.QuickPairing != nil && c.QuickPairing.IsReference() && c.QuickPairing.RecoveryDelivery != nil {
			return true
		}
	}
	return false
}

// The caller holds the workflow lock and has rechecked the exact current
// stage's existing grants. Prepare only its selected recovery transfers
// under ordinary writer/participant locks. A later native admission is
// still gated by the exact delivery and current resource authority.
func (s *Store) preparePairingRecoveryTransfers(ctx context.Context, tx pgx.Tx, stage CreationPlannedStage, history CreationWorkflowView) error {
	nodes := map[string]bool{}
	for _, c := range stage.Commands {
		if p := c.QuickPairing; p != nil && p.IsReference() && p.RecoveryDelivery != nil && p.RecoveryDelivery.WriterGeneration == s.writerGeneration {
			nodes[p.Selection.Handoff.Sender], nodes[p.Selection.Handoff.Recipient] = true, true
		}
	}
	if len(nodes) == 0 {
		return nil
	}
	if err := s.lockHandoffWriter(ctx, tx); err != nil {
		return err
	}
	ordered := make([]string, 0, len(nodes))
	for node := range nodes {
		ordered = append(ordered, node)
	}
	sort.Strings(ordered)
	for _, node := range ordered {
		if err := s.lockActiveNode(ctx, tx, node); err != nil {
			return err
		}
	}
	for _, c := range stage.Commands {
		p := c.QuickPairing
		if p == nil || !p.IsReference() || p.RecoveryDelivery == nil || p.RecoveryDelivery.WriterGeneration != s.writerGeneration {
			continue
		}
		source := pairingHistoryJob(history, p.SourceOperation)
		if source == nil {
			return pairingConflict("source_history")
		}
		_, receipt, err := s.pairingMaterial(ctx, tx, c, *source)
		if err != nil {
			return err
		}
		if receipt != nil {
			continue
		}
		intent := *p.RecoveryDelivery
		if _, err = readPairingRecoveryHandoff(ctx, tx, intent); err == nil {
			continue
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if intent.Actor != c.Actor {
			return pairingConflict("recovery_delivery_actor")
		}
		if _, err = prepareHandoffTx(ctx, tx, intent); err != nil {
			return err
		}
	}
	return nil
}
