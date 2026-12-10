package agent

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only a current, fully validated pairing command may select a historical
// receipt. The ordinary handoff reader still requires a current receipt.
// The journal's explicit offline writer bindings establish its ancestry;
// the exact old receipt and bytes are never modified or relabelled.
func (j *Journal) receivedQuickPairingOriginal(ctx context.Context, c protocol.Command) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := c.QuickPairing
	if p == nil || p.Delivery == nil || c.Validate() != nil ||
		c.Node != j.node || c.Epoch != j.epoch || c.WriterGeneration != j.writerGeneration {
		return nil, errors.New("pairing original does not match current recipient command")
	}
	if !p.UsesHistoricalSource() {
		return j.receivedHandoffOriginal(ctx, *p.Delivery)
	}
	if err := j.checkPairingWriterAncestor(ctx, p.HistoricalSourceWriter); err != nil {
		return nil, err
	}
	writer := p.Delivery.Binding.Intent.WriterGeneration
	if writer == j.writerGeneration {
		return j.receivedHandoffOriginal(ctx, *p.Delivery)
	}
	if err := j.checkPairingWriterAncestor(ctx, writer); err != nil {
		return nil, err
	}
	return j.readExpectedHandoffOriginal(*p.Delivery)
}

func (j *Journal) checkPairingWriterAncestor(ctx context.Context, writer string) error {
	if !protocol.ValidDigest(j.writerGeneration) || writer == j.writerGeneration || !protocol.ValidWriterGeneration(writer) {
		return errors.New("invalid historical pairing writer")
	}
	var ancestor bool
	if err := j.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM writer_bindings WHERE predecessor=?)", writer).Scan(&ancestor); err != nil {
		return err
	}
	if !ancestor {
		return errors.New("historical pairing receipt does not belong to selected journal lineage")
	}
	return nil
}

// Called under the existing resource read lock. A renewed transport may
// seal only the original of a settled, still exactly managed creator.
// No native create/import, change of credentials or reconfiguration.
func (j *Journal) checkRecoveryHandoffSource(ctx context.Context, intent protocol.HandoffIntent, record localHandoffSource) error {
	if !record.Generated || record.Result == nil ||
		record.Operation != operationKey("remote", intent.RecoverySourceOperation) ||
		record.Fingerprint != intent.RecoverySourceFingerprint {
		return errors.New("successor transfer differs from retained generated original")
	}
	if err := j.checkPairingWriterAncestor(ctx, record.WriterGeneration); err != nil {
		return err
	}
	if err := j.verifiedGeneratedSource(ctx, record); err != nil {
		return err
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	if err = tx.QueryRowContext(ctx, "SELECT command FROM operations WHERE id=?", record.Operation).Scan(&raw); err != nil {
		return err
	}
	var c protocol.Command
	if json.Unmarshal(raw, &c) != nil || c.Fingerprint() != record.Fingerprint {
		return errors.New("retained generated source command changed")
	}
	state, err := readState(ctx, tx, record.Resource())
	if err != nil {
		return err
	}
	if !state.Managed || state.Local || state.Pending.Valid || state.Fence != c.Fence ||
		!sameSpec(state.Spec, *record.Result) {
		return errors.New("selected creator is no longer the exact managed native resource")
	}
	return tx.Commit()
}
