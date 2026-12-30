package agent

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the ordinary STL adapter, resource locks, claims, pending operation,
// receipt and ownership transaction. The provider alone creates keys.
type quickPairingAdapter interface {
	engine.Adapter
	CheckNewQuickPairing(context.Context, protocol.STLQuickPairing) error
	CreateReviewedQuickLink(context.Context, protocol.STLQuickPairing, string) (protocol.Resource, error)
	ImportReviewedQuickLink(context.Context, protocol.STLQuickPairing, protocol.Resource, []byte) (protocol.Resource, error)
	VerifyReviewedQuickLinkOriginal(context.Context, protocol.STLQuickPairing, protocol.Resource, []byte) error
	RecoverReviewedQuickLinkSender(context.Context, protocol.STLQuickPairing, []byte, *protocol.Resource) (protocol.Resource, error)
}

func (j *Journal) verifyQuickPairingResult(ctx context.Context, c protocol.Command, source string, a quickPairingAdapter, v protocol.Resource) error {
	if !c.MatchesQuickPairingResult(v) {
		return errors.New("native pairing result differs from the selected public intent")
	}
	if c.Node == c.QuickPairing.Selection.Handoff.Sender {
		if err := j.stageGeneratedHandoffResult(ctx, c, source, v); err != nil {
			return err
		}
	}
	o, err := a.Inspect(ctx, v)
	if err != nil || !o.Exact || !o.Present || !o.Owned {
		return errors.Join(errors.New("native pairing ownership or local activation unconfirmed"), err)
	}
	return nil
}

func (j *Journal) executeQuickPairing(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	p, ok := a.(quickPairingAdapter)
	if !ok {
		return reject("configured provider lacks native Quick Link pairing")
	}
	if s.Managed {
		return reject("selected resource already managed; inspect or select its existing native lifecycle")
	}
	if reason, err := checkAddressDependencies(ctx, tx, c); err != nil {
		return empty, err
	} else if reason != "" {
		return reject(reason)
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	selection := c.QuickPairing.Selection
	sender := c.Node == selection.Handoff.Sender
	var path string
	var original []byte
	var prepareErr error
	if sender {
		path, prepareErr = j.generatedHandoffDestination(ctx, selection.Handoff)
	} else {
		original, prepareErr = j.receivedQuickPairingOriginal(ctx, c)
		if prepareErr == nil {
			prepareErr = p.CheckNewQuickPairing(ctx, selection)
		}
	}
	defer clear(original)
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if authorize != nil && authorize(c) != nil {
		return reject("local grant no longer permits selected pairing")
	}
	if prepareErr != nil {
		if selection.Handoff.Mode == protocol.STLModeSpoof {
			return reject("protected Setup Code preparation unavailable")
		}
		return reject("native pairing preparation unavailable: " + prepareErr.Error())
	}
	claims := a.Claims(c.Resource)
	if selection.Carrier != nil {
		// The concrete generated Resource is not available yet. The
		// reviewed reservation supplies the same actual socket claims.
		claims, err = engine.ReviewedCarrierClaims(selection, c.Node)
		if err != nil {
			return reject("native pairing reservation unavailable: " + err.Error())
		}
	}
	if reason, err := reserveInstanceClaimKeys(ctx, tx, c.Resource, claims, false); err != nil {
		return empty, err
	} else if reason != "" {
		return reject(reason)
	}
	if err := insertOperation(ctx, tx, c, source, "pending"); err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", operationKey(source, c.ID), c.Resource.Key()); err != nil {
		return empty, err
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	j.counterSeries.Delete(c.Resource.Key())
	var v protocol.Resource
	if sender {
		v, err = p.CreateReviewedQuickLink(ctx, selection, path)
	} else {
		v, err = p.ImportReviewedQuickLink(ctx, selection, *c.QuickPairing.Sender, original)
	}
	noEffect := engine.IsNoEffect(err)
	if err == nil {
		err = j.verifyQuickPairingResult(ctx, c, source, p, v)
	}
	return j.settleQuickPairing(ctx, c, source, s, p, v, err, noEffect)
}

// A verified generated result becomes the ordinary managed native spec;
// the originally admitted fingerprint remains the creator/import input.
// An uncertain effect retains the existing reservation and pending ID.
func (j *Journal) settleQuickPairing(ctx context.Context, c protocol.Command, source string, s resourceState, a engine.Adapter, v protocol.Resource, effectErr error, absent bool) (protocol.Receipt, error) {
	done := context.WithoutCancel(ctx)
	tx, err := j.db.BeginTx(done, nil)
	if err != nil {
		return protocol.Receipt{}, err
	}
	defer tx.Rollback()
	r, err := j.finishQuickPairing(done, tx, c, source, s, a, v, effectErr, absent, false)
	if err != nil {
		return r, err
	}
	return r, tx.Commit()
}

func (j *Journal) finishQuickPairing(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, v protocol.Resource, effectErr error, absent, preserveUncertain bool) (protocol.Receipt, error) {
	r := receipt(c, s, "verified", "native pairing and exact managed resource verified")
	if effectErr == nil {
		reason, err := reserveInstanceClaims(ctx, tx, v, a, false)
		if err != nil {
			return r, err
		}
		if reason != "" {
			effectErr = errors.New(reason)
		}
	}
	if effectErr != nil {
		if c.QuickPairing.Selection.Handoff.Mode == protocol.STLModeSpoof {
			effectErr = errors.New("check provider capability, local prerequisites and protected original on the Agent")
		}
		r.State, r.Detail = "uncertain", "native pairing outcome requires original recovery: "+effectErr.Error()
		if absent {
			r.State, r.Detail = "rejected", "no native pairing effect admitted: "+effectErr.Error()
			if err := finishResource(ctx, tx, c, false); err != nil {
				return r, err
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", c.Resource.Key()); err != nil {
				return r, err
			}
		}
	} else {
		r.Observed, r.QuickPairingResource = "present", &v
		if err := r.ValidateFor(c, source); err != nil {
			return r, err
		}
		if err := finishVerifiedResource(ctx, tx, c.Resource.Key(), v, true); err != nil {
			return r, err
		}
	}
	if preserveUncertain && r.State == "uncertain" {
		return r, nil
	}
	if err := updateReceipt(ctx, tx, source, r); err != nil {
		return r, err
	}
	return r, nil
}

// Recover only the exact admitted operation and original material. A
// missing file plus native proof of absence resolves a failed original;
// a native/transport timeout alone never grants another creator attempt.
type spoofPairingRecovery interface {
	ReconcileSpoofSender(context.Context, protocol.STLQuickPairing, []byte, *protocol.Resource, bool) (protocol.Resource, error)
	ReconcileSpoofRecipient(context.Context, protocol.STLQuickPairing, protocol.Resource, []byte, bool) (protocol.Resource, error)
}

func (j *Journal) recoverQuickPairing(ctx context.Context, c protocol.Command, source string, a quickPairingAdapter, explicit bool) (v protocol.Resource, absent bool, err error) {
	p := c.QuickPairing
	var setup spoofPairingRecovery
	if p.Selection.Handoff.Mode == protocol.STLModeSpoof {
		var ok bool
		setup, ok = a.(spoofPairingRecovery)
		if !ok {
			return v, false, errors.New("protected setup recovery unavailable")
		}
	}
	if c.Node == p.Selection.Handoff.Recipient {
		original, err := j.receivedQuickPairingOriginal(ctx, c)
		if err != nil {
			return v, false, err
		}
		defer clear(original)
		if setup != nil {
			v, err = setup.ReconcileSpoofRecipient(ctx, p.Selection, *p.Sender, original, explicit)
		} else {
			v, err = a.ImportReviewedQuickLink(ctx, p.Selection, *p.Sender, original)
		}
		if err == nil {
			err = j.verifyQuickPairingResult(ctx, c, source, a, v)
		}
		return v, false, err
	}
	path, err := j.generatedHandoffDestination(ctx, p.Selection.Handoff)
	if err != nil {
		return v, false, err
	}
	var retained *protocol.Resource
	var original []byte
	record, err := j.readHandoffSource(p.Selection.Handoff.ID)
	if err == nil {
		if !record.Generated || record.HandoffSelection != p.Selection.Handoff ||
			record.Epoch != c.Epoch || record.WriterGeneration != c.WriterGeneration ||
			(record.Result != nil && (record.Operation != operationKey(source, c.ID) || record.Fingerprint != c.Fingerprint())) {
			return v, false, errors.New("retained original selection differs")
		}
		retained = record.Result
		original, err = j.readSourceOriginal(record)
		if err == nil && protocol.Digest(original) != record.Digest {
			clear(original)
			return v, false, errors.New("retained original material changed")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		original, err = readHandoffPrivate(path)
		if setup == nil && errors.Is(err, os.ErrNotExist) && a.CheckNewQuickPairing(ctx, p.Selection) == nil {
			return v, true, errors.New("native absence verified; original was not published")
		}
	}
	if err != nil {
		return v, false, err
	}
	defer clear(original)
	if setup != nil {
		v, err = setup.ReconcileSpoofSender(ctx, p.Selection, original, retained, explicit)
	} else {
		v, err = a.RecoverReviewedQuickLinkSender(ctx, p.Selection, original, retained)
	}
	if err == nil {
		err = j.verifyQuickPairingResult(ctx, c, source, a, v)
	}
	return v, false, err
}

// Same-ID remote redelivery after an interrupted admitted operation
// recovers only that original. This is not a new job or a second ensure.
func (j *Journal) resumePendingQuickPairing(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, a engine.Adapter) (protocol.Receipt, error) {
	var empty protocol.Receipt
	s, err := readState(ctx, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if s.Pending.String != operationKey(source, c.ID) || s.Fence != c.Fence || s.Local || s.Managed {
		return empty, errors.New("pending pairing ownership or fence changed")
	}
	p, ok := a.(quickPairingAdapter)
	if !ok {
		return empty, errors.New("native pairing recovery adapter unavailable")
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	j.counterSeries.Delete(c.Resource.Key())
	v, absent, err := j.recoverQuickPairing(ctx, c, source, p, false)
	return j.settleQuickPairing(ctx, c, source, s, p, v, err, absent)
}

func (j *Journal) reconcileQuickPairing(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, old protocol.Command, oldSource string, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	p, ok := a.(quickPairingAdapter)
	if !ok || c.QuickPairing == nil || old.QuickPairing == nil ||
		!bytes.Equal(mustJSON(c.QuickPairing), mustJSON(old.QuickPairing)) ||
		old.Action != "ensure" || old.Fence != c.Fence || old.WriterGeneration != c.WriterGeneration {
		return reject("select the exact pending native pairing and original")
	}
	if err := tx.Commit(); err != nil {
		return protocol.Receipt{}, err
	}
	if authorize != nil && authorize(c) != nil {
		return protocol.Receipt{}, ErrLocalDenied
	}
	j.counterSeries.Delete(c.Resource.Key())
	v, absent, effectErr := j.recoverQuickPairing(ctx, old, oldSource, p, true)
	done := context.WithoutCancel(ctx)
	tx, err := j.db.BeginTx(done, nil)
	if err != nil {
		return protocol.Receipt{}, err
	}
	defer tx.Rollback()
	// Record the actual old effect even if the request disconnected.
	// Reconciliation was authorized before the native continuation.
	if effectErr != nil && !absent {
		if old.QuickPairing.Selection.Handoff.Mode == protocol.STLModeSpoof {
			return terminal(done, tx, c, source, s, "rejected", "protected setup remains unresolved, check the retained original and selected Link on the Agent")
		}
		return terminal(done, tx, c, source, s, "rejected", "original pairing remains unresolved: "+effectErr.Error())
	}
	prior, err := j.finishQuickPairing(done, tx, old, oldSource, s, p, v, effectErr, absent, true)
	if err != nil {
		return protocol.Receipt{}, err
	}
	if prior.State == "uncertain" {
		return terminal(done, tx, c, source, s, "rejected", "original pairing remains unresolved")
	}
	r := receipt(c, s, "verified", "original native pairing reconciled: "+prior.State)
	r.Observed = "present"
	if absent {
		r.Observed = "absent"
	}
	return commitTerminal(done, tx, c, source, r)
}
