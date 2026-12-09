package agent

import (
	"context"
	"database/sql"
	"errors"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func tuningSelection(c protocol.Command) engine.InstanceObservation {
	s := c.STLTuning.Selection
	return engine.InstanceObservation{State: s.NativeState, Owned: true, Identity: s.NativeIdentity, Revision: s.NativeRevision}
}

func (j *Journal) tuningPreconditions(ctx context.Context, tx *sql.Tx, c protocol.Command, s resourceState, a engine.Adapter) (string, error) {
	if !s.Managed || s.Pending.Valid || !sameSpec(s.Spec, c.Resource) || s.Lifecycle != c.STLTuning.Activation {
		return "STL tuning requires exact managed configuration and retained activation", nil
	}
	rev, err := j.ownershipRevision(ctx, tx, c.Resource.Key(), s)
	if err != nil {
		return "", err
	}
	if rev == "" || rev != c.STLTuning.Selection.Revision {
		return "managed STL revision changed; inspect again", nil
	}
	return reserveInstanceClaims(ctx, tx, c.Resource, a, true)
}

func (j *Journal) executeSTLTuning(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	native, ok := a.(engine.STLTuningAdapter)
	if !ok {
		return reject("configured adapter lacks native STL tuning")
	}
	reason, err := j.tuningPreconditions(ctx, tx, c, s, a)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	o, observeErr := native.ObserveInstance(ctx, c.Resource)
	tx, err = j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	current, err := readState(ctx, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if current.Fence != s.Fence || current.Local != s.Local {
		return terminal(ctx, tx, c, source, current, "rejected", "resource authority changed during tuning preparation")
	}
	s = current
	if authorize != nil && authorize(c) != nil {
		return reject("local grant no longer permits selected tuning")
	}
	reason, err = j.tuningPreconditions(ctx, tx, c, s, a)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	if observeErr != nil {
		return reject("native tuning observation unavailable: " + observeErr.Error())
	}
	if !exactLifecycleObservation(o) || o != tuningSelection(c) {
		return reject("selected native configuration or activation changed; inspect again")
	}
	if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", operationKey(source, c.ID), c.Resource.Key()); err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	j.counterSeries.Delete(c.Resource.Key())
	effectErr := native.TuneSTL(ctx, c, o)
	return j.completeSTLTuning(ctx, c, source, s, native, nil, "", nil, effectErr)
}

func (j *Journal) reconcileSTLTuning(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, old protocol.Command, oldSource string, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	native, ok := a.(engine.STLTuningAdapter)
	if !ok || !s.Managed || s.Pending.String != operationKey(oldSource, old.ID) || s.Fence != old.Fence || s.Lifecycle != old.STLTuning.Activation || !sameSpec(s.Spec, old.Resource) {
		return terminal(ctx, tx, c, source, s, "rejected", "pending native STL tuning selection or adapter changed")
	}
	if err := tx.Commit(); err != nil {
		return protocol.Receipt{}, err
	}
	j.counterSeries.Delete(c.Resource.Key())
	return j.completeSTLTuning(ctx, old, oldSource, s, native, &c, source, authorize, nil)
}

// Single provider transaction: a lost acknowledgement is reconciled by
// exact target readback. Only the original unchanged native revision can
// prove source retention when optional source settings were unmanaged.
// Never repeat a write automatically or guess a rollback value.
func (j *Journal) completeSTLTuning(ctx context.Context, old protocol.Command, oldSource string, before resourceState, native engine.STLTuningAdapter, attempt *protocol.Command, attemptSource string, authorize func(protocol.Command) error, effectErr error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	target, err := old.STLTuningTarget()
	if err != nil {
		return empty, err
	}
	selection := tuningSelection(old)
	var targetObs, sourceObs engine.InstanceObservation
	var targetErr, sourceErr error
	if !engine.IsNoEffect(effectErr) {
		targetObs, targetErr = native.ObserveInstance(ctx, target)
		if targetErr != nil || !exactLifecycleObservation(targetObs) || !targetObs.Owned || targetObs.Identity != selection.Identity || targetObs.State != old.STLTuning.Activation {
			sourceObs, sourceErr = native.ObserveInstance(ctx, old.Resource)
		}
	}
	persist := context.WithoutCancel(ctx)
	tx, err := j.db.BeginTx(persist, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	s, err := readState(persist, tx, old.Resource.Key())
	if err != nil {
		return empty, err
	}
	if s.Pending.String != operationKey(oldSource, old.ID) || s.Fence != before.Fence || s.Local != before.Local || !s.Managed || s.Lifecycle != before.Lifecycle || !sameSpec(s.Spec, old.Resource) {
		return empty, errors.New("pending STL tuning journal identity changed")
	}
	if attempt != nil && authorize != nil && authorize(*attempt) != nil {
		return terminal(persist, tx, *attempt, attemptSource, s, "rejected", "local grant no longer permits tuning reconciliation")
	}
	r := receipt(old, s, "uncertain", "native STL tuning outcome unconfirmed; exact provider readback/reconciliation required")
	if effectErr != nil {
		r.Detail += ": " + effectErr.Error()
	} else if targetErr != nil {
		r.Detail += ": " + targetErr.Error()
	}
	switch {
	case engine.IsNoEffect(effectErr):
		r = receipt(old, s, "rejected", "no native tuning attempted: "+effectErr.Error())
	case targetErr == nil && exactLifecycleObservation(targetObs) && targetObs.Owned && targetObs.Identity == selection.Identity && targetObs.State == old.STLTuning.Activation:
		r = lifecycleReceipt(old, s, targetObs, old.STLTuning.Activation, old.STLTuning.Selection.Revision, "selected native STL tuning and retained activation verified; peer traffic not measured")
	case sourceErr == nil && sourceObs == selection:
		r = receipt(old, s, "rejected", "original exact native configuration retained; selected tuning not applied")
		r.Observed = "present"
	}
	if r.State != "uncertain" {
		if err = finishResource(persist, tx, old, r.State == "verified"); err != nil {
			return empty, err
		}
	}
	if err = updateReceipt(persist, tx, oldSource, r); err != nil {
		return empty, err
	}
	if attempt == nil {
		return r, tx.Commit()
	}
	result := receipt(*attempt, s, "rejected", "pending native STL tuning remains unconfirmed; managed claims retained")
	if r.State != "uncertain" {
		result = receipt(*attempt, s, "verified", "pending native STL tuning reconciled without replay: "+r.State)
		result.Observed = "present"
	}
	return commitTerminal(persist, tx, *attempt, attemptSource, result)
}
