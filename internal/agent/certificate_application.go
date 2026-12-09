package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Reuse the native preparation/selection journal. The historical table
// name is retained: both native version and material changes bind an
// exact private snapshot to the ordinary resource operation. Outcome is
// written before retirement of the inactive snapshot, so a lost cleanup
// response never requires guessing or repeating the original effect.
type certificateOperationPlan struct {
	Plan    engine.NativeCertificatePlan
	Outcome string `json:",omitempty"` // target or source, after exact readback
}

func decodeCertificatePlan(raw []byte, c protocol.Command) (certificateOperationPlan, error) {
	var p certificateOperationPlan
	target, err := c.SnapshotTarget()
	_, activation := c.SnapshotSelection()
	if !c.IsSnapshotApplication() || c.Validate() != nil || err != nil || json.Unmarshal(raw, &p) != nil ||
		validateSnapshotPlan(p.Plan, c, target) != nil ||
		p.Plan.Activation != activation ||
		p.Plan.Selected != certificateSelected(c) ||
		(p.Outcome != "" && p.Outcome != "target" && p.Outcome != "source") {
		return p, errors.New("invalid retained native snapshot application preparation")
	}
	return p, nil
}

func certificateSelected(c protocol.Command) engine.InstanceObservation {
	s, _ := c.SnapshotSelection()
	return engine.InstanceObservation{State: s.NativeState, Owned: true, Identity: s.NativeIdentity, Revision: s.NativeRevision}
}

func readCertificatePlan(ctx context.Context, q migrationRowReader, op string, c protocol.Command) (certificateOperationPlan, error) {
	var raw []byte
	if err := q.QueryRowContext(ctx, "SELECT plan FROM native_engine_migrations WHERE operation=?", op).Scan(&raw); err != nil {
		return certificateOperationPlan{}, err
	}
	return decodeCertificatePlan(raw, c)
}

func (j *Journal) certificatePreconditions(ctx context.Context, tx *sql.Tx, c protocol.Command, s resourceState, a engine.Adapter) (string, error) {
	selection, activation := c.SnapshotSelection()
	if !s.Managed || s.Pending.Valid || !sameSpec(s.Spec, c.Resource) || s.Lifecycle != activation {
		return "native snapshot application requires exact managed intent and retained activation without unresolved effect", nil
	}
	revision, err := j.ownershipRevision(ctx, tx, c.Resource.Key(), s)
	if err != nil {
		return "", err
	}
	if revision == "" || revision != selection.Revision {
		return "managed native instance revision changed; inspect again", nil
	}
	if s.Lifecycle == protocol.InstanceActive {
		check := c
		check.Action = "ensure"
		if reason, err := checkAddressDependencies(ctx, tx, check); err != nil || reason != "" {
			return reason, err
		}
	}
	if target := c.ConfigurationTarget(); target != nil {
		check := c
		check.Action, check.Resource = "ensure", *target
		if reason, err := checkAddressDependencies(ctx, tx, check); err != nil || reason != "" {
			return reason, err
		}
	}
	return reserveInstanceClaims(ctx, tx, c.Resource, a, true)
}

func (j *Journal) executeCertificateApplication(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	native, ok := a.(engine.NativeCertificateAdapter)
	bindingAdapter, bound := a.(engine.NativeVersionAdapter)
	if !ok || !bound {
		return reject("configured native adapter lacks qualified snapshot application")
	}
	reason, err := j.certificatePreconditions(ctx, tx, c, s, a)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	target, err := c.SnapshotTarget()
	if err != nil {
		return reject(err.Error())
	}
	binding, err := bindingAdapter.NativeBinding(c.Resource)
	if err != nil {
		return reject("selected native artifact binding unavailable")
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	var plan engine.NativeCertificatePlan
	var prepErr error
	if c.ConfigurationApplication != nil {
		if editor, ok := a.(engine.NativeConfigurationAdapter); ok {
			plan, prepErr = editor.PrepareConfigurationApplication(ctx, c.Resource, target, certificateSelected(c), s.Lifecycle, c.Fingerprint())
		} else {
			prepErr = errors.New("configured native adapter lacks configuration replacement capability")
		}
	} else {
		plan, prepErr = native.PrepareCertificateApplication(ctx, c.Resource, target, certificateSelected(c), s.Lifecycle, c.Fingerprint())
	}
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
		return terminal(ctx, tx, c, source, current, "rejected", "resource authority changed during native snapshot preparation")
	}
	s = current
	if authorize != nil && authorize(c) != nil {
		return reject("local grant no longer permits native snapshot application")
	}
	reason, err = j.certificatePreconditions(ctx, tx, c, s, a)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
	}
	if prepErr != nil {
		return reject("native snapshot preparation unavailable: " + prepErr.Error())
	}
	p := certificateOperationPlan{Plan: plan}
	raw, err := json.Marshal(p)
	if err != nil {
		return empty, err
	}
	if _, err = decodeCertificatePlan(raw, c); err != nil || plan.Source != binding {
		return reject("prepared snapshot application differs from admitted native selection")
	}
	// Preserve source and reserve all prospective target claims until
	// exact completion or rollback. Pending target address dependencies
	// are included by the ordinary dependency reader.
	if c.ConfigurationApplication != nil {
		reason, err = reserveInstanceClaims(ctx, tx, target, a, false)
		if err != nil {
			return empty, err
		}
		if reason != "" {
			return reject(reason)
		}
	}
	op := operationKey(source, c.ID)
	if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO native_engine_migrations(operation,plan) VALUES(?,?)", op, raw); err != nil {
		return empty, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", op, c.Resource.Key()); err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	effectErr := native.ApplyCertificateApplication(ctx, c.Resource, target, plan, true, false)
	return j.completeCertificateApplication(ctx, c, source, s, native, p, nil, "", effectErr)
}

// Reconciliation uses the very same pending resource lock/fence and
// preparation. Ordinary reconcile observes only. An explicitly selected
// resume/rollback attempt is durably recorded before native effects and
// never replayed implicitly on restart.
func (j *Journal) reconcileCertificateApplication(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, old protocol.Command, oldSource string, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	_, activation := old.SnapshotSelection()
	if s.Pending.String != operationKey(oldSource, old.ID) || s.Fence != old.Fence || !s.Managed || !sameSpec(s.Spec, old.Resource) || s.Lifecycle != activation {
		return reject("pending native snapshot application intent or authority changed")
	}
	native, ok := a.(engine.NativeCertificateAdapter)
	if !ok {
		return reject("native snapshot recovery capability unavailable")
	}
	if old.ConfigurationApplication != nil {
		if _, ok := a.(engine.NativeConfigurationAdapter); !ok {
			return reject("native configuration recovery capability unavailable")
		}
	}
	p, err := readCertificatePlan(ctx, tx, s.Pending.String, old)
	if err != nil {
		return empty, err
	}
	target, err := old.SnapshotTarget()
	if err != nil {
		return empty, err
	}
	var effectErr error
	if recovery := c.SnapshotRecovery(); recovery != nil {
		if !matchesSnapshotRecovery(c, old, oldSource) {
			return reject("selected pending native snapshot operation changed")
		}
		want := "target"
		if recovery.Direction == "rollback" {
			want = "source"
		}
		// A durably selected terminal outcome cannot be reversed by
		// repeating cleanup. Finish its reconciliation, then select a
		// new ordinary inverse certificate application if desired.
		if p.Outcome != "" && p.Outcome != want {
			return reject("pending native snapshot outcome already selected; reconcile retirement before selecting another configuration")
		}
		if authorize != nil {
			grant := c
			grant.Action = old.Action
			grant.CertificateApplication, grant.ConfigurationApplication = old.CertificateApplication, old.ConfigurationApplication
			grant.CertificateRecovery, grant.ConfigurationRecovery = nil, nil
			if authorize(grant) != nil {
				return reject("local grant does not permit native snapshot recovery effect")
			}
		}
		if old.ConfigurationApplication != nil && p.Outcome == "" {
			for _, selected := range []protocol.Resource{old.Resource, target} {
				reason, e := reserveInstanceClaims(ctx, tx, selected, a, true)
				if e != nil {
					return empty, e
				}
				if reason != "" {
					return reject(reason)
				}
			}
			selected := old.Resource
			if want == "target" {
				selected = target
			}
			check := old
			check.Action, check.Resource = "ensure", selected
			if activation == protocol.InstanceActive {
				reason, e := checkAddressDependencies(ctx, tx, check)
				if e != nil {
					return empty, e
				}
				if reason != "" {
					return reject(reason)
				}
			}
		}
		if err = insertOperation(ctx, tx, c, source, "pending"); err != nil {
			return empty, err
		}
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	if recovery := c.SnapshotRecovery(); recovery != nil && p.Outcome == "" {
		effectErr = native.ApplyCertificateApplication(ctx, old.Resource, target, p.Plan, recovery.Direction == "resume", true)
	}
	return j.completeCertificateApplication(ctx, old, oldSource, s, native, p, &c, source, effectErr)
}

// Every completion (initial or explicit reconciliation) first persists
// the observed exact outcome, then retires the redundant snapshot. The
// original pending reference remains until both native and journal
// evidence are confirmed. No native restart occurs in ordinary readback.
func (j *Journal) completeCertificateApplication(ctx context.Context, old protocol.Command, oldSource string, before resourceState, native engine.NativeCertificateAdapter, p certificateOperationPlan, attempt *protocol.Command, attemptSource string, effectErr error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	op := operationKey(oldSource, old.ID)
	target, err := old.SnapshotTarget()
	if err != nil {
		return empty, err
	}
	var observation engine.InstanceObservation
	var readErr error
	if p.Outcome == "" {
		var selected bool
		selected, observation, readErr = native.ObserveCertificateApplication(ctx, old.Resource, target, p.Plan)
		if readErr == nil && observation.Owned && exactLifecycleObservation(observation) {
			if selected && observation.State == p.Plan.Activation && (attempt == nil || attempt.SnapshotRecovery() == nil || attempt.SnapshotRecovery().Direction == "resume") {
				p.Outcome = "target"
			} else if !selected && (observation.State == p.Plan.Activation || observation == p.Plan.Selected) && (attempt == nil || attempt.SnapshotRecovery() == nil || attempt.SnapshotRecovery().Direction == "rollback") {
				// Source still owns the exact configuration; no target
				// success is inferred. A partial stopped active service
				// stays pending for an explicit recovery direction.
				p.Outcome = "source"
			}
		}
	}
	persist := context.WithoutCancel(ctx)
	readPending := func(tx *sql.Tx) (resourceState, error) {
		s, err := readState(persist, tx, old.Resource.Key())
		if err != nil {
			return s, err
		}
		if s.Pending.String != op || s.Fence != before.Fence || s.Local != before.Local || !s.Managed || s.Lifecycle != before.Lifecycle || !sameSpec(s.Spec, old.Resource) {
			return s, errors.New("native snapshot application pending journal identity changed")
		}
		return s, nil
	}
	tx, err := j.db.BeginTx(persist, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	s, err := readPending(tx)
	if err != nil {
		return empty, err
	}
	if p.Outcome != "" {
		raw, e := json.Marshal(p)
		if e != nil {
			return empty, e
		}
		if _, err = tx.ExecContext(persist, "UPDATE native_engine_migrations SET plan=? WHERE operation=?", raw, op); err != nil {
			return empty, err
		}
		if err = tx.Commit(); err != nil {
			return empty, err
		}
		observation, readErr = native.FinalizeCertificateApplication(ctx, old.Resource, target, p.Plan, p.Outcome == "target", attempt != nil && attempt.SnapshotRecovery() != nil)
		tx, err = j.db.BeginTx(persist, nil)
		if err != nil {
			return empty, err
		}
		defer tx.Rollback()
		s, err = readPending(tx)
		if err != nil {
			return empty, err
		}
	}
	r := receipt(old, s, "uncertain", "native snapshot application requires explicit reconciliation of selected snapshot and activation")
	if readErr != nil {
		r.Detail += ": " + readErr.Error()
	} else if effectErr != nil {
		r.Detail += ": " + effectErr.Error()
	}
	complete := p.Outcome != "" && readErr == nil && observation.Owned && exactLifecycleObservation(observation) &&
		(observation.State == p.Plan.Activation || p.Outcome == "source" && observation == p.Plan.Selected)
	if complete {
		binding := p.Plan.Source
		if p.Outcome == "target" {
			binding = p.Plan.Target
			selection, _ := old.SnapshotSelection()
			if old.ConfigurationApplication != nil {
				r = lifecycleReceipt(old, s, observation, p.Plan.Activation, selection.Revision, "selected native configuration and retained activation verified; peer traffic not measured")
			} else {
				r = lifecycleReceipt(old, s, observation, p.Plan.Activation, selection.Revision, "selected native certificate generation and retained activation verified; peer traffic not measured")
				r.PreviousCertificateGeneration = p.Plan.PreviousGeneration
				if r.PreviousCertificateGeneration == "" {
					r.Detail += "; previous pair was not a qualified rollback generation"
				}
			}
		} else {
			detail := "original certificate configuration retained; selected new generation not applied"
			if old.ConfigurationApplication != nil {
				detail = "original native configuration retained; selected settings not applied"
			}
			r = receipt(old, s, "rejected", detail)
			r.Observed = "present"
		}
		if old.ConfigurationApplication != nil {
			selected := old.Resource
			if p.Outcome == "target" {
				selected = target
			}
			if err = finishConfigurationClaims(persist, tx, selected, native.Claims(selected)); err != nil {
				return empty, err
			}
		}
		if err = storeNativeSelection(persist, tx, op, old.Resource.Key(), binding); err != nil {
			return empty, err
		}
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
	result := receipt(*attempt, s, "rejected", "pending native snapshot application remains unresolved; claims retained")
	if complete {
		result = receipt(*attempt, s, "verified", "pending native snapshot application reconciled: "+r.State)
		result.Observed = "present"
	}
	if attempt.SnapshotRecovery() != nil {
		if !complete {
			result.State = "uncertain"
		}
		if err = updateReceipt(persist, tx, attemptSource, result); err != nil {
			return empty, err
		}
		return result, tx.Commit()
	}
	return commitTerminal(persist, tx, *attempt, attemptSource, result)
}

// Interrupted explicit recovery attempts are evidence attached to the
// original operation, not a second resource pending reference.
func validateCertificateRecoveryAttempt(ctx context.Context, tx *sql.Tx, c protocol.Command) error {
	if c.SnapshotRecovery() == nil || c.Validate() != nil {
		return errors.New("invalid native snapshot recovery attempt")
	}
	var raw []byte
	r := c.SnapshotRecovery()
	if err := tx.QueryRowContext(ctx, "SELECT command FROM operations WHERE id=? AND fingerprint=?", operationKey(r.Source, r.OperationID), r.Fingerprint).Scan(&raw); err != nil {
		return err
	}
	var old protocol.Command
	if json.Unmarshal(raw, &old) != nil || !old.IsSnapshotApplication() || old.Validate() != nil || old.ValidateSource(r.Source) != nil || old.ID != r.OperationID || old.Fingerprint() != r.Fingerprint || !matchesSnapshotRecovery(c, old, r.Source) ||
		old.Resource.Key() != c.Resource.Key() || !sameSpec(mustJSON(old.Resource), c.Resource) || old.Fence != c.Fence || old.Node != c.Node || old.Epoch != c.Epoch {
		return errors.New("native snapshot recovery attempt lacks exact original operation")
	}
	return nil
}
