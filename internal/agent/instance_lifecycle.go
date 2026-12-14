package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The latest verified intent is derived from the existing immutable
// operation history, indexed by the same resource/ownership boundary.
// No parallel state table or boot-time reconciliation executor.
const instanceIntentSQL = `SELECT coalesce(json_extract(CAST(receipt AS TEXT),'$.desired_lifecycle'),'')
FROM operations WHERE state='verified' AND json_valid(CAST(command AS TEXT))
AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','takeover','release','reconcile','route_switch','engine_migrate','certificate_apply','configuration_apply','stl_tune','start','stop','restart','detach')
AND (json_extract(CAST(command AS TEXT),'$.resource.engine') || ':' || json_extract(CAST(command AS TEXT),'$.resource.instance'))=?
AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','start','stop','restart','detach')
ORDER BY seq DESC LIMIT 1`

func instanceIntent(ctx context.Context, tx *sql.Tx, key string, managed bool) (string, error) {
	var last string
	err := tx.QueryRowContext(ctx, instanceIntentSQL, key).Scan(&last)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if managed {
		if last == protocol.InstanceStopped {
			return last, nil
		}
		return protocol.InstanceActive, nil
	}
	if last == protocol.InstanceDetached {
		return last, nil
	}
	return protocol.InstanceAbsent, nil
}

func reserveInstanceClaims(ctx context.Context, tx *sql.Tx, v protocol.Resource, a engine.Adapter, requireExisting bool) (string, error) {
	return reserveInstanceClaimKeys(ctx, tx, v, a.Claims(v), requireExisting)
}

func reserveInstanceClaimKeys(ctx context.Context, tx *sql.Tx, v protocol.Resource, claims []string, requireExisting bool) (string, error) {
	for _, claim := range claims {
		conflict, err := overlappingBindClaim(ctx, tx, claim, v.Key())
		if err != nil {
			return "", err
		}
		if conflict != "" {
			return "conflicting local bind claim: " + conflict, nil
		}
		var owner string
		err = tx.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claim).Scan(&owner)
		if err == nil && owner != v.Key() {
			return "conflicting local resource claim: " + claim, nil
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if requireExisting && errors.Is(err, sql.ErrNoRows) {
			return "exact managed claim missing; explicit reconciliation required: " + claim, nil
		}
	}
	for _, claim := range claims {
		if _, err := tx.ExecContext(ctx, "INSERT INTO claims(key,resource) VALUES(?,?) ON CONFLICT DO NOTHING", claim, v.Key()); err != nil {
			return "", err
		}
	}
	return "", nil
}

func lifecycleReceipt(c protocol.Command, s resourceState, native engine.InstanceObservation, desired, revision, detail string) protocol.Receipt {
	r := receipt(c, s, "verified", detail)
	r.DesiredLifecycle, r.NativeLifecycle, r.LifecycleRevision = desired, native.State, revision
	r.NativeInstanceIdentity, r.NativeInstanceRevision = native.Identity, native.Revision
	r.Observed = "present"
	if native.State == protocol.InstanceAbsent {
		r.Observed = "absent"
	}
	return r
}

func exactLifecycleObservation(o engine.InstanceObservation) bool {
	return o.State == protocol.InstanceAbsent && !o.Owned && o.Identity == "" && o.Revision == "" || o.Owned && protocol.ValidDigest(o.Identity) && protocol.ValidDigest(o.Revision) && (o.State == protocol.InstanceActive || o.State == protocol.InstanceStopped || o.State == protocol.InstanceDrifted)
}

// Preserve the independent native-incarnation and ordinary readback guards.
// A failed or contradictory observation is not proof of a changed identity.
// Keep the rejection actionable without disclosing arbitrary provider errors.
func selectedRemovalRejection(guard protocol.InstanceLifecycleSelection, native engine.InstanceObservation, observed engine.Observation, err error) string {
	const inspect = "; inspect before removal"
	if err != nil {
		return "native instance observation unavailable (" + diagnostic.Describe(err).String() + ")" + inspect
	}
	if !exactLifecycleObservation(native) {
		return "native instance identity or activation not qualified" + inspect
	}
	if guard.NativeState == protocol.InstanceAbsent {
		if native.State != protocol.InstanceAbsent {
			return "native instance is no longer absent" + inspect
		}
		if !observed.Exact || observed.Present {
			return "native absence not independently verified" + inspect
		}
		return ""
	}
	if !native.Owned {
		return "selected native instance is no longer present" + inspect
	}
	if native.Identity != guard.NativeIdentity {
		return "native instance identity changed" + inspect
	}
	if native.Revision != guard.NativeRevision {
		return "native instance revision changed (current activation: " + native.State + ")" + inspect
	}
	if !observed.Present || !observed.Owned {
		return "native ownership not independently verified by resource readback" + inspect
	}
	return ""
}

func (j *Journal) executeInstanceLifecycle(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	reject := func(reason string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", reason)
	}
	lifecycle, ok := a.(engine.InstanceLifecycleAdapter)
	if !ok {
		return reject("configured adapter lacks independent instance lifecycle capability")
	}
	if len(s.Spec) > 0 && !sameSpec(s.Spec, c.Resource) {
		return reject("select the exact retained native specification")
	}
	if c.IsInstanceLifecycleMutation() && !s.Managed {
		return reject("select an explicitly managed instance; adopt an existing native instance first")
	}
	if c.Action == "adopt" && s.Managed {
		return reject("instance already managed; inspect its current lifecycle")
	}
	revision, err := j.ownershipRevision(ctx, tx, c.Resource.Key(), s)
	if err != nil {
		return empty, err
	}
	if c.Action != "inspect" && revision != c.InstanceLifecycle.Revision {
		return reject("instance ownership revision changed; inspect exact current intent")
	}
	// Native readback occurs under the already held resource/dependency
	// lock but outside the SQLite writer transaction.
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	o, observeErr := lifecycle.ObserveInstance(ctx, c.Resource)
	tx, err = j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	s, err = readState(ctx, tx, c.Resource.Key())
	if err != nil {
		return empty, err
	}
	if authorize != nil && authorize(c) != nil {
		return reject("local grant no longer permits selected lifecycle operation")
	}
	if observeErr != nil {
		return reject("instance observation unavailable: " + observeErr.Error())
	}
	if !exactLifecycleObservation(o) {
		return reject("native instance identity or activation not qualified")
	}
	if c.Action != "inspect" && (c.InstanceLifecycle.NativeIdentity != o.Identity || c.InstanceLifecycle.NativeRevision != o.Revision) {
		return reject("native instance identity or revision changed; inspect the selected configuration again")
	}
	desired := s.Lifecycle
	if desired == "" {
		desired = protocol.InstanceAbsent
	}
	if !s.Managed && desired != protocol.InstanceDetached && o.Owned {
		desired = protocol.InstanceUnmanaged
	}
	if c.Action == "inspect" {
		r := lifecycleReceipt(c, s, o, desired, revision, "exact selected native configuration and activation observation; not peer health")
		return commitTerminal(ctx, tx, c, source, r)
	}
	if c.Action == "release" {
		if (s.Managed && (desired != o.State || !o.Owned)) || (!s.Managed && desired != protocol.InstanceDetached && o.State != protocol.InstanceAbsent) || o.State == protocol.InstanceDrifted {
			return reject("lifecycle authority return requires exact intended or detached native state")
		}
		if _, err = tx.ExecContext(ctx, "UPDATE resources SET fence=fence+1,local_authority=0 WHERE key=?", c.Resource.Key()); err != nil {
			return empty, err
		}
		s.Fence++
		s.Local = false
		r := lifecycleReceipt(c, s, o, desired, revision, "returned central authority without changing native activation")
		return commitTerminal(ctx, tx, c, source, r)
	}
	if c.Action == "adopt" {
		if !o.Owned || o.State != c.InstanceLifecycle.NativeState {
			return reject("selected native activation changed; inspect before adopting")
		}
		dependencyCheck := c
		dependencyCheck.Action = "adopt"
		reason, e := checkAddressDependencies(ctx, tx, dependencyCheck)
		if e != nil {
			return empty, e
		}
		if reason != "" {
			return reject(reason)
		}
		reason, e = reserveInstanceClaims(ctx, tx, c.Resource, a, false)
		if e != nil {
			return empty, e
		}
		if reason != "" {
			return reject(reason)
		}
		if err = finishResource(ctx, tx, c, true); err != nil {
			return empty, err
		}
		r := lifecycleReceipt(c, s, o, o.State, revision, "adopted exact native configuration without changing activation")
		return commitTerminal(ctx, tx, c, source, r)
	}
	if !o.Owned {
		return reject("native instance configuration is absent or ownership is unverified")
	}
	if c.Action == "detach" {
		if o.State != protocol.InstanceActive && o.State != protocol.InstanceStopped {
			return reject("detach requires independently verified native activation to preserve")
		}
		// Retain the exact selected native artifact binding for later
		// inspection/adoption, including an earlier engine migration.
		// No provider call, no native disable, no shared-resource deletion.
		raw, e := json.Marshal(c.Resource)
		if e != nil {
			return empty, e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET managed=0,spec=?,pending=NULL WHERE key=?", raw, c.Resource.Key()); e != nil {
			return empty, e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", c.Resource.Key()); e != nil {
			return empty, e
		}
		if c.Resource.Engine == "stl" {
			j.counterSeries.Delete(c.Resource.Key())
		}
		r := lifecycleReceipt(c, s, o, protocol.InstanceDetached, revision, "detached from NODRIX management; native configuration and activation preserved")
		return commitTerminal(ctx, tx, c, source, r)
	}
	// Start/restart may reactivate listeners and source dependencies;
	// reuse existing dependency/overlap logic. Stopping never withdraws
	// another resource or releases this instance's managed claims.
	if c.Action == "start" || c.Action == "restart" {
		check := c
		check.Action = "ensure"
		reason, e := checkAddressDependencies(ctx, tx, check)
		if e != nil {
			return empty, e
		}
		if reason != "" {
			return reject(reason)
		}
	}
	reason, err := reserveInstanceClaims(ctx, tx, c.Resource, a, true)
	if err != nil {
		return empty, err
	}
	if reason != "" {
		return reject(reason)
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
	if c.Resource.Engine == "stl" {
		j.counterSeries.Delete(c.Resource.Key())
	}
	effectErr := lifecycle.ChangeInstance(ctx, c.Resource, c.Action, o)
	want := protocol.InstanceActive
	if c.Action == "stop" {
		want = protocol.InstanceStopped
	}
	var post engine.InstanceObservation
	var readErr error
	if effectErr == nil {
		post, readErr = lifecycle.ObserveInstance(ctx, c.Resource)
	}
	done := context.WithoutCancel(ctx)
	tx, err = j.db.BeginTx(done, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	r := receipt(c, s, "uncertain", "native lifecycle outcome requires exact reconciliation")
	switch {
	case engine.IsNoEffect(effectErr):
		r = receipt(c, s, "rejected", "no native mutation attempted: "+effectErr.Error())
		err = finishResource(done, tx, c, false)
	case effectErr != nil:
		r.Detail = "instance lifecycle effect unconfirmed: " + effectErr.Error()
	case readErr != nil:
		r.Detail = "instance lifecycle readback unavailable: " + readErr.Error()
	case exactLifecycleObservation(post) && post.Owned && post.Identity == o.Identity && post.State == want:
		r = lifecycleReceipt(c, s, post, want, revision, "selected native instance lifecycle verified; peer traffic not measured")
		err = finishResource(done, tx, c, true)
	}
	if err != nil {
		return empty, err
	}
	if err = updateReceipt(done, tx, source, r); err != nil {
		return empty, err
	}
	return r, tx.Commit()
}

func (j *Journal) reconcileInstanceLifecycle(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, old protocol.Command, oldSource string, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	lifecycle, ok := a.(engine.InstanceLifecycleAdapter)
	if !ok {
		return terminal(ctx, tx, c, source, s, "rejected", "native lifecycle adapter unavailable")
	}
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	if old.Resource.Engine == "stl" {
		j.counterSeries.Delete(old.Resource.Key())
	}
	o, e := lifecycle.ObserveInstance(ctx, old.Resource)
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if authorize != nil && authorize(c) != nil {
		return terminal(ctx, tx, c, source, s, "rejected", "local grant no longer permits reconciliation")
	}
	if e != nil || !exactLifecycleObservation(o) || o.Owned && o.Identity != old.InstanceLifecycle.NativeIdentity {
		return terminal(ctx, tx, c, source, s, "rejected", "pending native lifecycle remains unqualified; preserve claims")
	}
	want := protocol.InstanceActive
	if old.Action == "stop" {
		want = protocol.InstanceStopped
	}
	// Readback can establish requested active/stopped intent. It cannot
	// prove a lost restart happened merely because the service is active.
	prior := receipt(old, s, "rejected", "exact native readback does not prove the requested lifecycle effect; use explicit selected operation")
	verified := old.Action != "restart" && o.Owned && o.State == want
	if verified {
		prior = lifecycleReceipt(old, s, o, want, old.InstanceLifecycle.Revision, "explicit readback reconciled previously uncertain lifecycle effect")
	}
	if err = finishResource(ctx, tx, old, verified); err != nil {
		return empty, err
	}
	if err = updateReceipt(ctx, tx, oldSource, prior); err != nil {
		return empty, err
	}
	r := receipt(c, s, "verified", "pending lifecycle reconciled without replay: "+prior.State)
	r.Observed = "present"
	if o.State == protocol.InstanceAbsent {
		r.Observed = "absent"
	}
	return commitTerminal(ctx, tx, c, source, r)
}
