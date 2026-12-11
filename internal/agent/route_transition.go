package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Serialize the native destination selection boundary and both exact
// resources with the existing sorted dependency lock set. Ordinary
// routes to other destinations remain independent. The guard is read-only.
func commandLockRequests(c protocol.Command) map[string]bool {
	requests := operationLockRequests(c.Resource)
	if target := c.ConfigurationTarget(); target != nil {
		for key, exclusive := range operationLockRequests(*target) {
			requests[key] = requests[key] || exclusive
		}
	}
	if c.IsRouteTransition() {
		for key := range operationLockRequests(c.RouteTransition.Guard) {
			if _, ok := requests[key]; !ok {
				requests[key] = false
			}
		}
		requests["route-destination:"+c.Resource.Route.Destination] = true
	}
	return requests
}

func (j *Journal) lockCommand(c protocol.Command) func() {
	requests := commandLockRequests(c)
	keys := orderedResourceKeys(requests)
	unlocks := make([]func(), 0, len(keys))
	for _, key := range keys {
		unlocks = append(unlocks, j.lockResource(key, requests[key]))
	}
	return func() { unlockResources(unlocks) }
}

func routeGuardInspection(c protocol.Command) protocol.Command {
	c.Resource = c.RouteTransition.Guard
	c.Fence = c.RouteTransition.GuardFence
	c.Action = "inspect"
	c.RouteTransition = nil
	return c
}

func (j *Journal) routeTransitionRevisions(ctx context.Context, tx *sql.Tx, c protocol.Command, s resourceState, source string) (protocol.RouteTransitionResult, string, error) {
	t := c.RouteTransition
	var result protocol.RouteTransitionResult
	if s.Pending.Valid || s.Managed != (t.Mode == "withdraw") || !sameSpec(s.Spec, c.Resource) {
		return result, "target ownership or retired specification changed", nil
	}
	g, err := readState(ctx, tx, t.Guard.Key())
	if errors.Is(err, sql.ErrNoRows) {
		return result, "standby intent missing", nil
	}
	if err != nil {
		return result, "", err
	}
	if !g.Managed || g.Pending.Valid || g.Fence != t.GuardFence || !sameSpec(g.Spec, t.Guard) {
		return result, "standby ownership or specification changed", nil
	}
	// Check both endpoint/dependency scopes and retained claims before
	// native inspection. Restore must not adopt an occupied target slot.
	for _, v := range []protocol.Resource{c.Resource, t.Guard} {
		pending, err := pendingResourceDependency(ctx, tx, v.Route.Attachment().Key())
		if err != nil {
			return result, "", err
		}
		if pending {
			return result, "route link dependency has unresolved effect", nil
		}
		check := c
		check.Action = "ensure"
		check.Resource = v
		reason, err := checkAddressDependencies(ctx, tx, check)
		if err != nil || reason != "" {
			return result, reason, err
		}
		adapter, err := j.adapterRegistry().For(v)
		if err != nil {
			return result, err.Error(), nil
		}
		for _, claim := range adapter.Claims(v) {
			var owner string
			err = tx.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claim).Scan(&owner)
			wantOwned := v.Key() == t.Guard.Key() || s.Managed
			if errors.Is(err, sql.ErrNoRows) && !wantOwned {
				continue
			}
			if errors.Is(err, sql.ErrNoRows) || err == nil && (!wantOwned || owner != v.Key()) {
				return result, "route slot claim no longer matches exact intent", nil
			}
			if err != nil {
				return result, "", err
			}
		}
	}
	result.TargetRevision, err = j.routeOwnershipRevision(ctx, tx, c.Resource, s)
	if err != nil {
		return result, "", err
	}
	result.GuardRevision, err = j.routeOwnershipRevision(ctx, tx, t.Guard, g)
	if err != nil {
		return result, "", err
	}
	if result.TargetRevision == "" || result.GuardRevision == "" {
		return result, "retained ownership identity unqualified", nil
	}
	if c.Action == protocol.RouteSwitchAction {
		if result.TargetRevision != t.TargetRevision || result.GuardRevision != t.GuardRevision {
			return result, "route transition ownership revision changed; prepare again", nil
		}
		var raw, receiptRaw []byte
		err = tx.QueryRowContext(ctx, "SELECT command,receipt FROM operations WHERE id=? AND state='verified'", operationKey(source, t.PreparationID)).Scan(&raw, &receiptRaw)
		if errors.Is(err, sql.ErrNoRows) {
			return result, "exact route preparation unavailable", nil
		}
		if err != nil {
			return result, "", err
		}
		var p protocol.Command
		var receipt protocol.Receipt
		if json.Unmarshal(raw, &p) != nil || json.Unmarshal(receiptRaw, &receipt) != nil || !protocol.MatchRoutePreparation(c, p, receipt, source) {
			return result, "route preparation does not match selected transition", nil
		}
		if t.RecoverySHA256 != "" {
			result.TargetAttachment = receipt.RouteTransition.TargetAttachment
			result.GuardAttachment = receipt.RouteTransition.GuardAttachment
		}
	}
	return result, "", nil
}

// Bind the exact local ownership incarnation of the route and any known
// managed dependencies. Externally provided dependencies remain allowed;
// their current native attachment is checked by the adapter at execution.
func (j *Journal) routeOwnershipRevision(ctx context.Context, tx *sql.Tx, v protocol.Resource, s resourceState) (string, error) {
	own, err := j.ownershipRevision(ctx, tx, v.Key(), s)
	if err != nil || own == "" {
		return own, err
	}
	var addressOwner string
	owners, err := localAddressOwners(ctx, tx, v.Route.Source)
	if err != nil {
		return "", err
	}
	if len(owners) > 1 {
		return "", errors.New("ambiguous managed route source allocation")
	}
	if len(owners) == 1 {
		addressOwner = owners[0].key
	}
	dependency := func(key string) (string, error) {
		if key == "" {
			return "external", nil
		}
		dep, e := readState(ctx, tx, key)
		if errors.Is(e, sql.ErrNoRows) {
			return "external:" + key, nil
		}
		if e != nil {
			return "", e
		}
		revision, e := j.ownershipRevision(ctx, tx, key, dep)
		if e != nil {
			return "", e
		}
		if revision == "" {
			if dep.Managed || dep.Pending.Valid {
				return "", errors.New("managed route dependency identity unqualified")
			}
			return "external:" + key, nil
		}
		return revision, nil
	}
	link, err := dependency(v.Route.Attachment().Key())
	if err != nil {
		return "", err
	}
	address, err := dependency(addressOwner)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal([3]string{own, link, address})
	if err != nil {
		return "", err
	}
	return protocol.Digest(raw), nil
}

func (j *Journal) prepareRouteTransition(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.RouteTransitionObserver, result protocol.RouteTransitionResult, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var empty protocol.Receipt
	if err := tx.Commit(); err != nil {
		return empty, err
	}
	present, selected, device, err := a.CheckRouteTransition(ctx, c.Resource, *c.RouteTransition)
	if err == nil && c.RouteTransition.RecoverySHA256 != "" {
		observer, ok := a.(engine.RouteAttachmentObserver)
		if !ok {
			err = errors.New("native recovery attachment capability unavailable")
		} else {
			result.TargetAttachment, result.GuardAttachment, err = observer.ObserveRouteAttachments(ctx, c.Resource, *c.RouteTransition)
		}
	}
	tx, e := j.db.BeginTx(context.WithoutCancel(ctx), nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	if authorize != nil && (authorize(c) != nil || authorize(routeGuardInspection(c)) != nil) {
		return terminal(context.WithoutCancel(ctx), tx, c, source, s, "rejected", "local grant no longer permits route preparation")
	}
	if err != nil {
		return terminal(context.WithoutCancel(ctx), tx, c, source, s, "rejected", "native route preparation: "+err.Error())
	}
	result.Selected, result.SelectedDevice = selected, device
	r := receipt(c, s, "verified", "exact native route preparation; local FIB snapshot only, no payload or effect")
	r.Observed = "absent"
	if present {
		r.Observed = "present"
	}
	r.RouteTransition = &result
	if r.ValidateFor(c, source) != nil {
		return terminal(context.WithoutCancel(ctx), tx, c, source, s, "rejected", "native route preparation result unqualified")
	}
	return commitTerminal(context.WithoutCancel(ctx), tx, c, source, r)
}
