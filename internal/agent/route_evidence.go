package agent

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ManagedRouteEvidence binds one direction to a node incarnation and the
// exact requested managed route revision. It is not an activation receipt
// or proof of a working path pair. Peer payload is always unmeasured here.
type ManagedRouteEvidence struct {
	Node       string                      `json:"node"`
	Epoch      string                      `json:"epoch"`
	Resource   string                      `json:"resource"`
	Route      *protocol.RouteBinding      `json:"route,omitempty"`
	Fence      *int64                      `json:"fence,omitempty"`
	StartedAt  time.Time                   `json:"started_at"`
	ObservedAt time.Time                   `json:"observed_at"`
	Reason     string                      `json:"reason,omitempty"`
	PeerState  string                      `json:"peer_state"`
	Reading    *engine.NativeRouteEvidence `json:"reading,omitempty"`
}

// The caller supplies the intended typed route, rather than discovering a
// candidate by interface name. Hold the exact operation dependency keys as
// shared locks, including source/destination addresses and STL link, through
// native readback. Never hold a DB transaction during native I/O.
func (j *Journal) ObserveManagedRoute(ctx context.Context, v protocol.Resource) (out ManagedRouteEvidence, err error) {
	out = ManagedRouteEvidence{Node: j.node, Epoch: j.epoch, Resource: v.Key(), StartedAt: time.Now().UTC(), PeerState: "unmeasured"}
	defer func() { out.ObservedAt = time.Now().UTC() }()
	if v.Engine != "route" || v.Validate() != nil {
		out.Reason = "invalid_route_intent"
		return out, errors.New("valid native route intent required")
	}
	b := *v.Route
	metric := *v.Route.Metric
	b.Metric = &metric
	out.Route = &b
	unlock, ok := j.tryReadOperation(v)
	if !ok {
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()
	fence, reason, err := j.routeObservationIntent(ctx, v)
	out.Fence, out.Reason = fence, reason
	if err != nil || reason != "" {
		return out, err
	}
	a, err := j.adapters.For(v)
	if err != nil {
		out.Reason = "adapter_unavailable"
		return out, err
	}
	observer, ok := a.(engine.RouteSelectionObserver)
	if !ok {
		out.Reason = "route_selection_unavailable"
		return out, nil
	}
	reading, err := observer.ObserveRouteSelection(ctx, v)
	out.Reading = &reading
	if err != nil {
		out.Reason = "adapter_observation_failed"
	}
	return out, err
}

func (j *Journal) routeObservationIntent(ctx context.Context, v protocol.Resource) (*int64, string, error) {
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, "journal_unavailable", err
	}
	defer tx.Rollback()
	s, err := readState(ctx, tx, v.Key())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "not_managed", nil
	}
	if err != nil {
		return nil, "journal_unavailable", err
	}
	fence := &s.Fence
	if s.Pending.Valid {
		return fence, "pending_effect", nil
	}
	if !s.Managed {
		return fence, "not_managed", nil
	}
	if !sameSpec(s.Spec, v) {
		return fence, "stale_route_intent", nil
	}
	// Reuse the same unresolved dependency checks as admission without
	// reserving claims or requiring externally provisioned links/sources
	// to become managed resources.
	pending, err := pendingLinkDependency(ctx, tx, v.Route.LinkID)
	if err != nil {
		return fence, "journal_unavailable", err
	}
	if pending {
		return fence, "pending_dependency", nil
	}
	for _, ip := range []string{v.Route.Source, v.Route.Destination} {
		pending, err := pendingAddressDependency(ctx, tx, ip)
		if err != nil {
			return fence, "journal_unavailable", err
		}
		if pending {
			return fence, "pending_dependency", nil
		}
	}
	if err = tx.Commit(); err != nil {
		return fence, "journal_unavailable", err
	}
	return fence, "", nil
}
