package agent

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The caller supplies the intended typed route, rather than discovering a
// candidate by interface name. Hold the exact operation dependency keys as
// shared locks, including source/destination addresses and STL link, through
// native readback. Never hold a DB transaction during native I/O.
func (j *Journal) ObserveManagedRoute(ctx context.Context, v protocol.Resource) (out evidence.ManagedRouteEvidence, err error) {
	out = evidence.ManagedRouteEvidence{Node: j.node, Epoch: j.epoch, Resource: v.Key(), StartedAt: time.Now().UTC(), PeerState: "unmeasured"}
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
	fence, _, reason, err := j.managedObservationIntent(ctx, v, "stale_route_intent")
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
