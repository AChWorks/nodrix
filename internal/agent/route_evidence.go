package agent

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The caller supplies the intended typed route, rather than discovering a
// candidate by interface name. Hold the exact operation dependency keys as
// shared locks, including source/destination addresses and STL link, through
// native readback. Never hold a DB transaction during native I/O.
func (j *Journal) ObserveManagedRoute(ctx context.Context, v protocol.Resource) (out evidence.ManagedRouteEvidence, err error) {
	out = j.beginRouteEvidence(v.Key())
	defer func() { finishRouteEvidence(&out, err) }()
	if v.Engine != "route" || v.Validate() != nil {
		out.Reason = "invalid_route_intent"
		return out, errors.New("valid native route intent required")
	}
	b := *v.Route
	metric := *v.Route.Metric
	b.Metric = &metric
	if b.AttachmentRef != nil {
		ref := *b.AttachmentRef
		b.AttachmentRef = &ref
	}
	out.Route = &b
	unlock, ok := j.tryReadOperation(v)
	if !ok {
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()
	out.Fence, out.SpecSHA256, out.Reason, err = j.managedObservationIntent(ctx, v, "stale_route_intent", nil)
	if err != nil || out.Reason != "" {
		return out, err
	}
	a, err := j.adapterRegistry().For(v)
	if err != nil {
		out.Reason = "adapter_unavailable"
		return out, diagnostic.Wrap("observation.route.adapter", err)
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
		err = diagnostic.Wrap("observation.route.selection", err)
	}
	return out, err
}

func (j *Journal) beginRouteEvidence(key string) evidence.ManagedRouteEvidence {
	return evidence.ManagedRouteEvidence{Node: j.node, Epoch: j.epoch, Resource: key, StartedAt: time.Now().UTC(), PeerState: "unmeasured"}
}
func finishRouteEvidence(out *evidence.ManagedRouteEvidence, err error) {
	out.ObservedAt = time.Now().UTC()
	if err != nil {
		d := diagnostic.Describe(err)
		out.Failure = &d
	}
}

// Use the current managed spec, then recheck it under the existing
// observation locks. A racing removal/change cannot certify selection.
func (j *Journal) observeManagedRouteKey(ctx context.Context, key string) (out evidence.ManagedRouteEvidence, err error) {
	out = j.beginRouteEvidence(key)
	start := out.StartedAt
	defer func() {
		out.StartedAt = start
		if out.ObservedAt.IsZero() {
			finishRouteEvidence(&out, err)
		}
	}()
	v, reason, err := j.managedObservationSpec(ctx, key, protocol.TelemetryRoute)
	out.Reason = reason
	if err != nil || reason != "" {
		return out, err
	}
	return j.ObserveManagedRoute(ctx, v)
}
