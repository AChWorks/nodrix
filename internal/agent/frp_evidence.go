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

// ObserveManagedFRP uses the actual managed specification and existing
// nonblocking operation dependency locks, without holding SQLite across
// native I/O. It observes only local runtime state; no peer/service probe,
// operation, scheduler or public route is added.
func (j *Journal) ObserveManagedFRP(ctx context.Context, v protocol.Resource) (out evidence.ManagedFRPEvidence, err error) {
	out = j.beginFRPEvidence(v.Key())
	defer func() { finishFRPEvidence(&out, err) }()
	if v.Engine != "frp" || v.Validate() != nil {
		out.Reason = "invalid_frp_intent"
		return out, errors.New("valid managed FRP intent required")
	}
	unlock, ok := j.tryReadOperation(v)
	if !ok {
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()
	out.Fence, out.SpecSHA256, out.Reason, err = j.managedObservationIntent(ctx, v, "stale_frp_intent", &out.RepairRevision)
	if err != nil || out.Reason != "" {
		return out, err
	}
	a, err := j.adapterFor(ctx, v)
	if err != nil {
		out.Reason = "adapter_unavailable"
		return out, diagnostic.Wrap("observation.frp.adapter", err)
	}
	if _, ok := a.(engine.RepairAdapter); !ok {
		out.RepairRevision = ""
	}
	observer, ok := a.(engine.FRPRuntimeObserver)
	if !ok {
		out.Reason = "runtime_observation_unavailable"
		return out, nil
	}
	reading, err := observer.ObserveFRPRuntime(ctx, v)
	out.Reading = &reading
	if err != nil {
		out.Reason = "adapter_observation_failed"
		if errors.Is(err, engine.ErrForeign) {
			err = diagnostic.WithDetail("observation.frp.runtime", "conflict", "foreign or changed FRP resource; inspect runtime reason and reconcile ownership", err)
		} else {
			err = diagnostic.Wrap("observation.frp.runtime", err)
		}
	}
	return out, err
}

func (j *Journal) beginFRPEvidence(key string) evidence.ManagedFRPEvidence {
	return evidence.ManagedFRPEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: j.node, Epoch: j.epoch, Resource: key, StartedAt: time.Now().UTC()}, PeerState: "unmeasured", ServiceState: "unmeasured"}
}

func finishFRPEvidence(out *evidence.ManagedFRPEvidence, err error) {
	out.ObservedAt = time.Now().UTC()
	if err != nil {
		detail := diagnostic.Describe(err)
		out.Failure = &detail
	}
}

// Select the current local managed intent by key, never a desired
// Controller spec or a cached config. The existing observer rechecks
// the exact digest and pending dependencies under its own locks.
// This preliminary read does not hold a transaction across native I/O.
func (j *Journal) observeManagedFRPKey(ctx context.Context, key string) (out evidence.ManagedFRPEvidence, err error) {
	out = j.beginFRPEvidence(key)
	start := out.StartedAt
	defer func() {
		out.StartedAt = start
		if out.ObservedAt.IsZero() {
			finishFRPEvidence(&out, err)
		}
	}()
	v, reason, err := j.managedObservationSpec(ctx, key, protocol.TelemetryFRP)
	out.Reason = reason
	if err != nil || reason != "" {
		return out, err
	}
	return j.ObserveManagedFRP(ctx, v)
}
