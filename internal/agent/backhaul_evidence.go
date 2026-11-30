package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ObserveManagedBackhaul uses the actual managed specification and existing
// nonblocking operation dependency locks, without holding SQLite across
// native I/O. It observes only local runtime state; no peer/service probe,
// operation, scheduler or public route is added.
func (j *Journal) ObserveManagedBackhaul(ctx context.Context, v protocol.Resource) (out evidence.ManagedBackhaulEvidence, err error) {
	out = j.beginBackhaulEvidence(v.Key())
	defer func() { finishBackhaulEvidence(&out, err) }()
	if v.Engine != "backhaul" || v.Validate() != nil {
		out.Reason = "invalid_backhaul_intent"
		return out, errors.New("valid managed Backhaul intent required")
	}
	unlock, ok := j.tryReadOperation(v)
	if !ok {
		out.Reason = "effect_in_progress"
		return out, nil
	}
	defer unlock()
	out.Fence, out.SpecSHA256, out.Reason, err = j.managedObservationIntent(ctx, v, "stale_backhaul_intent")
	if err != nil || out.Reason != "" {
		return out, err
	}
	a, err := j.adapters.For(v)
	if err != nil {
		out.Reason = "adapter_unavailable"
		return out, diagnostic.Wrap("observation.backhaul.adapter", err)
	}
	observer, ok := a.(engine.BackhaulRuntimeObserver)
	if !ok {
		out.Reason = "runtime_observation_unavailable"
		return out, nil
	}
	reading, err := observer.ObserveBackhaulRuntime(ctx, v)
	out.Reading = &reading
	if err != nil {
		out.Reason = "adapter_observation_failed"
		if errors.Is(err, engine.ErrForeign) {
			err = diagnostic.WithDetail("observation.backhaul.runtime", "conflict", "foreign or changed Backhaul resource; inspect runtime reason and reconcile ownership", err)
		} else {
			err = diagnostic.Wrap("observation.backhaul.runtime", err)
		}
	}
	return out, err
}

func (j *Journal) beginBackhaulEvidence(key string) evidence.ManagedBackhaulEvidence {
	return evidence.ManagedBackhaulEvidence{Node: j.node, Epoch: j.epoch, Resource: key,
		StartedAt: time.Now().UTC(), PeerState: "unmeasured", ServiceState: "unmeasured"}
}

func finishBackhaulEvidence(out *evidence.ManagedBackhaulEvidence, err error) {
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
func (j *Journal) observeManagedBackhaulKey(ctx context.Context, key string) (out evidence.ManagedBackhaulEvidence, err error) {
	out = j.beginBackhaulEvidence(key)
	start := out.StartedAt
	defer func() {
		out.StartedAt = start
		if out.ObservedAt.IsZero() {
			finishBackhaulEvidence(&out, err)
		}
	}()
	if protocol.TelemetryKind(key) != protocol.TelemetryBackhaul {
		out.Reason = "invalid_backhaul_intent"
		return out, errors.New("valid managed Backhaul key required")
	}
	var raw []byte
	err = j.db.QueryRowContext(ctx, "SELECT spec FROM resources WHERE key=? AND managed=1", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		out.Reason = "not_managed"
		return out, nil
	}
	if err != nil {
		out.Reason = "journal_unavailable"
		return out, sqliteFailure("observation.backhaul.select_intent", err)
	}
	var v protocol.Resource
	if err = json.Unmarshal(raw, &v); err != nil || v.Key() != key || v.Validate() != nil {
		out.Reason = "invalid_managed_spec"
		if err == nil {
			err = errors.New("invalid managed Backhaul specification")
		}
		return out, diagnostic.Wrap("observation.backhaul.decode_intent", err)
	}
	return j.ObserveManagedBackhaul(ctx, v)
}
