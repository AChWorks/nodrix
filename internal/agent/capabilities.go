package agent

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Capture the existing native capability observers without changing the
// journal, adapter ownership or any resource. Only structured checks and
// the declared artifact/profile metadata enter the shared evidence path.
func captureCapabilities(ctx context.Context, node, epoch string, registry engine.Registry) (evidence.CapabilityEvidence, error) {
	out := evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: time.Now().UTC()},
		Configured:        registry.Configured(), State: "complete",
	}
	network := registry.ObserveConnectionNetwork(ctx)
	out.Network = &network
	reports, err := registry.ObserveCapabilities(ctx)
	out.Adapters = reports
	for i := range out.Adapters {
		for k := range out.Adapters[i].Checks {
			out.Adapters[i].Checks[k].Detail = ""
		}
	}
	if err != nil {
		out.State = "partial"
		out.FailureClass = diagnostic.Describe(err).Class
	}
	out.ObservedAt = time.Now().UTC()
	return out, err
}

func (j *Journal) ObserveCapabilities(ctx context.Context) (evidence.CapabilityEvidence, error) {
	registry, err := j.capabilityRegistry(ctx)
	if err != nil {
		return capabilitySelectionFailure(j.node, j.epoch, j.adapterRegistry(), err), err
	}
	return captureCapabilities(ctx, j.node, j.epoch, registry)
}

// Snapshot durable selections before any native acquisition. No SQL
// connection or resource lock is retained by the acquisition goroutine.
func (j *Journal) capabilityRegistry(ctx context.Context) (engine.Registry, error) {
	rows, err := j.db.QueryContext(ctx, `SELECT r.spec,s.binding,m.plan,o.command,o.state
FROM native_engine_selections s JOIN resources r ON r.key=s.resource
JOIN native_engine_migrations m ON m.operation=s.operation JOIN operations o ON o.id=s.operation`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	registry := maps.Clone(j.adapterRegistry())
	for rows.Next() {
		var spec, binding, plan, command []byte
		var state string
		if err = rows.Scan(&spec, &binding, &plan, &command, &state); err != nil {
			return nil, err
		}
		var v protocol.Resource
		if err = json.Unmarshal(spec, &v); err != nil {
			return nil, err
		}
		b, err := decodeNativeSelection(binding, plan, command, state, v)
		if err != nil {
			return nil, err
		}
		a, ok := registry[v.Engine].(engine.NativeVersionAdapter)
		if !ok {
			return nil, errors.New("retained native selection adapter unavailable")
		}
		selected, err := engine.BindNativeVersion(a, v, b)
		if err != nil {
			return nil, err
		}
		registry[v.Engine] = selected
	}
	return registry, rows.Err()
}

func capabilitySelectionFailure(node, epoch string, registry engine.Registry, err error) evidence.CapabilityEvidence {
	now := time.Now().UTC()
	return evidence.CapabilityEvidence{
		TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now},
		Configured:        registry.Configured(), State: "partial", FailureClass: diagnostic.Describe(err).Class,
	}
}
