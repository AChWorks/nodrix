package agent

import (
	"context"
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
	return captureCapabilities(ctx, j.node, j.epoch, j.adapters)
}
