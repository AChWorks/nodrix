package agent

import (
	"context"
	"log/slog"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the management cycle reads/caches this process-local evidence.
// Hash the actual executable once, not on every poll. A failed optional
// observation remains unknown and ordinary management is independent.
func (s *Syncer) runtimeReport(ctx context.Context) *protocol.AgentRuntimeReport {
	if !s.peerAgentRuntime || s.c.ObserveRuntime == nil {
		return nil
	}
	if s.runtimeIdentity == nil {
		v, err := s.c.ObserveRuntime(ctx)
		if err == nil {
			err = v.Validate()
		}
		if err != nil {
			key := diagnostic.Describe(err).String()
			if s.runtimeFailure != key && ctx.Err() == nil {
				slog.WarnContext(ctx, "Agent runtime evidence unavailable; management independent", append([]any{"node", s.j.node}, diagnostic.Describe(err).Attrs()...)...)
				s.runtimeFailure = key
			}
			return nil
		}
		s.runtimeIdentity = &v
		s.runtimeFailure = ""
	}
	r := &protocol.AgentRuntimeReport{Identity: *s.runtimeIdentity, ManagementPath: int(s.activeRoute.Load())}
	if s.peerGuidedUpdates && s.c.ObserveUpdates != nil && s.c.HandleUpdate != nil {
		r.ReleaseVersion, r.ReleaseGeneration, r.UpdateSources = s.c.ObserveUpdates()
	}
	if s.peerPathToolReport {
		available := s.c.PathRunner.IPerf3Available()
		r.IPerf3Available = &available
	}
	if s.j.relay != nil && slices.Contains(s.peerCommands.ResourceFeatures, protocol.ResourceFeatureManagedRelay) {
		r.ManagedRelay = true
		r.RelayListeners = s.j.relay.Ready()
	}
	if s.peerTelemetryRuntime {
		r.Telemetry = s.c.Telemetry.Snapshot()
		r.TelemetryChanges = s.peerTelemetryChanges && s.c.TelemetryChanges && s.c.HandleUpdate != nil
		if r.Telemetry != nil && !r.TelemetryChanges {
			r.Telemetry.Selection = nil
		}
	}
	if s.peerManagementPaths && s.managementPaths.Validate() == nil {
		paths := s.managementPaths
		r.ManagementPaths = &paths
		r.ManagementChanges = s.peerManagementChanges && s.c.ManagementChanges && s.c.HandleUpdate != nil
	}
	return r
}
