package controller

import (
	"context"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// The existing configuration generation owns this worker. It reads
// already collected evidence and commits decisions only. No separate
// scheduler store, traffic, notification, catch-up burst or effects.
func (s *Store) RunProbeHealthPoliciesUntil(ctx, stop context.Context, policies []ProbeHealthPolicy, interval, requestTimeout time.Duration) {
	s.RunProbeHealthPoliciesWithAlertsUntil(ctx, stop, policies, interval, requestTimeout, nil)
}

// The explicit configured activation is passed only by the loaded
// generation. The ordinary owner-local evaluation never admits delivery.
func (s *Store) RunProbeHealthPoliciesWithAlertsUntil(ctx, stop context.Context, policies []ProbeHealthPolicy, interval, requestTimeout time.Duration, routing *AlertRouting) {
	if routing != nil && routing.Validate() != nil {
		slog.WarnContext(ctx, "invalid alert routing; sampled evaluation continues without delivery")
		routing = nil
	}

	if len(policies) == 0 {
		return
	}
	if interval <= 0 || requestTimeout <= 0 {
		slog.WarnContext(ctx, "invalid sampled health worker timing")
		return
	}
	type status struct{ state, reason, active, errKey string }
	previous := make([]status, len(policies))
	for ctx.Err() == nil && stop.Err() == nil {
		tick, cancel := context.WithTimeout(stop, requestTimeout)
		results := s.evaluateProbeHealthPolicies(tick, policies, routing)
		cancel()
		for i, result := range results {
			p := policies[i]
			attrs := []any{"policy", p.ID, "revision", p.Revision, "node", p.Rule.Selection.Node, "probe", p.Rule.Selection.ID}
			if result.Err != nil {
				if stop.Err() != nil || ctx.Err() != nil {
					return
				}
				d := diagnostic.Describe(result.Err)
				// Avoid logging repeated identical failures at every configured tick.
				key := d.Stage + "|" + d.Class + "|" + d.SQLState
				if previous[i].errKey != key {
					slog.WarnContext(ctx, "sampled health evaluation unavailable", append(attrs, d.Attrs()...)...)
					previous[i].errKey = key
				}
				continue
			}
			v := result.Evaluation.Checkpoint
			next := status{state: v.Probe.State, reason: v.Probe.Reason, active: v.ActiveID}
			if next != previous[i] || len(result.Evaluation.Transitions) != 0 {
				slog.InfoContext(ctx, "sampled health policy state", append(attrs, "state", next.state, "reason", next.reason, "incident", next.active, "sequence", v.EventSequence)...)
			}
			previous[i] = next
		}
		if !backupScheduleWait(stop, interval) {
			return
		}
	}
}
