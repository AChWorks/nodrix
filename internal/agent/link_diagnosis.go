package agent

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Recheck the exact journal record at the acquisition boundaries. Do
// not hold a lock or SQL transaction over network I/O. A pair of exact
// boundary snapshots is not proof that no intervening effect occurred.
func (j *Journal) checkLinkDiagnosisScope(ctx context.Context, c protocol.Command) (string, error) {
	unlock, ok := j.tryReadOperation(c.Resource)
	if !ok {
		return "effect_in_progress", nil
	}
	defer unlock()
	fence, _, reason, err := j.managedObservationIntent(ctx, c.Resource, "stale_link_intent", nil)
	if err != nil || reason != "" {
		return reason, err
	}
	if fence == nil || *fence != c.Fence {
		return "stale_resource_fence", nil
	}
	return "", nil
}

func (j *Journal) captureLinkDiagnosis(ctx context.Context, c protocol.Command, anchor protocol.SourceAnchor) (out protocol.LinkDiagnosisAttempt) {
	raw, _ := json.Marshal(c.Resource)
	out = protocol.LinkDiagnosisAttempt{StartedAt: time.Now().UTC(), SourceAnchor: anchor, SpecSHA256: protocol.Digest(raw), Outcome: "unavailable", Reason: "native_diagnosis_unavailable"}
	defer func() {
		out.ObservedAt = time.Now().UTC()
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			out.Outcome, out.Reason, out.Reading = "canceled", "context_canceled", nil
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			out.Outcome, out.Reason, out.Reading = "timeout", "attempt_deadline", nil
		}
	}()
	if ctx.Err() != nil {
		return
	}
	reason, err := j.checkLinkDiagnosisScope(ctx, c)
	if err != nil || reason != "" {
		if reason != "" {
			out.Reason = reason
		}
		return
	}
	a, err := j.adapterRegistry().For(c.Resource)
	if err != nil {
		out.Reason = "adapter_unavailable"
		return
	}
	d, ok := a.(engine.LinkDiagnosticObserver)
	if !ok {
		out.Outcome, out.Reason = "unsupported", "native_link_diagnosis_not_implemented"
		return
	}
	reading, err := d.DiagnoseLink(ctx, c.Resource)
	if err != nil {
		if errors.Is(err, engine.ErrForeign) {
			out.Reason = "native_identity_unverified"
		} else {
			out.Reason = "adapter_diagnosis_failed"
		}
		return
	}
	reason, err = j.checkLinkDiagnosisScope(ctx, c)
	if err != nil || reason != "" {
		if reason != "" {
			out.Reason = reason
		}
		return
	}
	if reading == nil || reading.Validate(c.Resource) != nil {
		out.Reason = "native_diagnosis_unqualified"
		return
	}
	out.Outcome, out.Reason, out.Reading = reading.Outcome(), "native_boundary_samples_qualified", reading
	return
}
