package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Resolve the exact verified native observation. The supplied policy is
// only the intended setting; identity and retained activation come from
// the inspected native instance, never from a browser's retyped spec.
func (s *Store) selectedSTLTuningCommand(ctx context.Context, inspection, id string, request protocol.STLTuning, allow func(protocol.Command) error) (protocol.Command, error) {
	j, err := s.Job(ctx, inspection)
	if err != nil {
		return protocol.Command{}, err
	}
	if allow != nil {
		selected := j.Command
		selected.Action, selected.STLTuning = protocol.STLTuneAction, &request
		if err = allow(selected); err != nil {
			return protocol.Command{}, err
		}
	}
	if j.State != "verified" || j.Receipt == nil {
		return protocol.Command{}, diagnostic.Known("tuning.inspection", "validation", errors.New("select a verified native lifecycle inspection"))
	}
	if j.Command.Epoch != s.epoch || j.Command.WriterGeneration != s.writerGeneration {
		return protocol.Command{}, diagnostic.Known("tuning.selection.writer", "conflict", ErrConflict)
	}
	c, err := protocol.STLTuningFromInspection(j.Command, *j.Receipt, id, request)
	if err != nil {
		return c, diagnostic.Known("tuning.selection", "validation", err)
	}
	return c, nil
}

func (s *Store) SelectedSTLTuningCommand(ctx context.Context, inspection, id string, request protocol.STLTuning) (protocol.Command, error) {
	return s.selectedSTLTuningCommand(ctx, inspection, id, request, nil)
}

func (h *HumanAccess) PreviewSelectedSTLTuning(ctx context.Context, session HumanAccessSession, inspection, operation string, request protocol.STLTuning) (int, accessResult) {
	id := diagnostic.NewRequestID()
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return accessResultError(id, err, false)
	}
	if !p.hasOperation("operation_preview") {
		return accessResultError(id, accessDenied(), false)
	}
	c, err := h.store.selectedSTLTuningCommand(ctx, inspection, operation, request, func(c protocol.Command) error {
		return p.command("operation_preview", c, true)
	})
	if err != nil {
		return accessResultError(id, p.recordError("operation_preview", err), false)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return accessResultError(id, err, false)
	}
	return h.Invoke(ctx, session, "operation_preview", raw)
}
