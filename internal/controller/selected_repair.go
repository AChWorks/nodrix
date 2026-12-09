package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// SelectedRepairCommand resolves only the explicitly retained native record.
// It neither diagnoses a fault nor authorizes or admits an effect. The
// ordinary native preview and admission still validate current intent,
// fence, dependency scope and the Agent's selected repair revision.
func (s *Store) SelectedRepairCommand(ctx context.Context, sel InspectSelection, revision string) (protocol.Command, error) {
	if !protocol.ValidID(sel.ID) || !protocol.ValidDigest(revision) {
		return protocol.Command{}, diagnostic.Known("repair.selection", "validation", errors.New("select the exact observed repair revision and operation identity"))
	}
	if sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
		return protocol.Command{}, diagnostic.Known("repair.selection.writer", "conflict", ErrConflict)
	}
	record, err := s.readInspectionRecord(ctx, sel)
	if err != nil {
		return protocol.Command{}, err
	}
	return protocol.Command{ID: sel.ID, Node: sel.Node, Resource: record.Spec, Fence: sel.Fence, Epoch: sel.Epoch, WriterGeneration: sel.WriterGeneration, Action: "repair", RepairRevision: revision}, nil
}

// The Web adapter resolves the selected record without requiring a separate
// browse or job-read grant. Existing operation_preview owns the exact command
// and dependency authorization. No new API/MCP operation or grant is added.
func (h *HumanAccess) PreviewSelectedRepair(ctx context.Context, session HumanAccessSession, sel InspectSelection, revision string) (int, accessResult) {
	id := diagnostic.NewRequestID()
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return accessResultError(id, err, false)
	}
	if err = p.require("operation_preview", sel.Node, sel.Resource, "repair"); err != nil {
		return accessResultError(id, err, false)
	}
	command, err := h.store.SelectedRepairCommand(ctx, sel, revision)
	if err != nil {
		return accessResultError(id, err, false)
	}
	raw, err := json.Marshal(command)
	if err != nil {
		return accessResultError(id, err, false)
	}
	return h.Invoke(ctx, session, "operation_preview", raw)
}
