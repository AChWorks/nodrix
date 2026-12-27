package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// NativeConfigurationPreview resolves the retained instance identity from a
// verified inspection. Target contains public typed settings only.
type NativeConfigurationPreview struct {
	InspectionID string            `json:"inspection_id"`
	OperationID  string            `json:"operation_id"`
	Target       protocol.Resource `json:"target"`
}

func (s *Store) selectedConfigurationCommand(ctx context.Context, v NativeConfigurationPreview, allow func(protocol.Command) error) (protocol.Command, error) {
	j, err := s.Job(ctx, v.InspectionID)
	if err != nil {
		return protocol.Command{}, err
	}
	if allow != nil {
		c := j.Command
		c.Action = protocol.NativeConfigurationAction
		c.ConfigurationApplication = &protocol.NativeConfigurationApplication{Target: v.Target}
		if err = allow(c); err != nil {
			return protocol.Command{}, err
		}
	}
	if j.State != "verified" || j.Receipt == nil {
		return protocol.Command{}, diagnostic.Known("configuration.inspection", "validation", errors.New("select a verified native lifecycle inspection"))
	}
	if j.Command.Epoch != s.epoch || j.Command.WriterGeneration != s.writerGeneration {
		return protocol.Command{}, diagnostic.Known("configuration.selection.writer", "conflict", ErrConflict)
	}
	c, err := protocol.ConfigurationActionFromInspection(j.Command, *j.Receipt, v.OperationID, v.Target)
	if err != nil {
		return c, diagnostic.Known("configuration.selection", "validation", err)
	}
	return c, nil
}
func (s *Store) PreviewNativeConfiguration(ctx context.Context, v NativeConfigurationPreview, actor string) (protocol.Command, error) {
	c, err := s.selectedConfigurationCommand(ctx, v, nil)
	if err != nil {
		return c, err
	}
	return s.PreviewOperation(ctx, c, actor)
}

// CheckNativeConfigurationInspection checks the same retained authority and
// managed intent as preview, without requiring a valid proposed target. It is
// read-only and does not replace authorization or the eventual preview.
func (s *Store) CheckNativeConfigurationInspection(ctx context.Context, id, actor string) (Job, error) {
	j, err := s.Job(ctx, id)
	if err != nil {
		return Job{}, err
	}
	if !NativeConfigurationAvailable(j) || (j.Receipt.NativeLifecycle != protocol.InstanceActive &&
		j.Receipt.NativeLifecycle != protocol.InstanceStopped && j.Receipt.NativeLifecycle != protocol.InstanceDrifted) {
		return Job{}, diagnostic.Known("configuration.inspection", "validation", errors.New("select a verified native lifecycle inspection"))
	}
	c, err := protocol.InstanceActionFromInspection(j.Command, *j.Receipt, "configuration-draft-check", "start")
	if err != nil {
		return Job{}, diagnostic.Known("configuration.inspection", "validation", err)
	}
	if _, err = s.PreviewOperation(ctx, c, actor); err != nil {
		return Job{}, err
	}
	return j, nil
}
func (h *HumanAccess) PreviewSelectedConfiguration(ctx context.Context, session HumanAccessSession, v NativeConfigurationPreview) (int, accessResult) {
	id := diagnostic.NewRequestID()
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return accessResultError(id, err, false)
	}
	if !p.hasOperation("operation_preview") {
		return accessResultError(id, accessDenied(), false)
	}
	c, err := h.store.selectedConfigurationCommand(ctx, v, func(c protocol.Command) error { return p.command("operation_preview", c, true) })
	if err != nil {
		return accessResultError(id, p.recordError("operation_preview", err), false)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return accessResultError(id, err, false)
	}
	return h.Invoke(ctx, session, "operation_preview", raw)
}
