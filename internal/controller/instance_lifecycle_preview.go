package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the exact verified inspection and ordinary prepared command. A
// connection association has no additional native execution authority.
type InstanceLifecyclePreview struct {
	InspectionID string `json:"inspection_id"`
	OperationID  string `json:"operation_id"`
	Action       string `json:"action"`
}

func (s *Store) PreviewInstanceLifecycle(ctx context.Context, v InstanceLifecyclePreview, actor string) (protocol.Command, error) {
	return s.previewInstanceLifecycle(ctx, v, actor, nil)
}
func (s *Store) previewInstanceLifecycle(ctx context.Context, v InstanceLifecyclePreview, actor string, allow func(protocol.Command) error) (protocol.Command, error) {
	if !protocol.ValidID(v.InspectionID) || !protocol.ValidID(v.OperationID) {
		return protocol.Command{}, diagnostic.Known("lifecycle.selection", "validation", errors.New("select exact inspection and operation identities"))
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return protocol.Command{}, err
	}
	defer tx.Rollback(ctx)
	job, err := readJob(ctx, tx, v.InspectionID)
	if err != nil {
		return protocol.Command{}, err
	}
	if allow != nil {
		selected := job.Command
		selected.Action = v.Action
		if err = allow(selected); err != nil {
			return protocol.Command{}, err
		}
	}
	if job.State != "verified" || job.Receipt == nil {
		return protocol.Command{}, diagnostic.Known("lifecycle.inspection", "validation", errors.New("select a verified lifecycle inspection"))
	}
	c, err := protocol.InstanceActionFromInspection(job.Command, *job.Receipt, v.OperationID, v.Action)
	if err != nil {
		return c, diagnostic.Known("lifecycle.selection", "validation", err)
	}
	if allow != nil {
		if err = allow(c); err != nil {
			return protocol.Command{}, err
		}
	}
	c, err = s.normalizeOperationPreview(c, actor)
	if err != nil {
		return c, err
	}
	c, err = s.previewOperationFrom(ctx, tx, c)
	if err != nil {
		return c, err
	}
	return c, diagnostic.Wrap("lifecycle.preview.commit", tx.Commit(ctx))
}
