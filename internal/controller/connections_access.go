package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func (p accessPrincipal) connectionAuthorizer(op string) connectionAuthorize {
	return func(pairs []accessPair) error { return p.requirePairs(op, "", pairs) }
}

func (s *Store) registerAccessConnections(reg accessRegistry) error {
	return errors.Join(
		addAccess(reg, "connections", "Browse fully scoped retained logical and reviewed connections.", "all selected participants", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[ConnectionSummary], error) {
			q, err := p.browse("connections", v.browse(), false)
			if err != nil {
				return BrowsePage[ConnectionSummary]{}, err
			}
			return s.listConnections(ctx, q, p.connectionAuthorizer("connections"))
		}),
		addAccess(reg, "connection_detail", "Read exact scoped association and native member evidence.", "all selected participants", false, func(ctx context.Context, p accessPrincipal, v ConnectionSelection) (ConnectionDetail, error) {
			r, err := s.readConnectionDetail(ctx, v, p.connectionAuthorizer("connection_detail"))
			return r, p.recordError("connection_detail", err)
		}),
		addAccess(reg, "connection_save", "Save or retire exact logical association; no native effect.", "old and new selected participants", true, func(ctx context.Context, p accessPrincipal, v ConnectionChange) (ConnectionRecord, error) {
			r, err := s.saveConnection(ctx, v, p.actor(), p.connectionAuthorizer("connection_save"))
			return r, p.recordError("connection_save", err)
		}),
		addAccess(reg, "instance_lifecycle_preview", "Prepare exact lifecycle action from verified native inspection; use operation_submit to admit.", "selected resource, action and dependencies", false, func(ctx context.Context, p accessPrincipal, v InstanceLifecyclePreview) (protocol.Command, error) {
			r, err := s.previewInstanceLifecycle(ctx, v, p.actor(), func(c protocol.Command) error { return p.command("instance_lifecycle_preview", c, true) })
			return r, p.recordError("instance_lifecycle_preview", err)
		}),
	)
}
