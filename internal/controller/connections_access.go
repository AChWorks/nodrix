package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func (p accessPrincipal) connectionAuthorizer(op string) connectionAuthorize {
	return func(pairs []accessPair) error { return p.requirePairs(op, "", pairs) }
}

func (p accessPrincipal) connectionListEvidenceAllowed(sel InspectSelection) bool {
	return p.allows("resources", sel.Node, sel.Resource, "") && p.allows("diagnosis", sel.Node, sel.Resource, "")
}

func (p accessPrincipal) connectionListHistoryAllowed(sel InspectSelection) bool {
	return p.allows("history", sel.Node, sel.Resource, "")
}

func (s *Store) registerAccessConnections(reg accessRegistry) error {
	return errors.Join(
		addAccess(reg, "connections", "Browse fully scoped retained logical and reviewed connections.", "all selected participants", false, func(ctx context.Context, p accessPrincipal, v accessBrowse) (BrowsePage[ConnectionSummary], error) {
			q, err := p.browse("connections", v.browse(), false)
			if err != nil {
				return BrowsePage[ConnectionSummary]{}, err
			}
			var allowStatus func(context.Context, pgx.Tx, string) error
			if p.hasOperation("creation_status") {
				allowStatus = func(ctx context.Context, tx pgx.Tx, id string) error {
					plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
					if err != nil {
						return err
					}
					return p.authorizeCreationStatus(plans, history)
				}
			}
			return s.listConnections(ctx, q, p.connectionAuthorizer("connections"), p.connectionAuthorizer("connection_detail"), allowStatus, p.connectionListEvidenceAllowed, p.connectionListHistoryAllowed)
		}),
		addAccess(reg, "connection_detail", "Read exact scoped association and native member evidence.", "all selected participants", false, func(ctx context.Context, p accessPrincipal, v ConnectionSelection) (ConnectionDetail, error) {
			r, _, err := s.readConnectionDetail(ctx, v, p.connectionAuthorizer("connection_detail"), func(c protocol.Command) bool { return p.command("job", c, false) == nil }, "")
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

// ConnectionSelectableMembers projects exact retained references for selection. Save/preview rechecks exact
// current ownership, selection and fence; neither UI grants authority.
func ConnectionSelectableMembers(page BrowsePage[ResourceInventory]) []InspectSelection {
	var out []InspectSelection
	for _, row := range page.Items {
		snapshot, source := row.CentralDesired, "central"
		if snapshot != nil && snapshot.Fence != row.Fence {
			snapshot = nil
		}
		if row.ReturnedState != nil && row.ReturnedState.Fence == row.Fence && snapshot == nil {
			snapshot, source = row.ReturnedState, "returned"
		}
		if snapshot == nil || !snapshot.Present {
			continue
		}
		out = append(out, InspectSelection{Node: row.Node, Resource: row.Resource, Source: source, OperationID: snapshot.OperationID, Fence: row.Fence, Epoch: page.Epoch, WriterGeneration: page.WriterGeneration})
	}
	return out
}

// ConnectionReuseSelections is a task-specific read, not a grant to browse
// inventory or detail. The ordinary pair compiler creates Ensure stages;
// its dependency scope accepts either an actionless or Ensure grant.
// A logical association instead uses the existing actionless save scope.
// Return only the retained reference necessary for the selected operation.
func (h *HumanAccess) ConnectionReuseSelections(ctx context.Context, session HumanAccessSession, q BrowseQuery, forTransfer bool) (BrowsePage[InspectSelection], error) {
	if !protocol.ValidID(q.Node) {
		return BrowsePage[InspectSelection]{Items: []InspectSelection{}}, accessInvalid()
	}
	op, actions := "connection_save", []string{""}
	if forTransfer {
		op, actions = "creation_pair_preview", []string{"", "ensure"}
	}
	return h.connectionSelections(ctx, session, q, op, actions)
}

// The advanced correction chooser projects only exact retained references
// within the existing correction-preview grant, not general inventory.
func (h *HumanAccess) ConnectionCorrectionSelections(ctx context.Context, session HumanAccessSession, q BrowseQuery) (BrowsePage[InspectSelection], error) {
	return h.connectionSelections(ctx, session, q, "creation_correction_preview", []string{"", "ensure"})
}

func (h *HumanAccess) connectionSelections(ctx context.Context, session HumanAccessSession, q BrowseQuery, op string, actions []string) (BrowsePage[InspectSelection], error) {
	out := BrowsePage[InspectSelection]{Items: []InspectSelection{}}
	p, err := h.store.humanSessionPrincipal(ctx, session)
	if err != nil {
		return out, err
	}
	q, err = p.browseActions(op, q, false, "connection-reuse:"+op, actions...)
	if errors.Is(err, ErrDenied) && q.Cursor == "" {
		// There is no eligible selection on this node. Do not query or
		// expose inventory, and do not imply that the node is empty.
		return out, nil
	}
	if err != nil {
		return out, err
	}
	page, err := h.store.ListResources(ctx, q)
	if err != nil {
		return out, err
	}
	out.Epoch, out.WriterGeneration, out.AsOf, out.NextCursor = page.Epoch, page.WriterGeneration, page.AsOf, page.NextCursor
	out.Items = append(out.Items, ConnectionSelectableMembers(page)...)
	return out, nil
}
