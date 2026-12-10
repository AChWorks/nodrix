package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// PreviewOperation is a read-only preparation against the current writer and
// authority. It is not a reservation or a native network preflight.
func (s *Store) PreviewOperation(ctx context.Context, c protocol.Command, actor string) (protocol.Command, error) {
	c, err := s.normalizeOperationPreview(c, actor)
	if err != nil {
		return c, err
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return c, err
	}
	defer tx.Rollback(ctx)
	return s.previewOperationFrom(ctx, tx, c)
}

func (s *Store) normalizeOperationPreview(c protocol.Command, actor string) (protocol.Command, error) {
	return s.normalizeOperationPreviewMode(c, actor, false)
}

// The same exact native selection must survive both preview and direct
// submission. Ordinary unselected commands still obtain current authority
// through their existing preparation path.
func exactNativeSelection(c protocol.Command) bool {
	return c.InstanceLifecycle != nil || c.IsSnapshotApplication() || c.SnapshotRecovery() != nil || c.STLTuning != nil
}

func needsCurrentManagedIntent(c protocol.Command) bool {
	return c.IsInstanceLifecycleMutation() || c.IsSnapshotApplication() || c.Action == protocol.STLTuneAction
}

func (s *Store) normalizeOperationPreviewMode(c protocol.Command, actor string, review bool) (protocol.Command, error) {
	if c.CreationCleanup != nil {
		return c, diagnostic.Known("creation.cleanup.internal", "validation", errors.New("select ordinary removal; automatic cleanup is derived from retained creation history"))
	}
	if exactNativeSelection(c) && c.Epoch != "" && (c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration) {
		return c, diagnostic.Known("lifecycle.selection.writer", "conflict", ErrConflict)
	}
	if c.Version > protocol.Version && c.WireVersion() != c.Version {
		return c, diagnostic.Known("preview.codec", "validation", errors.New("incomplete versioned resource command"))
	}
	c.Actor, c.Epoch, c.WriterGeneration, c.Version = actor, s.epoch, s.writerGeneration, c.WireVersion()
	var validation error
	if review {
		validation = c.ValidateReviewedPairing()
	} else {
		validation = c.Validate()
	}
	if validation != nil {
		return c, diagnostic.Known("preview.validate", "validation", validation)
	}
	if c.IsPathWorkload() {
		return c, diagnostic.Known("preview.path_workload", "validation", errors.New("preview the complete coordinated path run"))
	}
	if c.RouteTransition != nil && c.RouteTransition.PlanID != "" {
		return c, diagnostic.Known("route.plan.preview", "validation", errors.New("prepare the complete selected route transition plan"))
	}
	if c.Action == "takeover" || c.Action == "release" {
		return c, diagnostic.Known("preview.action", "validation", errors.New("local authority operation requires local peer"))
	}
	return c, nil
}

// A normalized, validated command can be checked inside an existing
// read-only snapshot without opening a second transaction.
func (s *Store) previewOperationFrom(ctx context.Context, tx pgx.Tx, c protocol.Command) (protocol.Command, error) {
	var enrolled, revoked bool
	var writer string
	err := tx.QueryRow(ctx, "SELECT enrolled AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2),revoked,writer_generation FROM nodes WHERE id=$1", c.Node, s.writerGeneration).Scan(&enrolled, &revoked, &writer)
	if err != nil {
		return c, diagnostic.Wrap("preview.node", err)
	}
	if !enrolled || revoked || writer != s.writerGeneration {
		return c, diagnostic.Known("preview.node", "conflict", ErrConflict)
	}
	var local bool
	selectedFence := c.Fence
	c.Fence = 0
	err = tx.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2", c.Node, c.Resource.Key()).Scan(&c.Fence, &local)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, diagnostic.Wrap("preview.authority", err)
	}
	for _, use := range commandCleanupUses(c) {
		if err = checkCreationCleanupInFlight(ctx, tx, use.Node, use.Resource); err != nil {
			return c, err
		}
	}
	if local && !c.ReadOnlyOperation() {
		return c, diagnostic.Known("preview.authority", "conflict", ErrConflict)
	}
	// An exact native migration, repair or coordinated route selection
	// belongs to the selected authority incarnation. Unlike an ordinary
	// preview, it cannot be silently rebound to a newly observed fence.
	if (c.Action == "repair" || c.Action == protocol.EngineMigrateAction || c.IsRouteTransition() || exactNativeSelection(c)) && selectedFence != c.Fence {
		return c, diagnostic.Known("operation.preview.fence_changed", "conflict", ErrConflict)
	}
	if needsCurrentManagedIntent(c) {
		if err = checkCurrentResourceIntent(ctx, tx, c.Node, c.Resource, c.Fence, true); err != nil {
			return c, err
		}
	}
	if c.Action == "repair" || c.IsRouteTransition() {
		if c.IsRouteTransition() {
			err = checkRouteTransitionIntent(ctx, tx, c)
		} else {
			err = checkRepairIntent(ctx, tx, c)
		}
		if err != nil {
			return c, err
		}
	}
	return c, nil
}

// SubmitPrepared uses the same queue/fence/fingerprint checks as Enqueue,
// while preserving the writer/epoch explicitly selected during preparation.
func (s *Store) SubmitPrepared(ctx context.Context, c protocol.Command, actor string) error {
	return s.SubmitPreparedStage(ctx, []protocol.Command{c}, nil, actor)
}
