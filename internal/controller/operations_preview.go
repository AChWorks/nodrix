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
	if (c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil) && c.Epoch != "" && (c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration) {
		return c, diagnostic.Known("lifecycle.selection.writer", "conflict", ErrConflict)
	}
	if c.Version > protocol.Version && c.WireVersion() != c.Version {
		return c, diagnostic.Known("preview.codec", "validation", errors.New("incomplete versioned resource command"))
	}
	c.Actor, c.Epoch, c.WriterGeneration, c.Version = actor, s.epoch, s.writerGeneration, c.WireVersion()
	if err := c.Validate(); err != nil {
		return c, diagnostic.Known("preview.validate", "validation", err)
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
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return c, err
	}
	defer tx.Rollback(ctx)
	var enrolled, revoked bool
	var writer string
	err = tx.QueryRow(ctx, "SELECT enrolled AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2),revoked,writer_generation FROM nodes WHERE id=$1", c.Node, s.writerGeneration).Scan(&enrolled, &revoked, &writer)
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
	if local && !c.ReadOnlyOperation() {
		return c, diagnostic.Known("preview.authority", "conflict", ErrConflict)
	}
	// An exact native migration, repair or coordinated route selection
	// belongs to the selected authority incarnation. Unlike an ordinary
	// preview, it cannot be silently rebound to a newly observed fence.
	if (c.Action == "repair" || c.Action == protocol.EngineMigrateAction || c.IsRouteTransition() || c.InstanceLifecycle != nil || c.CertificateApplication != nil || c.CertificateRecovery != nil) && selectedFence != c.Fence {
		return c, diagnostic.Known("operation.preview.fence_changed", "conflict", ErrConflict)
	}
	if c.IsInstanceLifecycleMutation() || c.Action == protocol.CertificateApplyAction {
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

// SubmitPreparedStage is the internal admission primitive for a reviewed
// multi-endpoint creation stage. Every child must retain its exact selected
// writer, actor, resource and fence. A conflict in any child rolls back the
// entire new admission, including schema activation and authority rows.
// Optional dependencies are explicitly selected current retained resources,
// not automatic discovery, a liveness probe or a requirement to manage an
// existing physical/external connection. Previously admitted exact jobs
// retain their receipts; this is not a cross-node native transaction or a
// new public operation type. Callers
// retain the ordered selection and reconcile each ordinary job separately.
func (s *Store) SubmitPreparedStage(ctx context.Context, commands []protocol.Command, dependencies []InspectSelection, actor string) error {
	if len(commands) == 0 {
		return diagnostic.Known("submit.empty_selection", "validation", errors.New("select prepared operations"))
	}
	prepared := make([]protocol.Command, 0, len(commands))
	for _, c := range commands {
		if c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration || c.Actor != actor || c.Version != c.WireVersion() {
			return diagnostic.Known("submit.preview_changed", "conflict", ErrConflict)
		}
		v, err := s.prepareEnqueue(c, actor)
		if err != nil {
			return err
		}
		prepared = append(prepared, v)
	}
	return s.enqueueCommands(ctx, prepared, dependencies)
}

// ReadPreparedStage observes the exact selected children from one
// repeatable-read snapshot, in the caller's order. No second operation
// journal, aggregate success claim or implied peer/data-plane readiness.
// Missing history is not evidence that a native effect did not occur.
func (s *Store) ReadPreparedStage(ctx context.Context, commands []protocol.Command) ([]Job, error) {
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	out := make([]Job, 0, len(commands))
	for _, c := range commands {
		if err := c.Validate(); err != nil {
			return nil, diagnostic.Known("submit.read_selection", "validation", err)
		}
		j, err := readJob(ctx, tx, c.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			out = append(out, Job{Command: c, State: "not_retained"})
			continue
		}
		if err != nil {
			return nil, err
		}
		if j.Command.Fingerprint() != c.Fingerprint() {
			return nil, diagnostic.Known("submit.read_selection", "conflict", ErrConflict)
		}
		terminal := j.State == "verified" || j.State == "rejected" || j.State == "uncertain"
		if terminal != (j.Receipt != nil) || j.Receipt != nil && (j.Receipt.State != j.State || j.Receipt.ValidateFor(c, "remote") != nil) {
			return nil, diagnostic.Known("submit.read_receipt", "integrity", errors.New("retained operation receipt differs from exact selected job"))
		}
		out = append(out, j)
	}
	return out, nil
}
