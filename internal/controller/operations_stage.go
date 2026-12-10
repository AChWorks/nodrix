package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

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
	prepared, err := s.prepareStageCommands(commands, actor)
	if err != nil {
		return err
	}
	return s.enqueueCommands(ctx, prepared, dependencies)
}

func (s *Store) prepareStageCommands(commands []protocol.Command, actor string) ([]protocol.Command, error) {
	return s.prepareStageCommandsMode(commands, actor, false)
}

func (s *Store) prepareStageCommandsMode(commands []protocol.Command, actor string, review bool) ([]protocol.Command, error) {
	if len(commands) == 0 {
		return nil, diagnostic.Known("submit.empty_selection", "validation", errors.New("select prepared operations"))
	}
	prepared := make([]protocol.Command, 0, len(commands))
	for _, c := range commands {
		if c.CreationCleanup != nil {
			return nil, diagnostic.Known("creation.cleanup.internal", "validation", errors.New("select ordinary removal; automatic cleanup is derived from retained creation history"))
		}
		if c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration || c.Actor != actor || c.Version != c.WireVersion() {
			return nil, diagnostic.Known("submit.preview_changed", "conflict", ErrConflict)
		}
		if review && c.QuickPairing != nil && c.QuickPairing.IsReference() {
			if err := c.ValidateReviewedPairing(); err != nil {
				return nil, diagnostic.Known("submit.review_reference", "validation", err)
			}
			prepared = append(prepared, c)
			continue
		}
		v, err := s.prepareEnqueue(c, actor)
		if err != nil {
			return nil, err
		}
		prepared = append(prepared, v)
	}
	return prepared, nil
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
		if err = validatePreparedStageJob(j); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, nil
}

func validatePreparedStageJob(j Job) error {
	terminal := j.State == "verified" || j.State == "rejected" || j.State == "uncertain"
	if (!terminal && j.State != "queued" && j.State != "dispatched") ||
		terminal != (j.Receipt != nil) || j.Receipt != nil && (j.Receipt.State != j.State || j.Receipt.ValidateFor(j.Command, "remote") != nil) {
		return diagnostic.Known("submit.read_receipt", "integrity", errors.New("retained operation receipt differs from exact selected job"))
	}
	return nil
}

// These helpers use the same ordinary job identity and current resource
// selection as single-endpoint operations. The caller explicitly chooses
// dependencies; no topology, extra probe, mandatory underlay or native
// provider assumptions are added to general management admission.
func exactRetainedJob(ctx context.Context, reader rowReader, c protocol.Command) (bool, error) {
	var existing string
	err := reader.QueryRow(ctx, "SELECT fingerprint FROM jobs WHERE id=$1", c.ID).Scan(&existing)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, checkMissingCreationJob(ctx, reader, c.ID)
	}
	if err != nil {
		return false, diagnostic.Wrap("enqueue.read_existing_job", err)
	}
	if existing != c.Fingerprint() {
		return false, diagnostic.Known("enqueue.existing_fingerprint", "conflict", ErrConflict)
	}
	return true, nil
}

func exactStageReplay(ctx context.Context, reader rowReader, commands []protocol.Command) (bool, error) {
	for _, c := range commands {
		found, err := exactRetainedJob(ctx, reader, c)
		if err != nil || !found {
			return false, err
		}
	}
	return true, nil
}

func (s *Store) validateStageDependency(sel InspectSelection) error {
	if !protocol.ValidID(sel.Node) || !protocol.ValidID(sel.OperationID) || sel.Fence < 0 ||
		(sel.Source != "central" && sel.Source != "returned") {
		return diagnostic.Known("stage.dependency.selection", "validation", errors.New("select an exact retained resource dependency"))
	}
	if sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
		return diagnostic.Known("stage.dependency.writer", "conflict", ErrConflict)
	}
	return nil
}

func checkStageDependency(ctx context.Context, reader rowReader, sel InspectSelection) error {
	if err := checkCreationCleanupInFlight(ctx, reader, sel.Node, sel.Resource); err != nil {
		return err
	}
	r, err := readCurrentResourceRecord(ctx, reader, sel.Node, sel.Resource, sel.Fence)
	if errors.Is(err, pgx.ErrNoRows) || err == nil &&
		(r.source != sel.Source || r.operation != sel.OperationID || r.present == nil || !*r.present) {
		return diagnostic.Known("stage.dependency.changed", "conflict", ErrConflict)
	}
	if err != nil {
		return diagnostic.Wrap("stage.dependency.read", err)
	}
	// Checking a selected record grants no mutation authority. A local
	// takeover does not itself publish returned configuration. The Agent
	// still owns actual claims and effects.
	_, err = r.resource(sel.Resource)
	return err
}
