package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// These helpers use the same ordinary job identity and current resource
// selection as single-endpoint operations. The caller explicitly chooses
// dependencies; no topology, extra probe, mandatory underlay or native
// provider assumptions are added to general management admission.
func exactRetainedJob(ctx context.Context, reader rowReader, c protocol.Command) (bool, error) {
	var existing string
	err := reader.QueryRow(ctx, "SELECT fingerprint FROM jobs WHERE id=$1", c.ID).Scan(&existing)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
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
