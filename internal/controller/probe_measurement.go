package controller

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The existing job row is the durable cancellation intent. It never
// fabricates a terminal result for a disconnected or already finished
// Agent. An admitted actual result can win the race with cancellation.
func (s *Store) CancelMeasurement(ctx context.Context, id string) (Job, error) {
	if !protocol.ValidID(id) {
		return Job{}, diagnostic.Known("measurement.cancel", "validation", errors.New("valid measurement operation ID required"))
	}
	j, err := s.Job(ctx, id)
	if err != nil {
		return Job{}, err
	}
	if j.Command.Action != "measure" || j.Command.WriterGeneration != s.writerGeneration || j.Command.Epoch != s.epoch {
		return Job{}, diagnostic.Known("measurement.cancel", "conflict", ErrConflict)
	}
	if _, err = s.execHumanMutation(ctx, `UPDATE jobs SET cancel_requested=true WHERE id=$1 AND state IN ('queued','dispatched') AND fingerprint=$2
 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$3)`, id, j.Command.Fingerprint(), s.writerGeneration); err != nil {
		return Job{}, diagnostic.Wrap("measurement.cancel", err)
	}
	return s.Job(ctx, id)
}
