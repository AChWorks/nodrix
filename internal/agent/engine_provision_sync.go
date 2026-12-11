package agent

import (
	"context"
	"log/slog"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The native preparation hook already serializes provider setup. A single
// independent preparation lane avoids a second queue of waiting goroutines;
// pending jobs remain in the Controller's durable dispatch queue.
type activeEnginePreparation struct {
	commandID string
	locks     map[string]bool
	cancel    context.CancelFunc
}

func (p *activeEnginePreparation) blocks(c protocol.Command) bool {
	if p == nil || c.Validate() != nil {
		return false
	}
	if p.commandID == c.ID {
		return true
	}
	for key, exclusive := range commandLockRequests(c) {
		if otherExclusive, ok := p.locks[key]; ok && (exclusive || otherExclusive) {
			return true
		}
	}
	return false
}

func (s *Syncer) enginePreparationSnapshot() *activeEnginePreparation {
	s.preparationMu.Lock()
	defer s.preparationMu.Unlock()
	return s.preparation
}

func (s *Syncer) dispatchEnginePreparation(ctx context.Context, c protocol.Command) {
	s.preparationMu.Lock()
	defer s.preparationMu.Unlock()
	if s.preparation != nil || ctx.Err() != nil {
		return
	}
	// Acquisition belongs to the Agent lifetime, not the native Link
	// effect deadline. Shutdown cancels acquisition; admitted native
	// package transactions retain their own completion/recovery contract.
	op, cancel := context.WithCancel(ctx)
	p := &activeEnginePreparation{commandID: c.ID, locks: commandLockRequests(c), cancel: cancel}
	s.preparation = p
	s.preparationWG.Add(1)
	go func() {
		defer s.preparationWG.Done()
		defer cancel()
		defer func() {
			s.preparationMu.Lock()
			s.preparation = nil
			s.preparationMu.Unlock()
		}()
		slog.InfoContext(op, "managed provider preparation started", "operation", c.ID, "resource", c.Resource.Key())
		// Recheck the exact command against the existing journal authority.
		// This worker cannot commit any native resource ensure.
		r, err := s.j.executeWithPreparation(op, c, "remote", nil, false, false, false, false, prepareOnly)
		switch {
		case err != nil:
			if op.Err() == nil {
				slog.WarnContext(op, "managed provider preparation journal failure", "operation", c.ID, "resource", c.Resource.Key(), "error", err.Error())
			}
		case r.ID != "":
			slog.InfoContext(op, "managed provider preparation receipt", "operation", r.ID, "resource", r.Resource, "state", r.State, "detail", r.Detail)
		default:
			slog.InfoContext(op, "managed provider preparation completed; awaiting ordinary dispatch", "operation", c.ID, "resource", c.Resource.Key())
		}
	}()
}

func (s *Syncer) stopEnginePreparation() {
	s.preparationMu.Lock()
	if p := s.preparation; p != nil {
		p.cancel()
	}
	s.preparationMu.Unlock()
	s.preparationWG.Wait()
}
