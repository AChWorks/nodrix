package agent

import (
	"context"
	"log/slog"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type activeMeasurement struct {
	fingerprint         string
	cancel              context.CancelFunc
	runID, readyProcess string
	deadline            time.Time
}

// Explicit jobs are admitted through the existing authenticated poll, not
// another remote command channel. Their bounded native I/O never occupies
// an ordinary management worker or delays the next poll.
func (s *Syncer) dispatchMeasurement(ctx context.Context, c protocol.Command, canceled, compatible bool) {
	s.measureMu.Lock()
	if prior, ok := s.measurements[c.ID]; ok {
		if prior.fingerprint == c.Fingerprint() && canceled {
			prior.cancel()
		}
		s.measureMu.Unlock()
		return
	}
	// Honor cancellation of an exact already admitted attempt above,
	// but preserve an unsupported pending command without admission,
	// execution, or a fabricated terminal acknowledgement.
	if !compatible {
		s.measureMu.Unlock()
		return
	}
	if !canceled && !s.measurementSlotAvailable("") {
		s.measureMu.Unlock()
		return // remains a durable dispatched job; next poll may admit it
	}
	if s.measurements == nil {
		s.measurements = map[string]activeMeasurement{}
	}
	op, cancel := context.WithTimeout(ctx, s.c.EffectTimeout)
	s.measurements[c.ID] = activeMeasurement{fingerprint: c.Fingerprint(), cancel: cancel}
	s.measureWG.Add(1)
	s.measureMu.Unlock()
	go func() {
		defer s.measureWG.Done()
		defer cancel()
		defer func() { s.measureMu.Lock(); delete(s.measurements, c.ID); s.measureMu.Unlock() }()
		r, err := s.j.executeMeasurement(op, c, "remote", nil, canceled)
		if err != nil {
			slog.Error("remote measurement journal failure", "operation", c.ID, "resource", c.Resource.Key(), "error", err.Error())
			return
		}
		slog.Info("explicit measurement receipt", "operation", r.ID, "resource", r.Resource, "state", r.State)
	}()
}

func (s *Syncer) stopMeasurements() {
	s.measureMu.Lock()
	for _, v := range s.measurements {
		v.cancel()
	}
	s.measureMu.Unlock()
	s.measureWG.Wait()
}
