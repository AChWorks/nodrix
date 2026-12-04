package agent

import (
	"context"
	"log/slog"
	"sort"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Reuse the configured measurement concurrency budget. A coordinated
// reciprocal run occupies one slot, not two mutually blocking roles.
func (s *Syncer) measurementSlotAvailable(run string) bool {
	slots := 0
	runs := map[string]bool{}
	for _, a := range s.measurements {
		if a.runID == "" {
			slots++
			continue
		}
		if a.runID == run && run != "" {
			return true
		}
		if !runs[a.runID] {
			runs[a.runID] = true
			slots++
		}
	}
	return slots < s.c.Parallelism
}
func (s *Syncer) pathReadiness() []protocol.PathReady {
	s.measureMu.Lock()
	defer s.measureMu.Unlock()
	var out []protocol.PathReady
	for id, a := range s.measurements {
		remaining := time.Until(a.deadline).Milliseconds()
		if a.readyProcess != "" && remaining > 0 {
			out = append(out, protocol.PathReady{OperationID: id, Fingerprint: a.fingerprint, Process: a.readyProcess, RemainingMS: remaining})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OperationID < out[j].OperationID })
	return out
}
func (s *Syncer) dispatchPath(ctx context.Context, c protocol.Command, d protocol.PathDispatch, pollStart time.Time, canceled, compatible bool) {
	if c.Validate() != nil || !c.IsPathWorkload() {
		return
	}
	s.measureMu.Lock()
	if prior, ok := s.measurements[c.ID]; ok {
		if prior.fingerprint == c.Fingerprint() && canceled {
			prior.cancel()
		}
		s.measureMu.Unlock()
		return
	}
	if !compatible {
		s.measureMu.Unlock()
		return
	}
	// The remaining controller window is anchored before the poll request
	// so transport latency cannot extend the local execution budget.
	if d.RemainingMS <= 0 || d.RemainingMS > int64(c.Path.WindowSeconds)*1000 {
		d.StartAllowed = false
		d.RemainingMS = 0
	}
	if canceled {
		d.StartAllowed = false
	}
	if !d.StartAllowed {
		d.ReceiverProcess = ""
	}
	if d.StartAllowed && !s.measurementSlotAvailable(c.Path.RunID) {
		s.measureMu.Unlock()
		return
	}
	deadline := pollStart.Add(time.Duration(d.RemainingMS) * time.Millisecond)
	op, cancel := context.WithDeadline(ctx, deadline)
	if s.measurements == nil {
		s.measurements = map[string]activeMeasurement{}
	}
	s.measurements[c.ID] = activeMeasurement{fingerprint: c.Fingerprint(), cancel: cancel, runID: c.Path.RunID, deadline: deadline}
	s.measureWG.Add(1)
	s.measureMu.Unlock()
	allowSTL := s.peerPathSTLNativeReport
	go func() {
		defer s.measureWG.Done()
		defer cancel()
		defer func() { s.measureMu.Lock(); delete(s.measurements, c.ID); s.measureMu.Unlock() }()
		ready := func(process string) {
			s.measureMu.Lock()
			defer s.measureMu.Unlock()
			a, ok := s.measurements[c.ID]
			if ok && a.fingerprint == c.Fingerprint() {
				a.readyProcess = process
				s.measurements[c.ID] = a
			}
		}
		r, err := s.j.executePath(op, c, s.c.PathRunner, d, ready, allowSTL)
		if err != nil {
			slog.Error("coordinated workload journal failure", "operation", c.ID, "run", c.Path.RunID, "error", err.Error())
			return
		}
		slog.Info("coordinated workload receipt", "operation", r.ID, "run", c.Path.RunID, "state", r.State)
	}()
}
