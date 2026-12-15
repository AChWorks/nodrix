package agent

import (
	"sync"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// TelemetryStatus is an in-process snapshot, shared by the existing
// management, collection and delivery workers. No poll-time disk access,
// extra scheduler, or persistent state. Optional evidence must not gate
// management. The loaded settings are detached from their caller.
type TelemetryStatus struct {
	mu     sync.Mutex
	report protocol.TelemetryRuntimeReport
}

func NewTelemetryStatus(report protocol.TelemetryRuntimeReport) *TelemetryStatus {
	return &TelemetryStatus{report: report.Clone()}
}

func (s *TelemetryStatus) Snapshot() *protocol.TelemetryRuntimeReport {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	r := s.report.Clone()
	s.mu.Unlock()
	if r.Validate() != nil {
		return nil
	}
	return &r
}

func (s *TelemetryStatus) Collector(state string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.report.Collector = state
	s.mu.Unlock()
}

func (s *TelemetryStatus) Delivery(state string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.report.Delivery = state
	s.mu.Unlock()
}

func (s *TelemetryStatus) recordCollection(stats TelemetryStats, lost bool, err error) {
	if s == nil {
		return
	}
	state := ""
	switch {
	case err != nil:
		state = "failed"
	case lost:
		state = "budget_loss"
	case stats.Stream != "":
		state = "buffered"
	}
	if state == "" {
		return
	} // empty traversal or outstanding native read
	s.mu.Lock()
	s.report.LastCollection = state
	s.mu.Unlock()
}
