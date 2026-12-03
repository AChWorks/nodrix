package agent

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Optional native reachability collection. These are local operator-owned
// measurement definitions, not arbitrary remotely executable targets.
// Parallelism is a scheduling choice (default one), not a probe/fleet cap.
type ProbeSchedule struct {
	Spec     evidence.NativeProbeSpec `json:"spec"`
	Interval string                   `json:"interval"`
}
type ReachabilitySelection struct {
	PingBinary  string          `json:"ping_binary,omitempty"`
	Parallelism int             `json:"parallelism,omitempty"`
	Probes      []ProbeSchedule `json:"probes"`
}

func (r *ReachabilitySelection) Validate() error {
	if r == nil {
		return nil
	}
	if r.Parallelism < 0 {
		return errors.New("reachability.parallelism must be nonnegative")
	}
	if r.PingBinary != "" && !filepath.IsAbs(r.PingBinary) {
		return errors.New("reachability.ping_binary must be absolute")
	}
	ids := map[string]bool{}
	for i, p := range r.Probes {
		scope := fmt.Sprintf("reachability.probes[%d]", i)
		if protocol.ValidID(p.Spec.ID) {
			scope += " (" + p.Spec.ID + ")"
		}
		interval, err := time.ParseDuration(p.Interval)
		if err != nil || interval <= 0 {
			return fmt.Errorf("%s.interval: positive duration required", scope)
		}
		if err := p.Spec.Validate(); err != nil {
			return fmt.Errorf("%s.spec: %w", scope, err)
		}
		if ids[p.Spec.ID] {
			return fmt.Errorf("%s.spec.id: duplicate probe identity", scope)
		}
		ids[p.Spec.ID] = true
	}
	return nil
}
func (r *ReachabilitySelection) clone() *ReachabilitySelection {
	if r == nil {
		return nil
	}
	out := *r
	out.Probes = slices.Clone(r.Probes)
	for i := range out.Probes {
		out.Probes[i].Spec = out.Probes[i].Spec.Clone()
	}
	return &out
}
func (r *ReachabilitySelection) find(id string) (evidence.NativeProbeSpec, bool) {
	if r != nil {
		for _, p := range r.Probes {
			if p.Spec.ID == id {
				return p.Spec.Clone(), true
			}
		}
	}
	return evidence.NativeProbeSpec{}, false
}

type scheduledProbe struct {
	spec     evidence.NativeProbeSpec
	interval time.Duration
	next     time.Time
	ctx      context.Context
}
type probeHeap []*scheduledProbe

func (h probeHeap) Len() int { return len(h) }
func (h probeHeap) Less(i, j int) bool {
	if h[i].next.Equal(h[j].next) {
		return h[i].spec.ID < h[j].spec.ID
	}
	return h[i].next.Before(h[j].next)
}
func (h probeHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *probeHeap) Push(v any)   { *h = append(*h, v.(*scheduledProbe)) }
func (h *probeHeap) Pop() any {
	a := *h
	n := len(a) - 1
	v := a[n]
	a[n] = nil
	*h = a[:n]
	return v
}

type probeAcquisition struct {
	key    string
	sample evidence.ProbeEvidence
}
type probeScheduler struct {
	idle        probeHeap
	active      map[string]*scheduledProbe
	results     chan probeAcquisition
	parallelism int
	ping        string
	observe     func(context.Context, string, string, evidence.NativeProbeSpec, string) evidence.ProbeEvidence
}

func newProbeScheduler(r *ReachabilitySelection) *probeScheduler {
	if r == nil || len(r.Probes) == 0 {
		return nil
	}
	n := min(max(r.Parallelism, 1), len(r.Probes))
	s := &probeScheduler{idle: make(probeHeap, 0, len(r.Probes)), active: make(map[string]*scheduledProbe, n), results: make(chan probeAcquisition, n), parallelism: n, ping: r.PingBinary, observe: captureProbe}
	for _, p := range r.Probes {
		interval, _ := time.ParseDuration(p.Interval)
		s.idle = append(s.idle, &scheduledProbe{spec: p.Spec.Clone(), interval: interval})
	}
	heap.Init(&s.idle)
	return s
}

// Oldest due first, with stable identity tie-break. Cursor wrap lets the
// managed traversal proceed even if a lower probe key is already due.
func (s *probeScheduler) due(after string, now time.Time) string {
	if s == nil || len(s.active) >= s.parallelism || len(s.idle) == 0 {
		return ""
	}
	p := s.idle[0]
	key := p.spec.Resource()
	if key > after && !now.Before(p.next) {
		return key
	}
	return ""
}
func (c *TelemetryCollector) startProbe(ctx context.Context, key string) {
	s := c.probes
	if ctx.Err() != nil || s == nil || s.due("", time.Now()) != key {
		return
	}
	p := heap.Pop(&s.idle).(*scheduledProbe)
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	p.ctx = readCtx
	s.active[key] = p
	anchor, order := c.sourceAnchor(), c.nextRuntimeOrder()
	observe, node, epoch, spec, ping, results := s.observe, c.j.node, c.j.epoch, p.spec, s.ping, s.results
	go func() {
		defer cancel()
		v := observe(readCtx, node, epoch, spec, ping)
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		results <- probeAcquisition{key, v}
	}()
}
func (s *probeScheduler) complete(v probeAcquisition) {
	p := s.active[v.key]
	delete(s.active, v.key)
	p.ctx = nil
	p.next = time.Now().Add(p.interval)
	heap.Push(&s.idle, p)
}
func (s *probeScheduler) pendingDeadlineKeys() []string {
	if s == nil || len(s.active) == 0 {
		return nil
	}
	var keys []string
	for k, p := range s.active {
		if p.ctx != nil && p.ctx.Err() != nil {
			if errors.Is(p.ctx.Err(), context.DeadlineExceeded) {
				keys = append(keys, k)
			}
			p.ctx = nil
		}
	}
	return keys
}
