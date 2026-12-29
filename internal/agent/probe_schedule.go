package agent

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Optional reachability collection uses one scheduler for locally declared
// and durably managed definitions. A schedule is not an arbitrary command.
// Parallelism is a scheduling choice (default one), not a probe/fleet cap.
type ProbeSchedule = protocol.ProbeDefinition
type ReachabilitySelection struct {
	PingBinary  string          `json:"ping_binary,omitempty"`
	Parallelism int             `json:"parallelism,omitempty"`
	Probes      []ProbeSchedule `json:"probes"`
	DeclaredIDs []string        `json:"-"`
	identities  map[string]probeRunIdentity
}

func (r *ReachabilitySelection) ValidateSettings() error {
	if r == nil {
		return nil
	}
	if r.Parallelism < 0 {
		return errors.New("reachability.parallelism must be nonnegative")
	}
	if r.PingBinary != "" && !filepath.IsAbs(r.PingBinary) {
		return errors.New("reachability.ping_binary must be absolute")
	}
	return nil
}

func (r *ReachabilitySelection) Validate() error {
	if err := r.ValidateSettings(); err != nil || r == nil {
		return err
	}
	ids := map[string]bool{}
	for i, p := range r.Probes {
		scope := fmt.Sprintf("reachability.probes[%d]", i)
		if protocol.ValidID(p.Spec.ID) {
			scope += " (" + p.Spec.ID + ")"
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("%s.%w", scope, err)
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
	out.DeclaredIDs = slices.Clone(r.DeclaredIDs)
	if r.identities != nil {
		out.identities = make(map[string]probeRunIdentity, len(r.identities))
		for key, v := range r.identities {
			out.identities[key] = v
		}
	}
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

type probeRunIdentity struct {
	revision string
	origin   string
}

type scheduledProbe struct {
	spec     evidence.NativeProbeSpec
	interval time.Duration
	digest   string
	identity probeRunIdentity
	next     time.Time
	ctx      context.Context
	cancel   context.CancelFunc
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
	desired     map[string]*scheduledProbe
	results     chan probeAcquisition
	parallelism int
	ping        string
	observe     func(context.Context, string, string, evidence.NativeProbeSpec, string) evidence.ProbeEvidence
}

func newProbeScheduler(r *ReachabilitySelection) *probeScheduler {
	if r == nil {
		return nil
	}
	s := &probeScheduler{active: make(map[string]*scheduledProbe), results: make(chan probeAcquisition, 1), observe: captureProbe}
	s.replace(r)
	return s
}

// Replace only changed definitions. Cadence of unchanged idle entries
// survives an unrelated edit. The old acquisition keeps its slot until
// its real result arrives; a paused, changed or retired definition is
// cancelled without inventing a result or starting an overlapping attempt.
func (s *probeScheduler) replace(r *ReachabilitySelection) {
	next := make(map[string]*scheduledProbe)
	previousIdle := make(map[string]*scheduledProbe, len(s.idle))
	for _, p := range s.idle {
		previousIdle[p.spec.Resource()] = p
	}
	oldPing := s.ping
	s.ping = ""
	s.parallelism = 1
	if r != nil {
		s.ping = r.PingBinary
		s.parallelism = max(r.Parallelism, 1)
		for _, def := range r.Probes {
			if def.Paused {
				continue
			}
			key := def.Spec.Resource()
			id := r.identities[key]
			p := &scheduledProbe{spec: def.Spec.Clone(), digest: def.Digest(), identity: id}
			p.interval, _ = time.ParseDuration(def.Interval)
			if old := previousIdle[key]; old != nil && old.digest == p.digest && old.identity == p.identity && oldPing == s.ping {
				p.next = old.next
			}
			next[key] = p
		}
	}
	for key, active := range s.active {
		p := next[key]
		if p == nil || p.digest != active.digest || p.identity != active.identity || oldPing != s.ping {
			active.cancel()
		}
	}
	s.desired = next
	s.idle = nil
	for key, p := range next {
		if s.active[key] == nil {
			s.idle = append(s.idle, p)
		}
	}
	heap.Init(&s.idle)
}

func (c *TelemetryCollector) refreshProbes(ctx context.Context) {
	if c.j.probeControl.Load() == nil {
		return
	}
	version := c.j.probeChange.Load()
	if c.probeRefreshOK && version == c.probeVersion {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	r, err := c.j.effectiveProbeSelection(readCtx)
	if err != nil {
		if !c.probeRefreshFailed && ctx.Err() == nil {
			slog.WarnContext(ctx, "probe configuration refresh unavailable; awaiting verified definitions", "node", c.j.node, "stage", "probe_configuration.refresh")
		}
		c.probeRefreshOK = false
		c.probeRefreshFailed = true
		return
	}
	// A concurrent configuration commit invalidates the snapshot before
	// admission. Retry without launching an outdated scheduled definition.
	if c.j.probeChange.Load() != version {
		c.probeRefreshOK = false
		return
	}
	if c.probes == nil {
		c.probes = newProbeScheduler(r)
	} else {
		c.probes.replace(r)
	}
	c.probeVersion, c.probeRefreshOK, c.probeRefreshFailed = version, true, false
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
	if c.j.probeControl.Load() != nil {
		unlock, ok := c.j.tryReadResource(key)
		if !ok {
			return
		}
		defer unlock()
		if !c.probeRefreshOK || c.probeVersion != c.j.probeChange.Load() {
			return
		}
	}
	p := heap.Pop(&s.idle).(*scheduledProbe)
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	p.ctx, p.cancel = readCtx, cancel
	s.active[key] = p
	anchor, order := c.sourceAnchor(), c.nextRuntimeOrder()
	observe, node, epoch, spec, ping, results := s.observe, c.j.node, c.j.epoch, p.spec, s.ping, s.results
	notify := c.notifications()
	go func() {
		defer cancel()
		v := observe(readCtx, node, epoch, spec, ping)
		v.SourceAnchor, v.RuntimeOrder = anchor, order
		v.ConfigurationRevision, v.ConfigurationOrigin = p.identity.revision, p.identity.origin
		select {
		case results <- probeAcquisition{key, v}:
			notify.signal()
		case <-ctx.Done():
		}
	}()
}
func (s *probeScheduler) complete(v probeAcquisition) {
	p := s.active[v.key]
	delete(s.active, v.key)
	if p == nil {
		return
	}
	p.ctx, p.cancel = nil, nil
	if next := s.desired[v.key]; next != nil {
		if next.digest == p.digest && next.identity == p.identity {
			next.next = time.Now().Add(next.interval)
		}
		heap.Push(&s.idle, next)
	}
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
