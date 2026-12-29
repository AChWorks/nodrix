package agent

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Unspecified cadences inherit sample_delay. Probe definitions and capability
// discovery already own independent intervals. No interval enables a source.
type SourceIntervals map[string]time.Duration

func ValidSourcePeriod(name string, d time.Duration) bool {
	switch name {
	case "node_resources", "backhaul", "frp", "route", "stl":
		return d > 0
	}
	return false
}

func (c *TelemetryCollector) interval(name string) time.Duration {
	if d := c.sources.Intervals[name]; d > 0 {
		return d
	}
	return c.delay
}

type collectionSignal chan struct{}

func (s collectionSignal) signal() {
	select {
	case s <- struct{}{}:
	default:
	}
}
func (c *TelemetryCollector) notifications() collectionSignal {
	if c.timing == nil {
		return nil
	}
	return c.timing.ready
}

type managedAcquisition struct {
	key    string
	sample evidence.TelemetrySample
	err    error
}

// One cursor per enabled family, never a timer or goroutine per tunnel.
// Space a pass using the preceding cardinality. A slow pass misses its
// deadline instead of accumulating catch-up work.
type sourceCursor struct {
	after         string
	next, started time.Time
	count, prior  int
	seeded        bool
	period        time.Duration
}
type collectionClock struct {
	ready                collectionSignal
	pending              <-chan managedAcquisition
	managed              map[string]*sourceCursor
	family               int
	nodeNext, probeRetry time.Time
	defaultNext          time.Time
	usingDefault         bool
}

func newCollectionClock(src TelemetrySources, stl bool) *collectionClock {
	t := &collectionClock{ready: make(collectionSignal, 1), managed: make(map[string]*sourceCursor)}
	for name, enabled := range map[string]bool{"stl": stl, "backhaul": src.BackhaulRuntime, "frp": src.FRPRuntime, "route": src.RouteSelection} {
		if enabled {
			t.managed[name] = &sourceCursor{}
		}
	}
	return t
}

// Rotate independently of the last asynchronous completion. A large or
// overloaded family cannot monopolize the shared native admission slot.
func (c *TelemetryCollector) nextScheduled(ctx context.Context) (string, error) {
	t := c.timing
	if t.pending == nil {
		families := [...]string{"backhaul", "frp", "route", "stl"}
		for range families {
			name := families[t.family]
			t.family = (t.family + 1) % len(families)
			cur := t.managed[name]
			if cur == nil || time.Now().Before(c.managedDeadline(name, cur)) {
				continue
			}
			key, err := c.scheduledKey(ctx, name, cur)
			if err != nil || key != "" {
				t.usingDefault = key != "" && c.sources.Intervals[name] == 0
				return key, err
			}
		}
	}
	if c.capabilityDue() {
		return protocol.TelemetryCapabilityResource, nil
	}
	if c.nodeDue() {
		return protocol.TelemetryNodeResource, nil
	}
	return c.dueProbe(""), nil
}
func (c *TelemetryCollector) managedDeadline(name string, cur *sourceCursor) time.Time {
	if c.sources.Intervals[name] == 0 && c.timing.defaultNext.After(cur.next) {
		return c.timing.defaultNext
	}
	return cur.next
}
func (c *TelemetryCollector) finishManaged() {
	c.timing.pending = nil
	if c.timing.usingDefault {
		c.timing.defaultNext = time.Now().Add(c.delay)
		c.timing.usingDefault = false
	}
}
func (c *TelemetryCollector) scheduledKey(ctx context.Context, name string, cur *sourceCursor) (string, error) {
	now := time.Now()
	// Preserve one shared pause between unconfigured native reads, even
	// on large fleets. Only explicitly selected sweep periods opt into pacing.
	if c.sources.Intervals[name] == 0 {
		key, err := c.j.nextManagedTelemetryKey(ctx, cur.after, name+":", name+";")
		if err == nil && key == "" && cur.after != "" {
			key, err = c.j.nextManagedTelemetryKey(ctx, "", name+":", name+";")
		}
		if err != nil || key == "" {
			cur.next = now.Add(c.delay)
		}
		if err == nil {
			cur.after = key
		}
		return key, err
	}
	if cur.after == "" {
		cur.started = now
		cur.period = c.interval(name)
	}
	// Seed first-pass spacing with a single range count, without loading
	// the managed resources. Later passes learn their size as they go.
	if !cur.seeded {
		if err := c.j.db.QueryRowContext(ctx, "SELECT count(*) FROM resources WHERE managed=1 AND key>=? AND key<?", name+":", name+";").Scan(&cur.prior); err != nil {
			cur.next = now.Add(cur.period)
			return "", err
		}
		cur.seeded = true
	}
	key, err := c.j.nextManagedTelemetryKey(ctx, cur.after, name+":", name+";")
	if err != nil {
		cur.next = now.Add(cur.period)
		return "", err
	}
	cur.after = key
	if key == "" {
		cur.prior, cur.count = cur.count, 0
		cur.next = cur.started.Add(cur.period)
		if !cur.next.After(now) {
			cur.next = now.Add(cur.period / time.Duration(max(cur.prior, 1)))
		}
	} else {
		cur.count++
		// Probe for the end immediately following the expected final key.
		if cur.count < cur.prior {
			cur.next = now.Add(cur.period / time.Duration(cur.prior))
		}
	}
	return key, nil
}
func (c *TelemetryCollector) nodeDue() bool {
	return c.sources.NodeResources != nil && c.nodePending == nil && (c.timing == nil || !time.Now().Before(c.timing.nodeNext))
}
func (c *TelemetryCollector) dueProbe(after string) string {
	if c.timing != nil && time.Now().Before(c.timing.probeRetry) {
		return ""
	}
	return c.probes.due(after, time.Now())
}
func (c *TelemetryCollector) launchProbe(ctx context.Context, key string) {
	c.startProbe(ctx, key)
	if c.timing != nil && c.probes.active[key] == nil {
		// A concurrent definition edit can hold the per-resource lock.
		c.timing.probeRetry = time.Now().Add(min(c.delay, time.Second))
	}
}
func (c *TelemetryCollector) nextWait() time.Duration {
	t := c.timing
	wait := c.delay
	if c.sources.NodeResources != nil && c.nodePending == nil {
		wait = min(wait, time.Until(t.nodeNext))
	}
	if c.capabilityInterval > 0 && c.capabilityPending == nil {
		wait = min(wait, time.Until(c.capabilityNext))
	}
	if t.pending == nil {
		for name, cur := range t.managed {
			wait = min(wait, time.Until(c.managedDeadline(name, cur)))
		}
	}
	if s := c.probes; s != nil && len(s.idle) > 0 && len(s.active) < s.parallelism {
		wait = min(wait, max(time.Until(t.probeRetry), time.Until(s.idle[0].next)))
	}
	return max(0, wait)
}
