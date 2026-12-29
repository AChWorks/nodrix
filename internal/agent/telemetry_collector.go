package agent

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Additional sources are operator-selected. Existing telemetry settings
// keep the STL-only behavior; an empty node selection measures CPU, RAM,
// swap and network without unsolicited filesystem discovery.
type NodeResourceSelection struct {
	FilesystemPaths []string `json:"filesystem_paths,omitempty"`
}

// Capability discovery can hash installed artifacts and invoke supported
// read-only machine commands. Its cadence is independent of the ordinary
// resource sample delay and is explicitly operator-selected.
type EngineCapabilitySelection struct {
	Interval string `json:"interval"`
}
type TelemetrySources struct {
	Intervals          SourceIntervals            `json:"-"`
	Reachability       *ReachabilitySelection     `json:"reachability,omitempty"`
	EngineCapabilities *EngineCapabilitySelection `json:"engine_capabilities,omitempty"`
	STLLinks           *bool                      `json:"stl_links,omitempty"`
	BackhaulRuntime    bool                       `json:"backhaul_runtime,omitempty"`
	FRPRuntime         bool                       `json:"frp_runtime,omitempty"`
	RouteSelection     bool                       `json:"route_selection,omitempty"`
	NodeResources      *NodeResourceSelection     `json:"node_resources,omitempty"`
}

func (s TelemetrySources) CapabilityInterval() (time.Duration, error) {
	if s.EngineCapabilities == nil {
		return 0, nil
	}
	interval, err := time.ParseDuration(s.EngineCapabilities.Interval)
	if err != nil || interval <= 0 {
		return 0, errors.New("positive engine_capabilities.interval duration required")
	}
	return interval, nil
}

type capabilityAcquisition struct {
	sample evidence.CapabilityEvidence
	err    error
}

type nodeAcquisition struct {
	sample evidence.NodeResourceEvidence
	err    error
}

// One scheduling loop, spool and sender. Managed sources use fair keyset
// traversal and the actual existing observers. Node I/O can block inside
// the kernel: keep at most one independent acquisition/result slot so it
// cannot stall other resource sampling or management shutdown. That slot
// owns only read-only native inputs, never the Journal or SQLite spool.
// Run/step have one scheduler owner.
type TelemetryCollector struct {
	timing                             *collectionClock
	j                                  *Journal
	spool                              *TelemetrySpool
	delay                              time.Duration
	timeout                            time.Duration
	sources                            TelemetrySources
	observeNode                        func(context.Context, string, string, []string) (evidence.NodeResourceEvidence, error)
	nodePending                        <-chan nodeAcquisition
	nodeContext                        context.Context
	nodeSeries                         string
	nodeSequence                       uint64
	runtimeOrder                       protocol.RuntimeOrder
	stlEnabled                         bool
	probes                             *probeScheduler
	probeVersion                       uint64
	probeRefreshOK, probeRefreshFailed bool
	capabilityInterval                 time.Duration
	capabilityNext                     time.Time
	capabilityPending                  <-chan capabilityAcquisition
	capabilityContext                  context.Context
	capabilityOrder                    protocol.RuntimeOrder
	observeCapabilities                func(context.Context, string, string, engine.Registry) (evidence.CapabilityEvidence, error)
}

func NewTelemetryCollector(j *Journal, spool *TelemetrySpool, delay, timeout time.Duration, sources TelemetrySources) (*TelemetryCollector, error) {
	if j == nil || spool == nil || spool.node != j.node || spool.epoch != j.epoch || delay <= 0 || timeout <= 0 {
		return nil, errors.New("matching telemetry spool and positive sample delay and timeout required")
	}
	interval, err := sources.CapabilityInterval()
	if sources.Intervals != nil {
		periods := make(SourceIntervals, len(sources.Intervals))
		for key, d := range sources.Intervals {
			if !ValidSourcePeriod(key, d) {
				return nil, errors.New("unknown telemetry source or non-positive interval")
			}
			periods[key] = d
		}
		sources.Intervals = periods
	}
	if err != nil {
		return nil, err
	}
	if err := sources.Reachability.Validate(); err != nil {
		return nil, err
	}
	// The acquisition goroutine only receives immutable owned paths.
	if sources.NodeResources != nil {
		sources.NodeResources = &NodeResourceSelection{FilesystemPaths: slices.Clone(sources.NodeResources.FilesystemPaths)}
	}
	return &TelemetryCollector{j: j, spool: spool, delay: delay, timeout: timeout, sources: sources, observeNode: observeNativeNodeResources, stlEnabled: sources.STLLinks == nil || *sources.STLLinks, capabilityInterval: interval, observeCapabilities: captureCapabilities, probes: newProbeScheduler(sources.Reachability)}, nil
}

func (j *Journal) nextManagedTelemetryKey(ctx context.Context, after, lower, upper string) (string, error) {
	var key string
	err := j.db.QueryRowContext(ctx, "SELECT key FROM resources WHERE managed=1 AND key>? AND key>=? AND key<? ORDER BY key LIMIT 1", after, lower, upper).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return key, err
}

// Backhaul keys, node singletons, route keys and STL keys occupy disjoint sorted
// ranges. Each selection uses indexed queries, not a fleet-sized queue.
// A pending node or capability acquisition is temporarily skipped, not duplicated.
func (c *TelemetryCollector) nextKey(ctx context.Context, after string) (string, error) {
	if c.timing != nil {
		return c.nextScheduled(ctx)
	}
	pick := func(after string) (string, error) {
		if c.sources.BackhaulRuntime && after < "backhaul;" {
			key, err := c.j.nextManagedTelemetryKey(ctx, after, "backhaul:", "backhaul;")
			if err != nil || key != "" {
				return key, err
			}
		}
		if c.sources.FRPRuntime && after < "frp;" {
			key, err := c.j.nextManagedTelemetryKey(ctx, after, "frp:", "frp;")
			if err != nil || key != "" {
				return key, err
			}
		}
		if c.capabilityDue() && after < protocol.TelemetryCapabilityResource {
			return protocol.TelemetryCapabilityResource, nil
		}
		if c.nodeDue() && after < protocol.TelemetryNodeResource {
			return protocol.TelemetryNodeResource, nil
		}
		if key := c.dueProbe(after); key != "" {
			return key, nil
		}
		if c.sources.RouteSelection && after < "route;" {
			key, err := c.j.nextManagedTelemetryKey(ctx, after, "route:", "route;")
			if err != nil || key != "" {
				return key, err
			}
		}
		if !c.stlEnabled {
			return "", nil
		}
		return c.j.nextManagedTelemetryKey(ctx, after, "stl:", "stl;")
	}
	key, err := pick(after)
	if err == nil && key == "" && after != "" {
		return pick("")
	}
	return key, err
}

// Publish a completed acquisition even when its own observation timeout
// elapsed. Use the worker context for the independent spool. No raw
// native/driver error text is logged; typed causes remain in process.
func (c *TelemetryCollector) appendObservation(ctx context.Context, key string, sample evidence.TelemetrySample, observeErr error) (TelemetryStats, bool, error) {
	if observeErr != nil && ctx.Err() == nil {
		attrs := []any{"node", c.j.node, "resource", key}
		slog.WarnContext(ctx, "telemetry observation incomplete", append(attrs, diagnostic.Describe(observeErr).Attrs()...)...)
	}
	if ctx.Err() != nil {
		return TelemetryStats{}, false, ctx.Err()
	}
	stats, lost, err := c.spool.Append(ctx, sample)
	return stats, lost, sqliteFailure("telemetry.append", err)
}

func (c *TelemetryCollector) step(ctx context.Context, after string) (next string, stats TelemetryStats, lost bool, err error) {
	if err = ctx.Err(); err != nil {
		return after, stats, false, err
	}
	c.refreshProbes(ctx)
	if c.timing != nil && c.timing.pending != nil {
		select {
		case result := <-c.timing.pending:
			c.finishManaged()
			stats, lost, err = c.appendObservation(ctx, result.key, result.sample, result.err)
			return after, stats, lost, err
		default:
		}
	}
	if c.nodePending != nil {
		select {
		case completed := <-c.nodePending:
			c.nodePending, c.nodeContext = nil, nil
			stats, lost, err = c.appendObservation(ctx, protocol.TelemetryNodeResource, completed.sample, completed.err)
			// Keep managed traversal position: a completed node result is not
			// another selection from the keyset.
			return after, stats, lost, err
		default:
			// A deadline is not a native result. Diagnose the outstanding
			// acquisition once, without fabricating a sample or retrying
			// a syscall which the kernel has not yet returned.
			if c.nodeContext != nil {
				select {
				case <-c.nodeContext.Done():
					// Normal completion also cancels this context after
					// putting its result in the slot. Only report an
					// actual deadline, not that normal cancellation.
					if errors.Is(c.nodeContext.Err(), context.DeadlineExceeded) {
						slog.WarnContext(ctx, "node telemetry acquisition deadline elapsed; awaiting native result", "node", c.j.node, "resource", protocol.TelemetryNodeResource)
					}
					c.nodeContext = nil
				default:
				}
			}
		}
	}
	if c.capabilityPending != nil {
		select {
		case done := <-c.capabilityPending:
			c.capabilityPending, c.capabilityContext = nil, nil
			c.capabilityNext = time.Now().Add(c.capabilityInterval)
			stats, lost, err = c.appendObservation(ctx, protocol.TelemetryCapabilityResource, done.sample, done.err)
			return after, stats, lost, err
		default:
			if c.capabilityContext != nil && errors.Is(c.capabilityContext.Err(), context.DeadlineExceeded) {
				slog.WarnContext(ctx, "capability discovery deadline elapsed; awaiting native result", "node", c.j.node)
				c.capabilityContext = nil
			}
		}
	}
	if c.probes != nil {
		select {
		case completed := <-c.probes.results:
			c.probes.complete(completed)
			stats, lost, err = c.appendObservation(ctx, completed.key, completed.sample, nil)
			return after, stats, lost, err
		default:
			for _, key := range c.probes.pendingDeadlineKeys() {
				slog.WarnContext(ctx, "native probe deadline elapsed; awaiting actual result", "node", c.j.node, "resource", key)
			}
		}
	}
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	key, err := c.nextKey(readCtx, after)
	if err != nil || key == "" {
		cancel()
		// Node evidence is independent of the management journal. A
		// failed managed-key lookup must not starve it; still report the
		// actual lookup failure and retry that cursor on later steps.
		if err != nil && ctx.Err() == nil {
			if key := c.dueProbe(""); key != "" {
				c.launchProbe(ctx, key)
			}
		}
		if err != nil && c.capabilityDue() && ctx.Err() == nil {
			c.startCapabilities(ctx)
		}
		if err != nil && c.nodeDue() && ctx.Err() == nil {
			c.startNode(ctx)
		}
		return "", stats, false, sqliteFailure("telemetry.select_resource", err)
	}
	if protocol.TelemetryKind(key) == protocol.TelemetryProbe {
		cancel()
		c.launchProbe(ctx, key)
		return key, stats, false, nil
	}
	if key == protocol.TelemetryCapabilityResource {
		cancel()
		c.startCapabilities(ctx)
		return key, stats, false, nil
	}
	if key == protocol.TelemetryNodeResource {
		cancel()
		c.startNode(ctx)
		return key, stats, false, nil
	}
	anchor, order := c.sourceAnchor(), c.nextRuntimeOrder()
	acquire := func() managedAcquisition {
		defer cancel()
		var sample evidence.TelemetrySample
		var observeErr error
		switch protocol.TelemetryKind(key) {
		case protocol.TelemetrySTL:
			sample, observeErr = c.j.ObserveManagedLink(readCtx, key)
		case protocol.TelemetryBackhaul:
			sample, observeErr = c.j.observeManagedBackhaulKey(readCtx, key)
		case protocol.TelemetryFRP:
			sample, observeErr = c.j.observeManagedFRPKey(readCtx, key)
		case protocol.TelemetryRoute:
			sample, observeErr = c.j.observeManagedRouteKey(readCtx, key)
		default:
			return managedAcquisition{key: key, err: errors.New("unknown managed telemetry key")}
		}

		return managedAcquisition{key, evidence.WithRuntimeCapture(sample, anchor, order), observeErr}
	}
	if c.timing != nil {
		// Only this slot uses the Journal from outside the scheduling loop.
		// Always join it before the caller closes the Journal.
		slot := make(chan managedAcquisition, 1)
		c.timing.pending = slot
		notify := c.timing.ready
		go func() { slot <- acquire(); notify.signal() }()
		return key, stats, false, nil
	}
	result := acquire()
	stats, lost, err = c.appendObservation(ctx, key, result.sample, result.err)
	if err == nil {
		if due := c.dueProbe(""); due != "" {
			c.launchProbe(ctx, due)
		}
	}
	return key, stats, lost, err
}

// Own one acquisition until the real result arrives. Never start a
// replacement merely because its deadline elapsed. The buffered result
// channel permits a late kernel return after shutdown without touching
// the collector, journal, spool, or a closed channel.
func (c *TelemetryCollector) startNode(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	result := make(chan nodeAcquisition, 1)
	c.nodePending, c.nodeContext = result, readCtx
	notify := c.notifications()
	if c.timing != nil {
		c.timing.nodeNext = time.Now().Add(c.interval("node_resources"))
	}
	// This process-local collector lineage is allocated before the actual
	// read. Missing/evicted results therefore leave a detectable gap,
	// independent of the spool incarnation and its other resource types.
	if c.nodeSeries == "" || c.nodeSequence == ^uint64(0) {
		c.nodeSeries, c.nodeSequence = rand.Text(), 0
	}
	c.nodeSequence++
	series, sequence := c.nodeSeries, c.nodeSequence
	anchor := c.sourceAnchor()
	observe, node, epoch, paths := c.observeNode, c.j.node, c.j.epoch, c.sources.NodeResources.FilesystemPaths
	go func() {
		defer cancel()
		sample, err := observe(readCtx, node, epoch, paths)
		sample.CounterSeries, sample.CounterSequence = series, sequence
		sample.SourceAnchor = anchor
		result <- nodeAcquisition{sample: sample, err: err}
		notify.signal()
	}()
}

// The single managed acquisition owner orders all attempts (not only
// successful counter reads). No per-resource map, persistent counter, or
// publication order dependency. A new collector has an independent series.
func (c *TelemetryCollector) nextRuntimeOrder() protocol.RuntimeOrder {
	if c.runtimeOrder.Series == "" || c.runtimeOrder.Sequence == ^uint64(0) {
		c.runtimeOrder = protocol.RuntimeOrder{Series: rand.Text()}
	}
	c.runtimeOrder.Sequence++
	return c.runtimeOrder
}

func (c *TelemetryCollector) sourceAnchor() protocol.SourceAnchor {
	if anchor := c.j.sourceAnchor.Load(); anchor != nil {
		return *anchor
	}
	return ""
}

func (c *TelemetryCollector) Run(ctx context.Context) {
	c.RunObserved(ctx, nil)
}

// Report only results of the existing scheduler; no additional acquisition.
func (c *TelemetryCollector) RunObserved(ctx context.Context, status *TelemetryStatus) {
	status.Collector("running")
	defer status.Collector("stopped")
	c.timing = newCollectionClock(c.sources, c.stlEnabled)
	defer func() {
		if c.timing.pending != nil {
			<-c.timing.pending
		}
	}()
	timer := time.NewTimer(c.delay)
	defer timer.Stop()
	var after string
	var reportedLoss bool
	for ctx.Err() == nil {
		next, stats, lost, err := c.step(ctx, after)
		after = next
		if ctx.Err() == nil {
			status.recordCollection(stats, lost, err)
		}
		if err != nil && ctx.Err() == nil {
			attrs := []any{"node", c.j.node, "resource", next}
			slog.WarnContext(ctx, "telemetry collection or buffering unavailable", append(attrs, diagnostic.Describe(err).Attrs()...)...)
		}
		if lost && !reportedLoss {
			slog.Warn("telemetry buffer budget exceeded; observations dropped", "node", c.j.node, "stream", stats.Stream, "last_sequence", stats.LastSequence, "dropped", stats.Dropped, "queued_bytes", stats.QueuedBytes)
		}
		// An asynchronous launch/empty selection has no spool accounting.
		// Do not reset loss suppression until an actual append succeeded.
		if err == nil && stats.Stream != "" {
			reportedLoss = lost
		}
		// Drain completions and fill vacant slots without sleeping between
		// independent resources. Sleep once, until the earliest real deadline.
		if err == nil && (next != "" || stats.Stream != "") {
			continue
		}
		wait := c.nextWait()

		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-c.timing.ready:
		case <-c.j.probeChanged:
		case <-timer.C:
		}
	}
}

// No additional recurring worker or queue. One optional outstanding read
// per capability traversal; an expired deadline never launches a duplicate
// native read. Like node acquisition, it owns no Journal or spool.
func (c *TelemetryCollector) capabilityDue() bool {
	return c.capabilityInterval > 0 && c.capabilityPending == nil && !time.Now().Before(c.capabilityNext)
}
func (c *TelemetryCollector) startCapabilities(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	readCtx, cancel := context.WithTimeout(ctx, c.timeout)
	result := make(chan capabilityAcquisition, 1)
	c.capabilityPending, c.capabilityContext = result, readCtx
	notify := c.notifications()
	if c.capabilityOrder.Series == "" || c.capabilityOrder.Sequence == ^uint64(0) {
		c.capabilityOrder = protocol.RuntimeOrder{Series: rand.Text()}
	}
	c.capabilityOrder.Sequence++
	anchor, order := c.sourceAnchor(), c.capabilityOrder
	observe, node, epoch := c.observeCapabilities, c.j.node, c.j.epoch
	registry, selectionErr := c.j.capabilityRegistry(readCtx)
	if selectionErr != nil {
		sample := capabilitySelectionFailure(node, epoch, c.j.adapterRegistry(), selectionErr)
		sample.SourceAnchor, sample.RuntimeOrder = anchor, order
		result <- capabilityAcquisition{sample, selectionErr}
		notify.signal()
		cancel()
		return
	}
	go func() {
		defer cancel()
		sample, err := observe(readCtx, node, epoch, registry)
		sample.SourceAnchor, sample.RuntimeOrder = anchor, order
		result <- capabilityAcquisition{sample, err}
		notify.signal()
	}()
}
