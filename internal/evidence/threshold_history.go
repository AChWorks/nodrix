package evidence

import (
	"context"
	"errors"
	"math/big"
	"slices"
)

// GaugeMetric selects a point-in-time capacity fraction in the actual
// Agent view. A filesystem selector is an exact native path (byte string).
// Gauge snapshots do not prove continuous duration or current freshness.
type GaugeMetric struct{ Kind, Path string }

func (m GaugeMetric) Validate() error {
	switch m.Kind {
	case "memory_unavailable", "swap_used":
		if m.Path == "" {
			return nil
		}
	case "filesystem_used", "filesystem_unavailable":
		if len(m.Path) > 0 && m.Path[0] == '/' {
			return nil
		}
	}
	return errors.New("select a supported capacity metric and its exact path when applicable")
}
func capacityBand(v CapacityUsage) *metricBand {
	if v.State != "observed" || v.UsedBytes == nil || v.TotalBytes == nil || *v.UsedBytes > *v.TotalBytes {
		return nil
	}
	return scalarBand(new(big.Int).SetUint64(*v.UsedBytes), new(big.Int).SetUint64(*v.TotalBytes), "fraction")
}

// evaluateGaugeThresholds aligns point classifications with the
// original snapshot. No implicit latest-by-arrival, aggregation, duration
// or incident is manufactured from isolated gauge observations.
func (h QualifiedNodeHistory) evaluateGaugeThresholds(ctx context.Context, m GaugeMetric, p ThresholdPolicy) ([]ThresholdAssessment, error) {
	samples, analysis := h.source.data.samples, h.analysis
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	comparison := compileThreshold(p)
	if len(samples) != len(analysis.Capacity) {
		return nil, errors.New("node capacity snapshot alignment mismatch")
	}
	out := make([]ThresholdAssessment, len(samples))
	for i, s := range samples {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c := analysis.Capacity[i]
		var v CapacityUsage
		switch m.Kind {
		case "memory_unavailable":
			v = c.MemoryUnavailable
		case "swap_used":
			v = c.SwapUsed
		default:
			if len(c.Filesystems) != len(s.Filesystems) {
				return nil, errors.New("filesystem snapshot alignment mismatch")
			}
			found := -1
			for j, fs := range s.Filesystems {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if exactNativeText(fs.Path, fs.PathBytes) != m.Path {
					continue
				}
				if found >= 0 {
					found = -2
					break
				}
				found = j
			}
			switch {
			case found == -2:
				v = unknownCapacity("ambiguous_filesystem_path")
			case found < 0:
				v = unknownCapacity("filesystem_path_unobserved")
			case m.Kind == "filesystem_used":
				v = c.Filesystems[found].Used
			default:
				v = c.Filesystems[found].Unavailable
			}
		}
		if v.State == "not_applicable" {
			out[i] = ThresholdAssessment{State: "not_applicable", Reason: v.Reason, Unit: "fraction"}
			continue
		}
		out[i] = comparison.assessBand(capacityBand(v), "fraction", v.Reason)
	}
	return out, ctx.Err()
}

// CounterMetric identifies an independently measured direction/counter;
// no total of stacked interfaces or reinterpretation as peer goodput.
type CounterMetric struct{ Direction, Counter string }

// ValidateLink checks the supported local STL counter selection without
// loading observations or classifying any measurement.
func (m CounterMetric) ValidateLink() error {
	_, err := m.unit(false)
	return err
}

func (m CounterMetric) unit(allowDrops bool) (string, error) {
	if m.Direction != "ingress" && m.Direction != "egress" {
		return "", errors.New("select ingress or egress")
	}
	switch m.Counter {
	case "bytes", "packets", "errors":
		return m.Counter + "/s", nil
	case "drops":
		if allowDrops {
			return "drops/s", nil
		}
	}
	return "", errors.New("counter metric unavailable for the selected source")
}
func (m CounterMetric) rate(d DirectionRates, dropped CounterRate) CounterRate {
	switch m.Counter {
	case "bytes":
		return d.Bytes
	case "packets":
		return d.Packets
	case "errors":
		return d.Errors
	default:
		return dropped
	}
}

// NodeIntervalMetric selects either one CPU accounting fraction or one
// exact interface's local counter rate. The query supplies the existing
// native range and measurement domain.
type NodeIntervalMetric struct {
	CPU       string // execution, idle, iowait, steal; empty for a network rate
	Interface string
	Counter   CounterMetric
}

func (m NodeIntervalMetric) Validate(r NodeCounterRange) error {
	if err := r.Validate(); err != nil {
		return err
	}
	if m.CPU != "" {
		if m.Interface != "" || m.Counter != (CounterMetric{}) {
			return errors.New("select CPU or interface rate, not both")
		}
		switch m.CPU {
		case "execution", "idle", "iowait", "steal":
			return nil
		}
		return errors.New("unsupported CPU accounting fraction")
	}
	if m.Interface == "" || !slices.Contains(r.Interfaces, m.Interface) {
		return errors.New("interface metric requires the exact interface in the native range")
	}
	_, err := m.Counter.unit(true)
	return err
}
func cpuBand(v CPUUtilization, component string) *metricBand {
	if v.State != "estimated" || v.Continuity != "inferred" {
		return nil
	}
	var count string
	switch component {
	case "execution":
		count = v.ExecutionTicks
	case "idle":
		count = v.IdleTicks
	case "iowait":
		count = v.IOWaitTicks
	case "steal":
		count = v.StealTicks
	}
	n, ok := new(big.Int).SetString(count, 10)
	if !ok {
		return nil
	}
	d, ok := new(big.Int).SetString(v.TotalTicks, 10)
	if !ok || n.Cmp(d) > 0 {
		return nil
	}
	return scalarBand(n, d, "fraction")
}
func validEdgeIndices(from, to, n int) bool {
	return from >= 0 && from < n && to >= 0 && to < n && from != to
}
func nonemptyReason(reason, fallback string) string {
	if reason != "" {
		return reason
	}
	return fallback
}

// Read-only consumers share the already-qualified NodeResourceHistory;
// do not recompute continuity from filtered data, wall clock or receipt
// order. The result carries snapshot-local input indices for provenance.
func (h QualifiedNodeHistory) evaluateIntervalThreshold(ctx context.Context, m NodeIntervalMetric, p ThresholdPolicy) (ThresholdTimeline, error) {
	edges, same, err := h.intervalThresholdEdges(ctx, m, p)
	if err != nil {
		return ThresholdTimeline{}, err
	}
	return evaluateThresholdTimeline(ctx, edges, h.analysis.queryRange.UntilNS, p, same)
}

func (h QualifiedNodeHistory) intervalThresholdEdges(ctx context.Context, m NodeIntervalMetric, p ThresholdPolicy) ([]thresholdEdge, func(int, int) bool, error) {
	samples, analysis := h.source.data.samples, h.analysis
	r := *analysis.queryRange
	if err := m.Validate(r); err != nil {
		return nil, nil, err
	}
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	comparison := compileThreshold(p)
	var edges []thresholdEdge
	if m.CPU != "" {
		if analysis.CPU == nil || len(analysis.CPU.Samples) != len(samples) || analysis.CPU.RequestedNS != r.UntilNS-r.FromNS {
			return nil, nil, errors.New("CPU timeline alignment mismatch")
		}
		for _, v := range analysis.CPU.Intervals {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			if !validEdgeIndices(v.From, v.To, len(samples)) {
				return nil, nil, errors.New("CPU interval provenance mismatch")
			}
			x, y := samples[v.From], samples[v.To]
			e := thresholdEdge{from: v.From, to: v.To, elapsed: v.Elapsed, exclusion: v.Exclusion, assessment: unknownThreshold("fraction", nonemptyReason(v.Exclusion, "cpu_interval_unavailable"))}
			if x.CPU.Value != nil {
				e.a = x.CPU.Value.CounterWindow
			}
			if y.CPU.Value != nil {
				e.b = y.CPU.Value.CounterWindow
			}
			if v.Exclusion == "" && v.Reading != nil {
				band := cpuBand(*v.Reading, m.CPU)
				e.identityKnown = band != nil
				e.assessment = comparison.assessBand(band, "fraction", nonemptyReason(v.Reading.Reason, "cpu_interval_unavailable"))
			}
			edges = append(edges, e)
		}
		return edges, func(a, b int) bool {
			x, y := samples[a], samples[b]
			return x.CounterSeries == y.CounterSeries && x.CPU.Value != nil && y.CPU.Value != nil && slices.Equal(x.CPU.Value.LogicalCPUIDs, y.CPU.Value.LogicalCPUIDs)
		}, ctx.Err()
	}
	if analysis.Network == nil || len(analysis.Network.Samples) != len(samples) || analysis.Network.RequestedNS != r.UntilNS-r.FromNS {
		return nil, nil, errors.New("network timeline alignment mismatch")
	}
	unit, _ := m.Counter.unit(true)
	// Each endpoint of a qualified rate retains the exact IfIndex.
	// Store only the chosen endpoint index for incident comparison.
	indices := map[int]int{}
	for _, v := range analysis.Network.Intervals {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !validEdgeIndices(v.From, v.To, len(samples)) {
			return nil, nil, errors.New("network interval provenance mismatch")
		}
		x, y := samples[v.From], samples[v.To]
		e := thresholdEdge{from: v.From, to: v.To, elapsed: v.Elapsed, exclusion: v.Exclusion, assessment: unknownThreshold(unit, nonemptyReason(v.Exclusion, "interface_interval_unavailable"))}
		if x.Network.Value != nil {
			e.a = x.Network.Value.CounterWindow
		}
		if y.Network.Value != nil {
			e.b = y.Network.Value.CounterWindow
		}
		if v.Exclusion == "" && v.Reading != nil {
			for _, row := range *v.Reading {
				if err := ctx.Err(); err != nil {
					return nil, nil, err
				}
				if exactNativeText(row.Name, row.NameBytes) != m.Interface {
					continue
				}
				var rate CounterRate
				if m.Counter.Direction == "ingress" {
					rate = m.Counter.rate(row.Ingress.DirectionRates, row.Ingress.Dropped)
				} else {
					rate = m.Counter.rate(row.Egress.DirectionRates, row.Egress.Dropped)
				}
				band := rateBand(rate, v.Elapsed, unit)
				if row.State != "estimated" || row.Continuity != "inferred" || row.IfIndex == nil || *row.IfIndex <= 0 {
					band = nil
				}
				e.identityKnown = band != nil
				if e.identityKnown {
					indices[v.To] = *row.IfIndex
				}
				e.assessment = comparison.assessBand(band, unit, nonemptyReason(rate.Reason, nonemptyReason(row.Reason, "interface_counter_unavailable")))
				break
			}
		}
		edges = append(edges, e)
	}
	return edges, func(a, b int) bool {
		return samples[a].CounterSeries == samples[b].CounterSeries && indices[a] > 0 && indices[a] == indices[b]
	}, ctx.Err()
}

func (h QualifiedLinkHistory) evaluateIntervalThreshold(ctx context.Context, m CounterMetric, p ThresholdPolicy) (ThresholdTimeline, error) {
	edges, same, err := h.intervalThresholdEdges(ctx, m, p)
	if err != nil {
		return ThresholdTimeline{}, err
	}
	return evaluateThresholdTimeline(ctx, edges, h.analysis.queryRange.UntilNS, p, same)
}

func (h QualifiedLinkHistory) intervalThresholdEdges(ctx context.Context, m CounterMetric, p ThresholdPolicy) ([]thresholdEdge, func(int, int) bool, error) {
	samples, analysis := h.source.data.samples, h.analysis
	r := analysis.queryRange
	unit, err := m.unit(false)
	if err != nil {
		return nil, nil, err
	}
	if err = r.Validate(); err != nil {
		return nil, nil, err
	}
	if err = p.Validate(); err != nil {
		return nil, nil, err
	}
	comparison := compileThreshold(p)
	if len(samples) != len(analysis.Samples) || analysis.RequestedNS != r.UntilNS-r.FromNS {
		return nil, nil, errors.New("link timeline alignment mismatch")
	}
	var edges []thresholdEdge
	for _, v := range analysis.Intervals {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !validEdgeIndices(v.From, v.To, len(samples)) {
			return nil, nil, errors.New("link interval provenance mismatch")
		}
		x, y := &samples[v.From], &samples[v.To]
		e := thresholdEdge{from: v.From, to: v.To, a: x.CounterWindow, b: y.CounterWindow, elapsed: v.Interval.Elapsed, exclusion: v.RollupExclusion, assessment: unknownThreshold(unit, nonemptyReason(v.RollupExclusion, "link_interval_unavailable"))}
		if v.RollupExclusion == "" && v.Interval.State == "estimated" && v.Interval.Continuity == "inferred" {
			d := v.Interval.Ingress
			if m.Direction == "egress" {
				d = v.Interval.Egress
			}
			rate := m.rate(d, CounterRate{})
			band := rateBand(rate, v.Interval.Elapsed, unit)
			e.identityKnown = band != nil
			e.assessment = comparison.assessBand(band, unit, nonemptyReason(rate.Reason, "link_counter_unavailable"))
		}
		edges = append(edges, e)
	}
	return edges, func(a, b int) bool {
		x, y := &samples[a], &samples[b]
		return linkSampleIdentity(x) && linkSampleIdentity(y) && sameLinkCounterIdentity(x, y)
	}, ctx.Err()
}
