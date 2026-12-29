package evidence

import (
	"context"
	"errors"
	"math"
	"math/big"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// CapacityUsage is a single observed, path/view-scoped gauge. Remaining
// means MemAvailable, SwapFree, filesystem free or available bytes,
// according to the containing field. Used is the complement of that
// exact denominator; it is not a process/cgroup or disk-device usage.
type CapacityUsage struct {
	State, Reason                         string
	TotalBytes, RemainingBytes, UsedBytes *uint64
	UsedFraction                          *float64
}

type NodeFilesystemUsage struct {
	// Aligned with the exact requested filesystem observations, never
	// aggregated by filesystem ID or path spelling.
	Used, Unavailable CapacityUsage
}

type NodeCapacitySnapshot struct {
	MemoryUnavailable, SwapUsed CapacityUsage
	Filesystems                 []NodeFilesystemUsage
}

func usableReading[T any](r ResourceReading[T]) bool {
	return r.Value != nil && (r.State == "observed" || r.State == "partial")
}
func observedIdentity(r ResourceReading[string]) string {
	if r.State == "observed" && r.Reason == "" && r.Value != nil {
		return *r.Value
	}
	return ""
}
func validNodeScope(s NodeResourceEvidence) bool {
	return protocol.ValidID(s.Node) && protocol.ValidID(s.Epoch) && s.Resource == protocol.TelemetryNodeResource
}
func unknownCapacity(reason string) CapacityUsage {
	return CapacityUsage{State: "unknown", Reason: reason}
}
func capacityUsage(total, remaining *uint64) CapacityUsage {
	if total == nil || remaining == nil {
		return unknownCapacity("capacity_fields_unavailable")
	}
	if *remaining > *total {
		return unknownCapacity("inconsistent_capacity")
	}
	used := *total - *remaining
	out := CapacityUsage{State: "observed", TotalBytes: total, RemainingBytes: remaining, UsedBytes: &used}
	if *total == 0 {
		out.State, out.Reason = "not_applicable", "zero_capacity"
		return out
	}
	fraction := float64(used) / float64(*total)
	out.UsedFraction = &fraction
	return out
}

func checkedFilesystemBytes(blocks uint64, fragment, projected *uint64) *uint64 {
	if fragment == nil || *fragment == 0 || projected == nil || blocks > math.MaxUint64 / *fragment || blocks*(*fragment) != *projected {
		return nil
	}
	return projected
}

// DeriveNodeCapacity uses observed fields independently, including valid
// siblings of a partial observation. No Free fallback for MemAvailable.
// Scope must be known, but a gauge needs no cross-sample lineage.
func DeriveNodeCapacity(s NodeResourceEvidence) NodeCapacitySnapshot {
	unknown := unknownCapacity("reading_unavailable")
	scope := validNodeScope(s) && observedIdentity(s.BootID) != "" && observedIdentity(s.MountNamespace) != ""
	if !scope {
		unknown = unknownCapacity("measurement_scope_unverified")
	}
	out := NodeCapacitySnapshot{MemoryUnavailable: unknown, SwapUsed: unknown, Filesystems: make([]NodeFilesystemUsage, len(s.Filesystems))}
	if scope && usableReading(s.Memory) && s.Memory.Value.Source == "linux_proc_meminfo" {
		r := s.Memory.Value
		out.MemoryUnavailable = capacityUsage(r.Total, r.Available)
		out.SwapUsed = capacityUsage(r.SwapTotal, r.SwapFree)
	}
	for i, fs := range s.Filesystems {
		v := NodeFilesystemUsage{Used: unknown, Unavailable: unknown}
		path := exactNativeText(fs.Path, fs.PathBytes)
		if scope && !strings.HasPrefix(path, "/") {
			v.Used, v.Unavailable = unknownCapacity("filesystem_path_unverified"), unknownCapacity("filesystem_path_unverified")
		} else if scope && usableReading(fs.Reading) && fs.Reading.Value.Source == "linux_statfs" {
			r := fs.Reading.Value
			total := checkedFilesystemBytes(r.Blocks, r.FragmentBytes, r.TotalBytes)
			free := checkedFilesystemBytes(r.FreeBlocks, r.FragmentBytes, r.FreeBytes)
			available := checkedFilesystemBytes(r.AvailableBlocks, r.FragmentBytes, r.AvailableBytes)
			if r.FreeBlocks > r.Blocks {
				free = nil
			}
			if r.AvailableBlocks > r.FreeBlocks || r.AvailableBlocks > r.Blocks || r.FreeBlocks > r.Blocks {
				available = nil
			}
			v.Used = capacityUsage(total, free)
			v.Unavailable = capacityUsage(total, available)
		}
		out.Filesystems[i] = v
	}
	return out
}

// NodeCounterRange selects one recorded boot/mount/time domain; an
// optional network namespace and exact interface names select local
// ingress/egress metrics. A nil range requests only capacity snapshots.
// No cadence or maximum duration is imposed.
type NodeCounterRange struct {
	BootID, MountNamespace, TimeNamespace, NetworkNamespace string
	FromNS, UntilNS                                         int64
	Interfaces                                              []string
}

// Clone detaches the caller's interface selector slice from the query.
func (r NodeCounterRange) Clone() NodeCounterRange {
	r.Interfaces = slices.Clone(r.Interfaces)
	return r
}

func (r NodeCounterRange) sameQuery(other NodeCounterRange) bool {
	return r.BootID == other.BootID && r.MountNamespace == other.MountNamespace &&
		r.TimeNamespace == other.TimeNamespace && r.NetworkNamespace == other.NetworkNamespace &&
		r.FromNS == other.FromNS && r.UntilNS == other.UntilNS && slices.Equal(r.Interfaces, other.Interfaces)
}

func (r NodeCounterRange) Validate() error {
	if r.BootID == "" || r.MountNamespace == "" || r.TimeNamespace == "" || r.FromNS < 0 || r.UntilNS <= r.FromNS {
		return errors.New("node counter range requires boot, mount and time namespace and positive native time range")
	}
	if len(r.Interfaces) > 0 && r.NetworkNamespace == "" {
		return errors.New("interface rates require a network namespace")
	}
	for _, name := range r.Interfaces {
		if name == "" {
			return errors.New("select exact nonempty interface names")
		}
	}
	return nil
}

// CPUUtilization reports fractions of exact aggregate tick deltas,
// not fraction of entitled CPU time. Execution includes guest (already
// included in user/nice), excludes idle, iowait and steal.
type CPUUtilization struct {
	State, Reason, Continuity                                      string
	TotalTicks, ExecutionTicks, IdleTicks, IOWaitTicks, StealTicks string
	ExecutionFraction, IdleFraction, IOWaitFraction, StealFraction *float64
}

func exactCPUSet(r *NodeCPUReading) bool {
	if r.LogicalCPUs == nil || len(r.LogicalCPUIDs) == 0 || uint64(len(r.LogicalCPUIDs)) != *r.LogicalCPUs {
		return false
	}
	for i := 1; i < len(r.LogicalCPUIDs); i++ {
		if r.LogicalCPUIDs[i] <= r.LogicalCPUIDs[i-1] {
			return false
		}
	}
	return true
}
func cpuFields(r *NodeCPUReading) [8]*uint64 {
	return [8]*uint64{r.User, r.Nice, r.System, r.Idle, r.IOWait, r.IRQ, r.SoftIRQ, r.Steal}
}
func fractionOf(part, total *big.Int) *float64 {
	v, _ := new(big.Rat).SetFrac(part, total).Float64()
	return &v
}
func deriveCPU(a, b ResourceReading[NodeCPUReading]) CPUUtilization {
	unknown := func(reason string) CPUUtilization {
		return CPUUtilization{State: "unknown", Reason: reason, Continuity: "unknown"}
	}
	discontinuity := func(reason string) CPUUtilization {
		return CPUUtilization{State: "discontinuity", Reason: reason, Continuity: "discontinuity"}
	}
	if !usableReading(a) || !usableReading(b) || a.Value.Source != "linux_proc_stat" || b.Value.Source != "linux_proc_stat" {
		return unknown("cpu_reading_unverified")
	}
	x, y := a.Value, b.Value
	if !exactCPUSet(x) || !exactCPUSet(y) {
		return unknown("cpu_set_unverified")
	}
	if !slices.Equal(x.LogicalCPUIDs, y.LogicalCPUIDs) {
		return discontinuity("cpu_set_changed")
	}
	from, to := cpuFields(x), cpuFields(y)
	// Every accounting component contributes to the denominator. No
	// substitution for absent fields, rollover or decreasing iowait.
	for i := range from {
		if decreased(from[i], to[i]) {
			return discontinuity("cpu_counter_decreased")
		}
	}
	for _, s := range []*NodeCPUReading{x, y} {
		for _, p := range [][2]*uint64{{s.Guest, s.User}, {s.GuestNice, s.Nice}} {
			if p[0] != nil && p[1] != nil && *p[0] > *p[1] {
				return unknown("guest_accounting_inconsistent")
			}
		}
	}
	for _, p := range [][4]*uint64{{x.Guest, y.Guest, x.User, y.User}, {x.GuestNice, y.GuestNice, x.Nice, y.Nice}} {
		if decreased(p[0], p[1]) {
			return discontinuity("cpu_counter_decreased")
		}
		if p[0] != nil && p[1] != nil && p[2] != nil && p[3] != nil && *p[1]-*p[0] > *p[3]-*p[2] {
			return unknown("guest_accounting_inconsistent")
		}
	}
	var total, execution big.Int
	var delta [8]big.Int
	for i := range from {
		if from[i] == nil || to[i] == nil {
			return unknown("cpu_counter_unavailable")
		}
		delta[i].SetUint64(*to[i] - *from[i])
		total.Add(&total, &delta[i])
	}
	if total.Sign() == 0 {
		return unknown("zero_tick_delta")
	}
	for _, i := range []int{0, 1, 2, 5, 6} {
		execution.Add(&execution, &delta[i])
	}
	return CPUUtilization{State: "estimated", Continuity: "inferred", TotalTicks: total.String(), ExecutionTicks: execution.String(),
		IdleTicks: delta[3].String(), IOWaitTicks: delta[4].String(), StealTicks: delta[7].String(),
		ExecutionFraction: fractionOf(&execution, &total), IdleFraction: fractionOf(&delta[3], &total),
		IOWaitFraction: fractionOf(&delta[4], &total), StealFraction: fractionOf(&delta[7], &total)}
}

type NodeDirectionRates struct {
	DirectionRates
	Dropped CounterRate
}
type NodeInterfaceRates struct {
	// Exact name is the caller's byte string, using the same lossless
	// representation as the raw observation. Index reuse remains possible.
	Name                      string
	NameBytes                 []byte
	IfIndex                   *int
	State, Reason, Continuity string
	Ingress, Egress           NodeDirectionRates
}

func exactNativeText(text string, raw []byte) string {
	switch {
	case len(raw) > 0 && text == "" && !utf8.Valid(raw):
		return string(raw)
	case len(raw) == 0 && utf8.ValidString(text):
		return text
	default:
		return ""
	}
}
func exactInterfaceName(r NodeInterfaceReading) string {
	return exactNativeText(r.Name, r.NameBytes)
}
func nodeInterfaceIdentity(name string) NodeInterfaceRates {
	if utf8.ValidString(name) {
		return NodeInterfaceRates{Name: name}
	}
	return NodeInterfaceRates{NameBytes: []byte(name)}
}

// Index each retained inventory only once per endpoint of a pair;
// ambiguous raw identities are excluded even for independently valid
// counters, and the caller can cancel during a large inventory.
func nodeInterfaces(ctx context.Context, r ResourceReading[NodeNetworkReading]) (map[string]*NodeInterfaceReading, error) {
	out := map[string]*NodeInterfaceReading{}
	if !usableReading(r) || r.Value.Source != "linux_proc_net_dev" {
		return out, nil
	}
	names, indices := map[string]int{}, map[int]int{}
	for i := range r.Value.Interfaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		row := &r.Value.Interfaces[i]
		names[exactInterfaceName(*row)]++
		if row.IfIndex != nil {
			indices[*row.IfIndex]++
		}
	}
	for i := range r.Value.Interfaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		row := &r.Value.Interfaces[i]
		name := exactInterfaceName(*row)
		if name == "" || names[name] != 1 {
			continue
		}
		if row.IfIndex != nil && indices[*row.IfIndex] != 1 {
			continue
		}
		out[name] = row
	}
	return out, nil
}
func unknownNodeDirection(reason string) NodeDirectionRates {
	return NodeDirectionRates{DirectionRates: unknownDirection(reason), Dropped: CounterRate{State: "unknown", Reason: reason}}
}
func unavailableInterface(name, state, reason string) NodeInterfaceRates {
	out := nodeInterfaceIdentity(name)
	out.State, out.Reason, out.Continuity = state, reason, state
	out.Ingress, out.Egress = unknownNodeDirection(reason), unknownNodeDirection(reason)
	return out
}
func deriveNodeInterface(a, b *NodeInterfaceReading, name string, e *ElapsedBounds) NodeInterfaceRates {
	if a == nil || b == nil || (a.State != "observed" && a.State != "partial") || (b.State != "observed" && b.State != "partial") {
		return unavailableInterface(name, "unknown", "interface_reading_unverified")
	}
	if a.IfIndex == nil || b.IfIndex == nil || *a.IfIndex <= 0 || *b.IfIndex <= 0 || a.IdentityReason != "" || b.IdentityReason != "" {
		return unavailableInterface(name, "unknown", "interface_identity_unverified")
	}
	if *a.IfIndex != *b.IfIndex {
		return unavailableInterface(name, "discontinuity", "interface_index_changed")
	}
	out := nodeInterfaceIdentity(name)
	index := *b.IfIndex
	out.IfIndex, out.State, out.Reason, out.Continuity = &index, "unknown", "counters_unavailable", "unknown"
	reset := directionDecreased(a.Ingress.DirectionCounters, b.Ingress.DirectionCounters) ||
		directionDecreased(a.Egress.DirectionCounters, b.Egress.DirectionCounters) ||
		decreased(a.Ingress.Dropped, b.Ingress.Dropped) || decreased(a.Egress.Dropped, b.Egress.Dropped)
	direction := func(x, y NodeNetworkDirection) NodeDirectionRates {
		return NodeDirectionRates{DirectionRates: deriveDirection(x.DirectionCounters, y.DirectionCounters, e, reset), Dropped: deriveCounter(x.Dropped, y.Dropped, e, reset)}
	}
	out.Ingress, out.Egress = direction(a.Ingress, b.Ingress), direction(a.Egress, b.Egress)
	if reset {
		out.State, out.Reason, out.Continuity = "discontinuity", "counter_decreased_reset_or_wrap", "discontinuity"
	} else if anyRate(out.Ingress.DirectionRates) || anyRate(out.Egress.DirectionRates) || out.Ingress.Dropped.Delta != nil || out.Egress.Dropped.Delta != nil {
		out.State, out.Reason, out.Continuity = "estimated", "", "inferred"
	}
	return out
}

// NodeCounterInterval refers to exact input observations. An excluded
// pair exposes timing/provenance and reason, never an eligible estimate.
// Clock regression is diagnostic, not used as the elapsed denominator.
type NodeCounterInterval[T any] struct {
	From, To           int
	Elapsed            *ElapsedBounds
	Exclusion          string
	WallClockRegressed bool
	// Non-nil only when the time/lineage/domain coverage is qualified.
	// Individual readings can still be unknown or discontinuous.
	Reading *T
}
type NodeCounterHistory[T any] struct {
	Samples     []SampleDisposition
	Intervals   []NodeCounterInterval[T]
	RequestedNS int64
}
type NodeResourceHistory struct {
	queryRange *NodeCounterRange // private detached qualification scope
	Capacity   []NodeCapacitySnapshot
	CPU        *NodeCounterHistory[CPUUtilization]
	Network    *NodeCounterHistory[[]NodeInterfaceRates]
}

func nodeDomain(s NodeResourceEvidence, r NodeCounterRange, network bool) string {
	boot, mount, clock := observedIdentity(s.BootID), observedIdentity(s.MountNamespace), observedIdentity(s.TimeNamespace)
	if boot == "" || mount == "" || clock == "" {
		return "unknown"
	}
	if boot != r.BootID || mount != r.MountNamespace || clock != r.TimeNamespace {
		return "other"
	}
	if network {
		ns := observedIdentity(s.NetworkNamespace)
		if ns == "" {
			return "unknown"
		}
		if ns != r.NetworkNamespace {
			return "other"
		}
	}
	return "selected"
}
func nodeCounterTimeline[T any](ctx context.Context, samples []NodeResourceEvidence, r NodeCounterRange, network bool,
	derive func(a, b NodeResourceEvidence, e *ElapsedBounds) (T, error)) (*NodeCounterHistory[T], error) {
	positions := make([]nativeCounterPosition, len(samples))
	for i, s := range samples {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var w *BootTimeWindow
		// Even an unqualified reading with a retained valid window can
		// be intervening evidence; it does not supply a rate.
		if network {
			if s.Network.Value != nil {
				w = s.Network.Value.CounterWindow
			}
		} else if s.CPU.Value != nil {
			w = s.CPU.Value.CounterWindow
		}
		positions[i] = nativeCounterPosition{s.CounterSeries, s.CounterSequence, nodeDomain(s, r, network), w}
	}
	dispositions, pairs, err := nativeCounterPairs(ctx, positions)
	if err != nil {
		return nil, err
	}
	out := &NodeCounterHistory[T]{Samples: dispositions, Intervals: make([]NodeCounterInterval[T], len(pairs)), RequestedNS: r.UntilNS - r.FromNS}
	for i := range pairs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p := &pairs[i]
		a, b := positions[p.From], positions[p.To]
		v := &out.Intervals[i]
		v.From, v.To = p.From, p.To
		x, y := samples[p.From], samples[p.To]
		v.WallClockRegressed = x.ObservedAt.Before(x.StartedAt) || y.ObservedAt.Before(y.StartedAt) || y.ObservedAt.Before(x.ObservedAt)
		switch {
		case a.domain != "selected" || b.domain != "selected":
			p.Exclusion = "outside_clock_domain"
		case b.sequence-a.sequence != 1:
			p.Exclusion = "samples_not_adjacent"
		default:
			v.Elapsed = elapsedBounds(a.window, b.window)
			if v.Elapsed == nil {
				p.Exclusion = "counter_windows_unverified"
			} else {
				p.Timed = true
			}
		}
	}
	markNativeOverlap(positions, pairs)
	if err := markNativeIntervening(ctx, positions, pairs); err != nil {
		return nil, err
	}
	for i, p := range pairs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v := &out.Intervals[i]
		v.Exclusion = p.Exclusion
		if v.Exclusion == "" && (positions[p.From].window.StartNS < r.FromNS || positions[p.To].window.EndNS > r.UntilNS) {
			v.Exclusion = "outside_range_or_boundary"
		}
		if v.Exclusion == "" {
			reading, err := derive(samples[p.From], samples[p.To], v.Elapsed)
			if err != nil {
				return nil, err
			}
			v.Reading = &reading
		}
	}
	return out, ctx.Err()
}

// AnalyzeNodeResourceHistory uses one node/epoch's retained raw samples.
// All samples participate in native ordering, including older unqualified
// observations. Output aligns to the original snapshot, not receipt order.
// CPU and network windows and scope decisions are independent.
func AnalyzeNodeResourceHistory(ctx context.Context, samples []NodeResourceEvidence, r *NodeCounterRange) (NodeResourceHistory, error) {
	return analyzeNodeHistory(ctx, samples, r, true)
}

// AnalyzeRetainedNodeIntervals returns freshly derived intervals owned by
// the caller. Fleet views already project the required capacity readings.
// Preserve all acquisitions for ordering without deriving and cloning an
// additional full capacity timeline or exposing the sealed samples.
func AnalyzeRetainedNodeIntervals(ctx context.Context, src RetainedSnapshot[NodeResourceEvidence], r NodeCounterRange) (NodeResourceHistory, error) {
	if src.data == nil || !src.data.sealed {
		return NodeResourceHistory{}, errors.New("sealed node source snapshot required")
	}
	return analyzeNodeHistory(ctx, src.data.samples, &r, false)
}

func analyzeNodeHistory(ctx context.Context, samples []NodeResourceEvidence, r *NodeCounterRange, capacity bool) (NodeResourceHistory, error) {
	var out NodeResourceHistory
	if capacity {
		out.Capacity = make([]NodeCapacitySnapshot, len(samples))
	}
	if r != nil {
		if err := r.Validate(); err != nil {
			return NodeResourceHistory{}, err
		}
		query := r.Clone()
		out.queryRange = &query
		r = &query
	}
	for i, s := range samples {
		if err := ctx.Err(); err != nil {
			return NodeResourceHistory{}, err
		}
		if !validNodeScope(s) || s.Node != samples[0].Node || s.Epoch != samples[0].Epoch {
			return NodeResourceHistory{}, errors.New("mixed or invalid node history scope")
		}
		if capacity {
			out.Capacity[i] = DeriveNodeCapacity(s)
		}
	}
	if r == nil {
		return out, ctx.Err()
	}
	var err error
	out.CPU, err = nodeCounterTimeline(ctx, samples, *r, false, func(a, b NodeResourceEvidence, _ *ElapsedBounds) (CPUUtilization, error) {
		return deriveCPU(a.CPU, b.CPU), nil
	})
	if err != nil {
		return NodeResourceHistory{}, err
	}
	if len(r.Interfaces) > 0 {
		names := make([]string, 0, len(r.Interfaces))
		seen := map[string]bool{}
		for _, name := range r.Interfaces {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
		out.Network, err = nodeCounterTimeline(ctx, samples, *r, true, func(a, b NodeResourceEvidence, e *ElapsedBounds) ([]NodeInterfaceRates, error) {
			x, err := nodeInterfaces(ctx, a.Network)
			if err != nil {
				return nil, err
			}
			y, err := nodeInterfaces(ctx, b.Network)
			if err != nil {
				return nil, err
			}
			rates := make([]NodeInterfaceRates, 0, len(names))
			for _, name := range names {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				rates = append(rates, deriveNodeInterface(x[name], y[name], name, e))
			}
			return rates, nil
		})
		if err != nil {
			return NodeResourceHistory{}, err
		}
	}
	return out, ctx.Err()
}
