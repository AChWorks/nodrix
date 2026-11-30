package evidence

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func nodePtr[T any](v T) *T { return &v }
func nodeObserved[T any](v T) ResourceReading[T] {
	return ResourceReading[T]{State: "observed", Value: &v}
}

const nodeSecond = int64(time.Second)

func testNodeRange() NodeCounterRange {
	return NodeCounterRange{BootID: "boot", MountNamespace: "mnt:[2]", TimeNamespace: "time:[3]", NetworkNamespace: "net:[4]", FromNS: 0, UntilNS: 100 * nodeSecond, Interfaces: []string{"eth0", "lo"}}
}
func testNodeSample(seq uint64, start int64) NodeResourceEvidence {
	r := testNodeRange()
	tick := uint64(100 + seq*10)
	// Eight fields advance by ten; guest advances by five but is
	// already counted in user/nice. Exact uint64 byte subtraction.
	window := func(offset int64) *BootTimeWindow {
		return &BootTimeWindow{StartNS: start + offset, EndNS: start + offset + nodeSecond}
	}
	return NodeResourceEvidence{Node: "node-a", Epoch: "epoch-a", Resource: protocol.TelemetryNodeResource, CounterSeries: "native", CounterSequence: seq,
		StartedAt: time.Unix(100-int64(seq), 0), ObservedAt: time.Unix(100-int64(seq), 1),
		BootID: nodeObserved(r.BootID), MountNamespace: nodeObserved(r.MountNamespace), TimeNamespace: nodeObserved(r.TimeNamespace), NetworkNamespace: nodeObserved(r.NetworkNamespace),
		CPU: nodeObserved(NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: nodePtr(uint64(2)), LogicalCPUIDs: []uint64{0, 8}, CounterWindow: window(0),
			User: nodePtr(tick), Nice: nodePtr(tick), System: nodePtr(tick), Idle: nodePtr(tick), IOWait: nodePtr(tick), IRQ: nodePtr(tick), SoftIRQ: nodePtr(tick), Steal: nodePtr(tick), Guest: nodePtr(tick / 2), GuestNice: nodePtr(tick / 2)}),
		Memory: nodeObserved(NodeMemoryReading{Source: "linux_proc_meminfo", Total: nodePtr(uint64(100)), Available: nodePtr(uint64(70)), Free: nodePtr(uint64(20)), SwapTotal: nodePtr(uint64(0)), SwapFree: nodePtr(uint64(0))}),
		Network: nodeObserved(NodeNetworkReading{Source: "linux_proc_net_dev", CounterWindow: window(2 * nodeSecond), Interfaces: []NodeInterfaceReading{
			{Name: "eth0", IfIndex: nodePtr(5), State: "observed", Ingress: NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: nodePtr(uint64(math.MaxUint64 - 1000 + seq*100)), Packets: nodePtr(seq * 10)}, Dropped: nodePtr(seq)}, Egress: NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: nodePtr(uint64(0))}}},
			{Name: "lo", IfIndex: nodePtr(1), State: "observed", Ingress: NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: nodePtr(uint64(0))}}, Egress: NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: nodePtr(uint64(0))}}},
		}}),
		Filesystems: []NodeFilesystemObservation{{Path: "/fs", Reading: nodeObserved(NodeFilesystemReading{Source: "linux_statfs", Blocks: 100, FreeBlocks: 40, AvailableBlocks: 30, FragmentBytes: nodePtr(uint64(4096)), TotalBytes: nodePtr(uint64(409600)), FreeBytes: nodePtr(uint64(163840)), AvailableBytes: nodePtr(uint64(122880))})}},
	}
}
func nodeHistory(t *testing.T, samples ...NodeResourceEvidence) NodeResourceHistory {
	t.Helper()
	r := testNodeRange()
	v, err := AnalyzeNodeResourceHistory(context.Background(), samples, &r)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNodeCapacitySemantics(t *testing.T) {
	s := testNodeSample(1, 0)
	v := DeriveNodeCapacity(s)
	if v.MemoryUnavailable.UsedFraction == nil || *v.MemoryUnavailable.UsedFraction != .3 || *v.MemoryUnavailable.UsedBytes != 30 || v.SwapUsed.State != "not_applicable" || v.SwapUsed.UsedFraction != nil {
		t.Fatal(v)
	}
	fs := v.Filesystems[0]
	if fs.Used.UsedFraction == nil || *fs.Used.UsedFraction != .6 || *fs.Unavailable.UsedFraction != .7 {
		t.Fatal(fs)
	}
	// Historical data needs no rate lineage to retain a valid capacity gauge.
	s.CounterSeries = ""
	s.CounterSequence = 0
	s.Memory.State = "partial"
	s.Memory.Value.Available = nil
	s.Filesystems[0].Reading.Value.AvailableBlocks = 50
	v = DeriveNodeCapacity(s)
	if v.MemoryUnavailable.State != "unknown" || v.SwapUsed.State != "not_applicable" || v.Filesystems[0].Used.State != "observed" || v.Filesystems[0].Unavailable.State != "unknown" {
		t.Fatal(v)
	}
	s.Memory.Value.Available = nodePtr(uint64(101))
	v = DeriveNodeCapacity(s)
	if v.MemoryUnavailable.Reason != "inconsistent_capacity" {
		t.Fatal(v)
	}
	s.MountNamespace.State = "unknown"
	v = DeriveNodeCapacity(s)
	if v.Filesystems[0].Used.UsedFraction != nil || v.SwapUsed.Reason != "measurement_scope_unverified" {
		t.Fatal(v)
	}
	s = testNodeSample(1, 0)
	s.Filesystems[0].Reading.Value.TotalBytes = nodePtr(uint64(1))
	if v = DeriveNodeCapacity(s); v.Filesystems[0].Used.State != "unknown" {
		t.Fatal(v)
	}
}

func TestNodeHistoryQualifiedIntervals(t *testing.T) {
	a, b, c := testNodeSample(1, 0), testNodeSample(2, 5*nodeSecond), testNodeSample(3, 10*nodeSecond)
	// Network acquisition interval differs from CPU and is not the
	// wall/whole-observation elapsed time.
	b.Network.Value.CounterWindow = &BootTimeWindow{StartNS: 9 * nodeSecond, EndNS: 10 * nodeSecond}
	v := nodeHistory(t, c, a, b)
	if len(v.CPU.Intervals) != 2 || v.CPU.Intervals[0].From != 1 || v.CPU.Intervals[0].To != 2 || !v.CPU.Intervals[0].WallClockRegressed {
		t.Fatal(v.CPU)
	}
	x := v.CPU.Intervals[0]
	if x.Reading == nil || x.Reading.State != "estimated" || x.Reading.Continuity != "inferred" || x.Reading.TotalTicks != "80" || x.Reading.ExecutionTicks != "50" || *x.Reading.ExecutionFraction != .625 || *x.Reading.IdleFraction != .125 || *x.Reading.IOWaitFraction != .125 || *x.Reading.StealFraction != .125 || x.Elapsed.EstimateNS != 5*nodeSecond {
		t.Fatal(x)
	}
	y := v.Network.Intervals[0]
	if y.Reading == nil || y.Elapsed.EstimateNS != 7*nodeSecond {
		t.Fatal(y)
	}
	n := (*y.Reading)[0]
	if n.State != "estimated" || n.Continuity != "inferred" || *n.Ingress.Bytes.Delta != 100 || *n.Ingress.Bytes.PerSecond != 100.0/7 || *n.Ingress.Bytes.MinPerSecond != 12.5 || *n.Ingress.Bytes.MaxPerSecond != 100.0/6 || *n.Ingress.Dropped.Delta != 1 || n.Ingress.Errors.Delta != nil || *n.Egress.Bytes.Delta != 0 {
		t.Fatal(n)
	}
	if (*y.Reading)[1].State != "estimated" {
		t.Fatal("zero counters are measured values")
	}
	r := testNodeRange()
	r.UntilNS = 6 * nodeSecond
	v2, err := AnalyzeNodeResourceHistory(context.Background(), []NodeResourceEvidence{a, b}, &r)
	if err != nil || v2.CPU.Intervals[0].Reading == nil || v2.Network.Intervals[0].Exclusion != "outside_range_or_boundary" || v2.Network.Intervals[0].Reading != nil {
		t.Fatal(v2, err)
	}
}

func TestNodeHistoryUnqualifiedCases(t *testing.T) {
	for _, tc := range []struct {
		name         string
		change       func(*NodeResourceEvidence, *NodeResourceEvidence)
		cpu, network string
	}{
		{"legacy", func(a, b *NodeResourceEvidence) {
			a.CPU.Value.LogicalCPUIDs = nil
			a.Network.Value.Interfaces[0].IfIndex = nil
		}, "cpu_set_unverified", "interface_identity_unverified"},
		{"cpu same count changed ids", func(a, b *NodeResourceEvidence) { b.CPU.Value.LogicalCPUIDs = []uint64{0, 9} }, "cpu_set_changed", ""},
		{"iowait decrease", func(a, b *NodeResourceEvidence) { b.CPU.Value.IOWait = nodePtr(uint64(1)) }, "cpu_counter_decreased", ""},
		{"missing tick", func(a, b *NodeResourceEvidence) { b.CPU.Value.System = nil }, "cpu_counter_unavailable", ""},
		{"guest inconsistent", func(a, b *NodeResourceEvidence) { b.CPU.Value.Guest = nodePtr(uint64(500)) }, "guest_accounting_inconsistent", ""},
		{"index changed", func(a, b *NodeResourceEvidence) { b.Network.Value.Interfaces[0].IfIndex = nodePtr(6) }, "", "interface_index_changed"},
		{"duplicate index", func(a, b *NodeResourceEvidence) { b.Network.Value.Interfaces[1].IfIndex = nodePtr(5) }, "", "interface_reading_unverified"},
		{"missing interface", func(a, b *NodeResourceEvidence) { b.Network.Value.Interfaces = b.Network.Value.Interfaces[1:] }, "", "interface_reading_unverified"},
		{"reset sibling", func(a, b *NodeResourceEvidence) { b.Network.Value.Interfaces[0].Ingress.Dropped = nodePtr(uint64(0)) }, "", "counter_decreased_reset_or_wrap"},
		{"unknown state", func(a, b *NodeResourceEvidence) { b.CPU.State = "unknown"; b.Network.State = "unknown" }, "cpu_reading_unverified", "interface_reading_unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := testNodeSample(1, 0), testNodeSample(2, 5*nodeSecond)
			tc.change(&a, &b)
			v := nodeHistory(t, a, b)
			x := v.CPU.Intervals[0].Reading
			y := (*v.Network.Intervals[0].Reading)[0]
			if x == nil || x.Reason != tc.cpu || y.Reason != tc.network {
				t.Fatal(x, y)
			}
			if tc.cpu != "" && x.ExecutionFraction != nil || tc.network != "" && y.Ingress.Bytes.Delta != nil {
				t.Fatal("unqualified rate emitted")
			}
		})
	}
	// Wide aggregate delta > uint64; exact ratio and decimal total.
	a, b := testNodeSample(1, 0), testNodeSample(2, 5*nodeSecond)
	x, y := a.CPU.Value, b.CPU.Value
	for _, r := range []*NodeCPUReading{x, y} {
		r.Guest = nil
		r.GuestNice = nil
	}
	for _, p := range cpuFields(x) {
		*p = 0
	}
	for _, p := range cpuFields(y) {
		*p = math.MaxUint64
	}
	v := nodeHistory(t, a, b)
	cpu := v.CPU.Intervals[0].Reading
	if cpu.TotalTicks != "147573952589676412920" || *cpu.ExecutionFraction != .625 {
		t.Fatal(cpu)
	}
}

func TestNodeHistoryGapsAndCompetingAcquisitions(t *testing.T) {
	a, b, c := testNodeSample(1, 0), testNodeSample(2, 5*nodeSecond), testNodeSample(3, 10*nodeSecond)
	v := nodeHistory(t, c, a)
	if v.CPU.Intervals[0].Reading != nil || v.CPU.Intervals[0].Exclusion != "samples_not_adjacent" {
		t.Fatal(v.CPU)
	}
	v = nodeHistory(t, c, a, b)
	if v.CPU.Intervals[0].Reading == nil || v.CPU.Intervals[1].Reading == nil {
		t.Fatal(v.CPU)
	}
	legacy := testNodeSample(9, 3*nodeSecond)
	legacy.CounterSeries = ""
	legacy.CounterSequence = 0
	// Legacy timing can invalidate only the CPU span, not the
	// disjoint network span. It cannot itself produce an interval.
	legacy.Network.Value.CounterWindow = nil
	v = nodeHistory(t, a, b, c, legacy)
	if v.CPU.Intervals[0].Exclusion != "intervening_acquisition_evidence" || v.CPU.Intervals[0].Reading != nil || v.CPU.Intervals[1].Reading == nil || v.Network.Intervals[0].Reading == nil || v.CPU.Samples[3].Predecessor != "no_lineage" {
		t.Fatal(v)
	}
	v = nodeHistory(t, a, b, b, c)
	if len(v.CPU.Intervals) != 0 || v.CPU.Samples[1].Predecessor != "ambiguous" || v.CPU.Samples[3].Predecessor != "ambiguous" {
		t.Fatal(v.CPU)
	}
	b.NetworkNamespace = nodeObserved("net:[other]")
	v = nodeHistory(t, a, b)
	if v.CPU.Intervals[0].Reading == nil || v.Network.Intervals[0].Exclusion != "outside_clock_domain" {
		t.Fatal(v)
	}
	b.TimeNamespace.State = "unknown"
	v = nodeHistory(t, a, b)
	if v.CPU.Intervals[0].Exclusion != "outside_clock_domain" {
		t.Fatal(v.CPU)
	}
	b = testNodeSample(2, 0)
	v = nodeHistory(t, a, b)
	if v.CPU.Intervals[0].Exclusion != "counter_windows_unverified" {
		t.Fatal(v.CPU)
	}
	// Different series with instantaneous endpoints exactly coinciding
	// must not evade strict-intersection overlap detection.
	b = testNodeSample(2, 5*nodeSecond)
	x, y := testNodeSample(1, 0), testNodeSample(2, 5*nodeSecond)
	x.CounterSeries = "other"
	y.CounterSeries = "other"
	for _, s := range []*NodeResourceEvidence{&a, &b, &x, &y} {
		s.CPU.Value.CounterWindow.EndNS = s.CPU.Value.CounterWindow.StartNS
	}
	v = nodeHistory(t, a, b, x, y)
	for _, i := range v.CPU.Intervals {
		if i.Exclusion != "overlapping_intervals" || i.Reading != nil {
			t.Fatal(i)
		}
	}
	r := testNodeRange()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := AnalyzeNodeResourceHistory(ctx, []NodeResourceEvidence{a, b}, &r); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	b.Node = "other"
	if _, err := AnalyzeNodeResourceHistory(context.Background(), []NodeResourceEvidence{a, b}, &r); err == nil {
		t.Fatal("mixed scope")
	}
}
