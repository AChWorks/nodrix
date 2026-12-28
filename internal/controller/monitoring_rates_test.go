package controller

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func monitoringTestSource[T evidence.TelemetrySample](t *testing.T, resource string, samples []T, received []int, page []int) (MonitoringRates, evidence.RetainedSnapshot[T]) {
	t.Helper()
	const node, epoch = "node-a", "epoch-a"
	b := evidence.NewRetainedBuilder[T](node, epoch, resource)
	rows := make([]TelemetryHistoryRow, len(samples))
	for i, s := range samples {
		raw, e := json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		ref := CounterObservationRef{Stream: "fixture", Sequence: int64(i + 1), PayloadSHA256: protocol.Digest(raw), ReceivedAt: time.Unix(int64(1000+received[i]), 0).UTC()}
		if e = b.Append(ref, raw); e != nil {
			t.Fatal(e)
		}
		rows[i] = TelemetryHistoryRow{Stream: ref.Stream, Sequence: ref.Sequence, ReceivedAt: ref.ReceivedAt, Resource: resource, PayloadSHA256: ref.PayloadSHA256, Payload: raw}
	}
	out := MonitoringRates{Page: TelemetryHistoryPage{Node: node, Epoch: epoch}, Resource: resource}
	for _, i := range page {
		out.Page.Observations = append(out.Page.Observations, rows[i])
	}
	return out, b.Seal()
}

func monitoringTestNode(seq uint64, boot string) evidence.NodeResourceEvidence {
	// Receipt/wall-clock order is intentionally unrelated to native order.
	n := int64(seq) * int64(10*time.Second)
	ticks := seq * 10
	return evidence.NodeResourceEvidence{
		Node: "node-a", Epoch: "epoch-a", Resource: protocol.TelemetryNodeResource,
		CounterSeries: "fixture-native-" + boot, CounterSequence: seq,
		StartedAt: time.Unix(100-int64(seq), 0), ObservedAt: time.Unix(100-int64(seq), 1),
		BootID: fleetReading(boot), MountNamespace: fleetReading("mnt:[1]"), TimeNamespace: fleetReading("time:[2]"), NetworkNamespace: fleetReading("net:[3]"),
		CPU: fleetReading(evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: fleetPtr(uint64(1)), LogicalCPUIDs: []uint64{0},
			CounterWindow: &evidence.BootTimeWindow{StartNS: n, EndNS: n + int64(time.Second)}, User: fleetPtr(ticks), Nice: fleetPtr(ticks), System: fleetPtr(ticks), Idle: fleetPtr(ticks), IOWait: fleetPtr(ticks), IRQ: fleetPtr(ticks), SoftIRQ: fleetPtr(ticks), Steal: fleetPtr(ticks)}),
		Network: fleetReading(evidence.NodeNetworkReading{Source: "linux_proc_net_dev", CounterWindow: &evidence.BootTimeWindow{StartNS: n + int64(2*time.Second), EndNS: n + int64(3*time.Second)}, Interfaces: []evidence.NodeInterfaceReading{{Name: "eth-fixture", IfIndex: fleetPtr(3), State: "observed", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(seq * 1000)}}, Egress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}}}}}),
	}
}

func TestMonitoringNativeRatesProjection(t *testing.T) {
	ctx := context.Background()
	a, b, c, d := monitoringTestNode(1, "boot-a"), monitoringTestNode(2, "boot-a"), monitoringTestNode(4, "boot-a"), monitoringTestNode(1, "boot-b")
	// The predecessor arrives AFTER its successor, and is not on this page.
	out, src := monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{b, c, a, d}, []int{1, 2, 3, 4}, []int{0, 1, 3})
	got, e := projectNodeMonitoringRates(ctx, out, src, historyScope{}, 0)
	if e != nil {
		t.Fatal(e)
	}
	if got.State != "historical" || len(got.Rows) != 3 {
		t.Fatal(got.State, len(got.Rows))
	}
	x := got.Rows[0]
	if x.CPU.Reading == nil || x.CPU.Reading.ExecutionFraction == nil || *x.CPU.Reading.ExecutionFraction != .625 || !x.CPU.WallClockRegressed || x.CPU.From.Sequence != 3 || x.CPU.Elapsed.EstimateNS != int64(10*time.Second) {
		t.Fatalf("CPU qualification %+v", x.CPU)
	}
	if x.Network.Reading == nil {
		t.Fatal("missing qualified interface", x.Network)
	}
	r := (*x.Network.Reading)[0]
	if r.Ingress.Bytes.PerSecond == nil || *r.Ingress.Bytes.PerSecond != 100 || r.Egress.Bytes.PerSecond == nil || *r.Egress.Bytes.PerSecond != 0 {
		t.Fatal(r)
	}
	if got.Rows[1].CPU.Reading != nil || got.Rows[1].CPU.Reason != "samples_not_adjacent" || got.Rows[2].CPU.Reading != nil || got.Rows[2].CPU.Reason != "outside_clock_domain" {
		t.Fatal("gap or other domain qualified")
	}
	filtered, e := projectNodeMonitoringRates(ctx, out, src, historyScope{Until: time.Unix(1003, 0)}, 0)
	if e != nil {
		t.Fatal(e)
	}
	if v := filtered.Rows[0].CPU; v.Reading != nil || v.From != nil || v.Reason != "outside_receipt_window" {
		t.Fatal("receipt boundary invented estimate", v)
	}
	// Competing acquisition outside the displayed page invalidates the
	// otherwise adjacent interval. Never analyze only the current page.
	conflict := monitoringTestNode(1, "boot-a")
	conflict.CounterSeries = "competing-native"
	conflict.CPU.Value.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(14 * time.Second), EndNS: int64(15 * time.Second)}
	conflict.Network.Value.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(16 * time.Second), EndNS: int64(17 * time.Second)}
	out, src = monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b, conflict}, []int{1, 2, 50}, []int{1})
	got, e = projectNodeMonitoringRates(ctx, out, src, historyScope{}, 0)
	if e != nil || got.Rows[0].CPU.Reading != nil || got.Rows[0].Network.Reading != nil {
		t.Fatal("ignored intervening acquisition", got, e)
	}
}

func TestMonitoringLinkRatesProjection(t *testing.T) {
	const resource = "stl:lnk_11111111111111111111111111111111"
	sample := func(seq uint64, bytes uint64) evidence.ManagedLinkEvidence {
		n := int64(seq) * int64(10*time.Second)
		return evidence.ManagedLinkEvidence{Node: "node-a", Epoch: "epoch-a", Resource: resource, CounterSeries: "fixture-link", CounterSequence: seq,
			BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: n, EndNS: n + int64(time.Second)},
			StartedAt: time.Unix(100+int64(seq), 0), ObservedAt: time.Unix(100+int64(seq), 1),
			LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(int64(1)), SpecSHA256: protocol.Digest([]byte("spec")), Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-fixture", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(bytes)}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}}}
	}
	out, src := monitoringTestSource(t, resource, []evidence.ManagedLinkEvidence{sample(1, 100), sample(2, 1100), sample(3, 5)}, []int{1, 2, 3}, []int{1, 2})
	got, e := projectLinkMonitoringRates(context.Background(), out, src, historyScope{}, 0)
	if e != nil {
		t.Fatal(e)
	}
	r := got.Rows[0].Link
	if r.Reading == nil || r.Reading.Ingress.Bytes.PerSecond == nil || *r.Reading.Ingress.Bytes.PerSecond != 100 || *r.Reading.Egress.Bytes.PerSecond != 0 || r.From.Sequence != 1 {
		t.Fatal(r)
	}
	if got.Rows[0].LinkIdentity == nil || got.Rows[0].LinkPreviousIdentity == nil ||
		*got.Rows[0].LinkIdentity.Fence != 1 || *got.Rows[0].LinkPreviousIdentity.Fence != 1 ||
		got.Rows[0].LinkPreviousIdentity.SpecSHA256 != protocol.Digest([]byte("spec")) {
		t.Fatal("missing exact identity for off-page predecessor")
	}
	if v := got.Rows[1].Link; v.Reading != nil || v.Reason != "counter_decreased_reset_or_wrap" {
		t.Fatal("reset qualified", v)
	}
	// A wrong retained digest cannot be silently associated with a page.
	out.Page.Observations[0].PayloadSHA256 = protocol.Digest([]byte("wrong"))
	if _, e = projectLinkMonitoringRates(context.Background(), out, src, historyScope{}, 0); e == nil {
		t.Fatal("wrong page digest accepted")
	}
}
