package controller

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFleetCPUQualifiedInterval(t *testing.T) {
	ctx := context.Background()
	a, b := monitoringTestNode(1, "boot-a"), monitoringTestNode(2, "boot-a")
	_, src := monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b}, []int{1, 2}, nil)
	head, _ := src.Reference(1)
	got, err := fleetCPUProjection(ctx, src, head)
	if err != nil || got == nil || *got != .625 {
		t.Fatalf("qualified interval: %v, %v", got, err)
	}
	first, _ := src.Reference(0)
	if got, err = fleetCPUProjection(ctx, src, first); err != nil || got != nil {
		t.Fatalf("single sample produced estimate: %v, %v", got, err)
	}
	head.PayloadSHA256 = protocol.Digest([]byte("different"))
	if got, err = fleetCPUProjection(ctx, src, head); err != nil || got != nil {
		t.Fatalf("mismatched selected observation produced estimate: %v, %v", got, err)
	}
	conflict := monitoringTestNode(1, "boot-a")
	conflict.CounterSeries = "competing-native"
	conflict.CPU.Value.CounterWindow = &evidence.BootTimeWindow{StartNS: 14_000_000_000, EndNS: 15_000_000_000}
	_, src = monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b, conflict}, []int{1, 2, 3}, nil)
	head, _ = src.Reference(1)
	if got, err = fleetCPUProjection(ctx, src, head); err != nil || got != nil {
		t.Fatalf("competing acquisition produced estimate: %v, %v", got, err)
	}
}
