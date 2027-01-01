package controller

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestMonitoringInterfacePreview(t *testing.T) {
	a, b := monitoringTestNode(1, "boot-a"), monitoringTestNode(2, "boot-a")
	b.StartedAt = a.StartedAt.Add(10 * time.Second)
	b.ObservedAt = a.ObservedAt.Add(10 * time.Second)
	_, src := monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b}, []int{1, 11}, nil)
	first, _ := src.Reference(0)
	head, _ := src.Reference(1)
	for _, tc := range []struct {
		name   string
		trend  fleetTrend
		window time.Duration
		want   bool
	}{
		{"eligible", make(fleetTrend), time.Minute, true},
		{"window excludes start", make(fleetTrend), time.Second, false},
		{"inventory", nil, time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &NodeIntervalRates{At: head.ReceivedAt, History: make(map[int64]OverviewMinute), trend: tc.trend, window: tc.window}
			if _, err := fleetCPUProjection(t.Context(), src, head, r); err != nil {
				t.Fatal(err)
			}
			if (len(r.Interfaces) > 0) != tc.want {
				t.Fatalf("unexpected interfaces: %v", r.Interfaces)
			}
			if tc.want && (!r.From.Equal(first.ReceivedAt) || !r.Until.Equal(head.ReceivedAt)) {
				t.Fatal("receipt bounds lost")
			}
			blob, err := json.Marshal(r)
			if err != nil || bytes.Contains(blob, []byte("Interfaces")) || bytes.Contains(blob, []byte("From")) {
				t.Fatal("presentation fields exported", err)
			}
		})
	}
}
