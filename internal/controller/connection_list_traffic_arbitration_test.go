package controller

import (
	"context"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A competing interval can contain the displayed interval without either
// competing acquisition intersecting it. Receipt order is not native order.
func TestConnectionListTrafficOldEnclosingInterval(t *testing.T) {
	const resource = "stl:lnk_11111111111111111111111111111111"
	digest := protocol.Digest([]byte("spec"))
	expected := evidence.RuntimeExpectation{Node: "node-a", Epoch: "epoch-a", Resource: resource, Fence: 1, SpecSHA256: digest}
	sample := func(series string, seq uint64, start int64) evidence.ManagedLinkEvidence {
		return evidence.ManagedLinkEvidence{
			Node: expected.Node, Epoch: expected.Epoch, Resource: resource,
			CounterSeries: series, CounterSequence: seq, BootID: "boot", NetworkNamespace: "net:[3]",
			CounterWindow: &evidence.BootTimeWindow{StartNS: start * int64(time.Second), EndNS: (start + 1) * int64(time.Second)},
			StartedAt:     time.Unix(100+start, 0), ObservedAt: time.Unix(100+start, 1),
			LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(int64(1)), SpecSHA256: digest,
			Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
			Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")),
				Interface: "stl-fixture", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(seq * 100)},
				Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
		}
	}
	samples, received := make([]evidence.ManagedLinkEvidence, 300), make([]int, 300)
	for i := range samples {
		samples[i], received[i] = sample("selected", uint64(i+1), int64(i+1)*10), i+2
	}
	check := func(want string) {
		t.Helper()
		_, src := monitoringTestSource(t, resource, samples, received, nil)
		got, err := connectionListTrafficRate(context.Background(), src, expected)
		if err != nil || got.State != want {
			t.Fatalf("traffic=%+v err=%v, want %s", got, err, want)
		}
	}
	check("observed")

	// Both acquisitions arrived before the other 300, yet their native
	// interval encloses the last pair (2990..3001).
	samples = append(samples, sample("competing", 1, 2980), sample("competing", 2, 3010))
	received = append(received, 0, 1)
	check("unavailable")

	// A duplicate native sequence makes the competing pair ambiguous, so
	// neither duplicate supplies an interval; its windows remain outside.
	samples = append(samples, sample("competing", 1, 2980))
	received = append(received, -1)
	check("observed")
}
