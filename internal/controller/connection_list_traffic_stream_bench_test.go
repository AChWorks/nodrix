package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// This isolates decoding and qualification from PostgreSQL and network costs.
// Input bytes are prepared before timing; B/op is total allocation, not peak.
func BenchmarkConnectionListTrafficStream(b *testing.B) {
	for _, members := range []int{1, 8} {
		for _, history := range []int{256, 1024} {
			b.Run(fmt.Sprintf("members=%d/history=%d", members, history), func(b *testing.B) {
				type observation struct {
					ref CounterObservationRef
					raw []byte
				}
				type resource struct {
					key      accessPair
					expected evidence.RuntimeExpectation
					samples  []observation
				}
				input := make([]resource, members)
				var bytes int64
				digest := protocol.Digest([]byte("spec"))
				for i := range input {
					key := accessPair{fmt.Sprintf("node-%d", i), fmt.Sprintf("stl:lnk_%032x", i+1)}
					input[i] = resource{key: key, expected: evidence.RuntimeExpectation{Node: key.Node, Epoch: "epoch-a", Resource: key.Resource, Fence: 1, SpecSHA256: digest}, samples: make([]observation, history)}
					for j := range input[i].samples {
						seq := uint64(j + 1)
						n := int64(seq) * int64(10*time.Second)
						sample := evidence.ManagedLinkEvidence{
							Node: key.Node, Epoch: "epoch-a", Resource: key.Resource, CounterSeries: "bench", CounterSequence: seq,
							BootID: "boot", NetworkNamespace: "net:[3]", CounterWindow: &evidence.BootTimeWindow{StartNS: n, EndNS: n + int64(time.Second)},
							StartedAt: time.Unix(100+int64(seq), 0), ObservedAt: time.Unix(100+int64(seq), 1),
							LocalState: "verified", PeerState: "unmeasured", Fence: fleetPtr(int64(1)), SpecSHA256: digest, Backend: "gre", Local: "192.0.2.1/30", Peer: "192.0.2.2/30",
							Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("artifact")), Interface: "stl-bench", IfIndex: 4, Ingress: engine.DirectionCounters{Bytes: fleetPtr(seq * 100)}, Egress: engine.DirectionCounters{Bytes: fleetPtr(uint64(0))}},
						}
						raw, err := json.Marshal(sample)
						if err != nil {
							b.Fatal(err)
						}
						bytes += int64(len(raw))
						input[i].samples[j] = observation{raw: raw, ref: CounterObservationRef{Stream: "bench", Sequence: int64(seq), ReceivedAt: time.Unix(1000+int64(seq), 0), PayloadSHA256: protocol.Digest(raw)}}
					}
				}
				run := func() error {
					entries := make([]ConnectionListTraffic, members)
					targets := make(map[accessPair][]connectionListTrafficTarget, members)
					for j, item := range input {
						targets[item.key] = []connectionListTrafficTarget{{entry: &entries[j], expected: item.expected}}
					}
					stream := connectionListTrafficStream{ctx: context.Background(), epoch: "epoch-a", targets: targets}
					for _, item := range input {
						for _, sample := range item.samples {
							if err := stream.append(item.key, sample.ref, sample.raw); err != nil {
								return err
							}
						}
					}
					if err := stream.finish(); err != nil {
						return err
					}
					for _, entry := range entries {
						if entry.State != "observed" || entry.Ingress == nil || *entry.Ingress != 10 {
							return fmt.Errorf("unexpected rate: %+v", entry)
						}
					}
					return nil
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := run(); err != nil {
						b.Fatal(err)
					}
				}
				b.StopTimer()
				peak, err := sampledListLivePeak(run)
				if err != nil {
					b.Fatal(err)
				}
				runtime.KeepAlive(input)
				b.ReportMetric(float64(peak), "sampled-live-peak-delta-B")
				b.ReportMetric(float64(members*history), "rows/op")
				b.ReportMetric(float64(bytes), "payload-B/op")
			})
		}
	}
}
