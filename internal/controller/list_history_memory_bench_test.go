package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// This is a sampled live-heap high water mark, not total allocations or an
// exact peak. Forced concurrent GCs perturb timing and may miss short-lived
// objects. Prepared inputs are included in the baseline. PostgreSQL and the
// complete page are not measured here.
func sampledListLivePeak(run func() error) (uint64, error) {
	runtime.GC()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	baseline, peak := mem.HeapAlloc, mem.HeapAlloc
	done := make(chan error, 1)
	go func() { done <- run() }()
	for {
		runtime.GC()
		runtime.ReadMemStats(&mem)
		if mem.HeapAlloc > peak {
			peak = mem.HeapAlloc
		}
		select {
		case err := <-done:
			return peak - baseline, err
		default:
		}
	}
}

func BenchmarkFleetCPUStream(b *testing.B) {
	for _, nodes := range []int{1, 8} {
		for _, history := range []int{256, 1024} {
			b.Run(fmt.Sprintf("nodes=%d/history=%d", nodes, history), func(b *testing.B) {
				type observation struct {
					ref CounterObservationRef
					raw []byte
				}
				type nodeHistory struct {
					node    string
					samples []observation
				}
				input := make([]nodeHistory, nodes)
				var bytes int64
				for i := range input {
					input[i] = nodeHistory{node: fmt.Sprintf("node-%d", i), samples: make([]observation, history)}
					for j := range input[i].samples {
						sample := monitoringTestNode(uint64(j+1), fmt.Sprintf("boot-%d", i))
						sample.Node = input[i].node
						raw, err := json.Marshal(sample)
						if err != nil {
							b.Fatal(err)
						}
						bytes += int64(len(raw))
						input[i].samples[j] = observation{raw: raw, ref: CounterObservationRef{Stream: "bench", Sequence: int64(j + 1), ReceivedAt: time.Unix(int64(1000+j), 0), PayloadSHA256: protocol.Digest(raw)}}
					}
				}
				run := func() error {
					entries := make(map[string]*NodeFleetEntry, nodes)
					heads := make(map[string]CounterObservationRef, nodes)
					for _, item := range input {
						entries[item.node] = &NodeFleetEntry{CPU: &NodeFleetCPU{}}
						heads[item.node] = item.samples[len(item.samples)-1].ref
					}
					stream := fleetCPUStream{ctx: context.Background(), epoch: "epoch-a", entries: entries, heads: heads}
					for _, item := range input {
						for _, sample := range item.samples {
							if err := stream.append(item.node, sample.ref, sample.raw); err != nil {
								return err
							}
						}
					}
					if err := stream.finish(); err != nil {
						return err
					}
					for _, item := range input {
						fraction := entries[item.node].CPU.Fraction
						if fraction == nil || *fraction != .625 {
							return fmt.Errorf("unexpected CPU for %s: %v", item.node, fraction)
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
				b.ReportMetric(float64(nodes*history), "rows/op")
				b.ReportMetric(float64(bytes), "payload-B/op")
			})
		}
	}
}
