package controller

import (
	"context"
	"net/url"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type CapacityObservation struct {
	Stream       string                        `json:"stream"`
	Sequence     int64                         `json:"sequence"`
	ObservedAt   time.Time                     `json:"observed_at"`
	ReceivedAt   time.Time                     `json:"received_at"`
	MemoryState  string                        `json:"memory_state"`
	CPUState     string                        `json:"cpu_state"`
	NetworkState string                        `json:"network_state"`
	Capacity     evidence.NodeCapacitySnapshot `json:"capacity"`
	Filesystems  []string                      `json:"filesystems"`
}
type CapacityPage struct {
	Node         string                `json:"node"`
	Epoch        string                `json:"epoch"`
	Observations []CapacityObservation `json:"observations"`
	NextCursor   string                `json:"next_cursor,omitempty"`
}

// ListCapacityObservations uses the same retained-history verification and
// native gauge derivation as the analytical consumers. No fabricated rates.
func (s *Store) ListCapacityObservations(ctx context.Context, node, raw string) (CapacityPage, error) {
	q, err := historyValues(raw, "cursor", "limit", "from", "until", "order")
	if err != nil {
		return CapacityPage{}, err
	}
	q.Set("resource", protocol.TelemetryNodeResource)
	q.Set("basis", "received")
	page, err := s.historyPage(ctx, node, q.Encode())
	if err != nil {
		return CapacityPage{}, err
	}
	out := CapacityPage{Node: node, Epoch: page.Epoch, NextCursor: page.NextCursor, Observations: []CapacityObservation{}}
	for _, row := range page.Observations {
		sample, e := evidence.DecodeRetainedObservation[evidence.NodeResourceEvidence](node, page.Epoch, row.Resource, evidence.ObservationRef{Stream: row.Stream, Sequence: row.Sequence, ReceivedAt: row.ReceivedAt, PayloadSHA256: row.PayloadSHA256}, row.Payload)
		if e != nil {
			return CapacityPage{}, e
		}
		v := capacityObservation(sample, evidence.ObservationRef{Stream: row.Stream, Sequence: row.Sequence, ReceivedAt: row.ReceivedAt})
		out.Observations = append(out.Observations, v)
	}
	return out, nil
}

func capacityObservation(sample evidence.NodeResourceEvidence, ref evidence.ObservationRef) CapacityObservation {
	v := CapacityObservation{Stream: ref.Stream, Sequence: ref.Sequence, ObservedAt: sample.ObservedAt, ReceivedAt: ref.ReceivedAt, MemoryState: sample.Memory.State, CPUState: sample.CPU.State, NetworkState: sample.Network.State, Capacity: evidence.DeriveNodeCapacity(sample), Filesystems: []string{}}
	for _, fs := range sample.Filesystems {
		path := fs.Path
		if path == "" {
			path = "[non-UTF-8 path]"
		}
		v.Filesystems = append(v.Filesystems, path)
	}
	return v
}

func (s *Store) ListTelemetryHistory(ctx context.Context, node string, q url.Values) (TelemetryHistoryPage, error) {
	return s.historyPage(ctx, node, q.Encode())
}
