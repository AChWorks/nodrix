package controller

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type fleetCPUCountingTx struct {
	pgx.Tx
	queries, historyRows int
}

type fleetCPUCountingRows struct {
	pgx.Rows
	count *int
}

func (r *fleetCPUCountingRows) Next() bool {
	ok := r.Rows.Next()
	if ok {
		(*r.count)++
	}
	return ok
}

func (tx *fleetCPUCountingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.queries++
	rows, err := tx.Tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if strings.Contains(sql, "WITH ORDINALITY k(node,ordinality)") {
		return &fleetCPUCountingRows{Rows: rows, count: &tx.historyRows}, nil
	}
	return rows, nil
}

func TestFleetIntervalEquivalence(t *testing.T) {
	ctx := t.Context()
	a, b := monitoringTestNode(1, "boot-a"), monitoringTestNode(2, "boot-a")
	_, src := monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b}, []int{1, 2}, nil)
	domain, ok := evidence.NodeCounterDomain(b)
	if !ok {
		t.Fatal("missing clock domain")
	}
	full, err := evidence.QualifyNodeHistory(ctx, src, &domain)
	if err != nil {
		t.Fatal(err)
	}
	want := full.Analysis()
	got, err := evidence.AnalyzeRetainedNodeIntervals(ctx, src, domain)
	if err != nil || got.Capacity != nil || !reflect.DeepEqual(got.Network, want.Network) || !reflect.DeepEqual(got.CPU, want.CPU) {
		t.Fatal("fleet intervals differ from full history", err)
	}
	*(*got.Network.Intervals[0].Reading)[0].IfIndex = 99
	sample, _ := src.Observation(1)
	if *sample.Network.Value.Interfaces[0].IfIndex != 3 {
		t.Fatal("interval aliases sealed evidence")
	}
}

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

func TestFleetCPUStreamDistinctHistories(t *testing.T) {
	ctx := context.Background()
	entries := map[string]*NodeFleetEntry{}
	heads := map[string]CounterObservationRef{}
	stream := fleetCPUStream{ctx: ctx, epoch: "epoch-a", entries: entries, heads: heads}
	for _, node := range []string{"node-c", "node-a", "node-b"} {
		entries[node] = &NodeFleetEntry{CPU: &NodeFleetCPU{}}
		for i := 1; i <= 300; i++ {
			sample := monitoringTestNode(uint64(i), "boot-"+node)
			sample.Node = node
			raw, err := json.Marshal(sample)
			if err != nil {
				t.Fatal(err)
			}
			ref := CounterObservationRef{Stream: "fixture", Sequence: int64(i), ReceivedAt: time.Unix(int64(1000+i), 0), PayloadSHA256: protocol.Digest(raw)}
			if i == 300 {
				heads[node] = ref
			}
			if err := stream.append(node, ref, raw); err != nil {
				t.Fatal(err)
			}
			// An old, early-sorted acquisition overlaps the last native
			// interval; receipt order must not cut it out of the scope.
			if node == "node-a" && i == 1 {
				conflict := monitoringTestNode(1, "boot-"+node)
				conflict.Node, conflict.CounterSeries = node, "competing"
				conflict.CPU.Value.CounterWindow = &evidence.BootTimeWindow{StartNS: int64(2995 * time.Second), EndNS: int64(2996 * time.Second)}
				raw, err = json.Marshal(conflict)
				if err != nil {
					t.Fatal(err)
				}
				ref = CounterObservationRef{Stream: "old", Sequence: 1, ReceivedAt: time.Unix(999, 0), PayloadSHA256: protocol.Digest(raw)}
				if err := stream.append(node, ref, raw); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := stream.finish(); err != nil {
		t.Fatal(err)
	}
	for _, node := range []string{"node-c", "node-a", "node-b"} {
		got := entries[node].CPU.Fraction
		if node == "node-a" {
			if got != nil {
				t.Fatal("old competing interval ignored", *got)
			}
		} else if got == nil || *got != .625 {
			t.Fatalf("%s: unexpected CPU %v", node, got)
		}
	}
}

func TestNodeInventorySharesQualifiedRates(t *testing.T) {
	a, b := monitoringTestNode(1, "boot-a"), monitoringTestNode(2, "boot-a")
	b.StartedAt = a.StartedAt.Add(10 * time.Second)
	b.ObservedAt = a.ObservedAt.Add(10 * time.Second)
	_, src := monitoringTestSource(t, protocol.TelemetryNodeResource, []evidence.NodeResourceEvidence{a, b}, []int{1, 11}, nil)
	head, _ := src.Reference(1)
	inventory := &NodeIntervalRates{At: head.ReceivedAt}
	chart := &NodeIntervalRates{At: head.ReceivedAt, History: make(map[int64]OverviewMinute)}
	for _, r := range []*NodeIntervalRates{inventory, chart} {
		if _, err := fleetCPUProjection(t.Context(), src, head, r); err != nil {
			t.Fatal(err)
		}
		if r.Down == nil || *r.Down <= 0 || r.Up == nil || *r.Up != 0 {
			t.Fatalf("missing rate or lost observed zero: %+v", r)
		}
	}
	for _, window := range []time.Duration{0, 48 * time.Hour} {
		v := &NodeIntervalRates{At: head.ReceivedAt.Add(25 * time.Hour), window: window, History: make(map[int64]OverviewMinute)}
		if _, err := fleetCPUProjection(t.Context(), src, head, v); err != nil {
			t.Fatal(err)
		}
		if (v.Down != nil) != (window > 0) || (len(v.History) == 1) != (window > 0) {
			t.Fatal("window ignored", window)
		}
	}
	if inventory.History != nil || len(chart.History) != 1 || *chart.Down != *inventory.Down {
		t.Fatal("inventory and chart projection differ")
	}
	e := &NodeFleetEntry{}
	if e.CurrentRates() != nil {
		t.Fatal("missing history scope")
	}
	e.CPU = &NodeFleetCPU{rates: inventory, NodeFleetObservation: NodeFleetObservation{Selection: RetainedSelection{State: "unique_retained"}, Source: &evidence.SourceFreshness{State: "recent"}, Receipt: &evidence.ReceiptFreshness{State: "recent"}}}
	if e.CurrentRates() != inventory {
		t.Fatal("fresh rates missing")
	}
	e.CPU.Source.State = "stale"
	if e.CurrentRates() != nil {
		t.Fatal("stale source")
	}
	e.CPU.Source.State = "recent"
	e.CPU.Receipt.State = "stale"
	if e.CurrentRates() != nil {
		t.Fatal("stale receipt")
	}
}
