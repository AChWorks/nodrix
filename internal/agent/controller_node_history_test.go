package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual optional collector -> SQLite FIFO -> mTLS -> retained PostgreSQL
// -> qualified native analysis. Then deterministic late/loss cases through
// the same authenticated intake, in a distinct synthetic clock domain.
func testNodeResourceHistory(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	// Open admission through the real scheduled management cycle. This
	// fixture must not depend on an earlier telemetry subtest.
	if err := b.sync.scheduledCycle(ctx); err != nil {
		t.Fatal("native telemetry admission", err)
	}
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "spool"), b.id, "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	no := false
	c, err := NewTelemetryCollector(b.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, NodeResources: &NodeResourceSelection{FilesystemPaths: []string{t.TempDir()}}})
	if err != nil {
		t.Fatal(err)
	}
	var previous protocol.TelemetryPosition
	var actual []evidence.NodeResourceEvidence
	var pubs []protocol.TelemetryPublication
	for i := 0; i < 2; i++ {
		if _, _, _, err = c.step(ctx, ""); err != nil {
			t.Fatal(err)
		}
		for c.nodePending != nil {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Millisecond):
			}
			if _, _, _, err = c.step(ctx, ""); err != nil {
				t.Fatal(err)
			}
		}
		p, err := sp.publication(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var sample evidence.NodeResourceEvidence
		if err = json.Unmarshal(p.Observation, &sample); err != nil || sample.CounterSeries == "" || sample.CounterSequence != uint64(i+1) ||
			sample.CPU.Value == nil || sample.Network.Value == nil || sample.CPU.Value.CounterWindow == nil || sample.Network.Value.CounterWindow == nil ||
			sample.BootID.Value == nil || sample.TimeNamespace.Value == nil || sample.MountNamespace.Value == nil || sample.NetworkNamespace.Value == nil {
			t.Fatal("native acquisition missing qualification evidence", err)
		}
		ack, err := b.sync.publishTelemetry(ctx, sp, previous)
		if err != nil || ack != p.TelemetryPosition {
			t.Fatal("native exact ACK", err, ack)
		}
		previous = ack
		actual = append(actual, sample)
		pubs = append(pubs, p)
		if i == 0 {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(60 * time.Millisecond):
			}
		}
	}
	x, y := actual[0], actual[1]
	r := evidence.NodeCounterRange{BootID: *x.BootID.Value, MountNamespace: *x.MountNamespace.Value, TimeNamespace: *x.TimeNamespace.Value, NetworkNamespace: *x.NetworkNamespace.Value,
		FromNS: min(x.CPU.Value.CounterWindow.StartNS, x.Network.Value.CounterWindow.StartNS), UntilNS: max(y.CPU.Value.CounterWindow.EndNS, y.Network.Value.CounterWindow.EndNS), Interfaces: []string{"lo"}}
	q := controller.NodeResourceHistoryQuery{Node: b.id, Range: &r}
	read := func(q controller.NodeResourceHistoryQuery) controller.NodeResourceHistory {
		t.Helper()
		v, err := s.ReadNodeResourceHistory(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	got := read(q)
	view := got.View()
	// A stored history is tied to the exact original native query, not
	// the mutable caller range or another equal-duration clock domain.
	originalFrom, originalUntil := r.FromNS, r.UntilNS
	r.FromNS++
	r.UntilNS++
	r.Interfaces[0] = "different-interface"
	if view.Query.Range.FromNS != originalFrom || view.Query.Range.UntilNS != originalUntil || view.Query.Range.Interfaces[0] != "lo" {
		t.Fatal("snapshot query aliased caller range", view.Query.Range)
	}
	r.FromNS, r.UntilNS = originalFrom, originalUntil
	r.Interfaces[0] = "lo"
	if len(view.Analysis.CPU.Intervals) != 1 || len(view.Analysis.Network.Intervals) != 1 {
		t.Fatal("native intervals missing", view.Analysis.CPU, view.Analysis.Network)
	}
	cpu, net := view.Analysis.CPU.Intervals[0], view.Analysis.Network.Intervals[0]
	if cpu.Reading == nil || cpu.Reading.State != "estimated" || net.Reading == nil || len(*net.Reading) != 1 || (*net.Reading)[0].State != "estimated" || (*net.Reading)[0].Ingress.Bytes.Delta == nil || (*net.Reading)[0].Egress.Bytes.Delta == nil {
		t.Fatal("native qualified analytics missing", cpu, net)
	}
	for i, p := range pubs {
		ref := view.References[[]int{cpu.From, cpu.To}[i]]
		if ref.Stream != p.Stream || ref.Sequence != p.Sequence || ref.PayloadSHA256 != protocol.Digest(p.Observation) || ref.ReceivedAt.IsZero() {
			t.Fatal("native provenance changed", ref)
		}
	}
	for _, idx := range []int{cpu.From, cpu.To} {
		g := view.Analysis.Capacity[idx]
		if g.MemoryUnavailable.UsedFraction == nil || len(g.Filesystems) != 1 || g.Filesystems[0].Used.UsedFraction == nil {
			t.Fatal("native capacity gauge unavailable", g)
		}
	}
	zeroPolicy := evidence.ThresholdPolicy{Direction: "high", Trigger: 0, Recover: 0, Severity: "fixture"}
	gauge, err := got.EvaluateGaugeThresholds(ctx, evidence.GaugeMetric{Kind: "memory_unavailable"}, zeroPolicy)
	if err != nil || len(gauge.Assessments) != len(view.Observations) || gauge.DurationState != "not_measured" || gauge.Assessments[cpu.To].State != "breach" || refDigest(gauge.Provenance(), cpu.To) != pubs[1].PayloadSHA256 {
		t.Fatal("native point gauge threshold", gauge, err)
	}
	network, err := got.EvaluateIntervalThreshold(ctx, evidence.NodeIntervalMetric{Interface: "lo", Counter: evidence.CounterMetric{Direction: "ingress", Counter: "bytes"}}, zeroPolicy)
	if err != nil || network.Timeline.QualifiedIntervals != 1 || len(network.Timeline.Episodes) != 1 ||
		refDigest(network.Timeline.Provenance(), network.Timeline.Episodes[0].OpenedAt) != pubs[1].PayloadSHA256 {
		t.Fatal("native interface threshold", network, err)
	}
	// Both qualified native node metric families share one sealed
	// qualification for a batch without changing per-metric domains.
	reqs := []controller.IncidentRequest[evidence.NodeIntervalMetric]{
		{Policy: controller.IncidentPolicy{ID: "native-node-incident-execution", Revision: "r1", Threshold: zeroPolicy}, Metric: evidence.NodeIntervalMetric{CPU: "execution"}, ReceiptMaxAge: time.Minute},
		{Policy: controller.IncidentPolicy{ID: "native-node-incident-lo", Revision: "r1", Threshold: zeroPolicy}, Metric: evidence.NodeIntervalMetric{Interface: "lo", Counter: evidence.CounterMetric{Direction: "ingress", Counter: "bytes"}}, ReceiptMaxAge: time.Minute},
	}
	batch := s.ReconcileNodeIncidentBatch(ctx, q, reqs)
	for i, r := range batch {
		v := r.Reconciliation
		if r.Err != nil || len(v.Transitions) != 1 || v.Transitions[0].State != "open" || v.SourceFreshness != "unknown" ||
			v.Transitions[0].Run == nil || v.Transitions[0].Run.First.Reference.PayloadSHA256 != pubs[0].PayloadSHA256 ||
			v.Transitions[0].Run.Last.Reference.PayloadSHA256 != pubs[1].PayloadSHA256 ||
			!v.SnapshotAt.Equal(batch[0].Reconciliation.SnapshotAt) {
			t.Fatal("native durable node incident batch", v, r.Err)
		}
		req := reqs[i]
		retry, err := s.ReconcileNodeIncidents(ctx, req.Policy, q, req.Metric, req.ReceiptMaxAge)
		if err != nil || len(retry.Transitions) != 0 || retry.Checkpoint.ActiveID != v.Checkpoint.ActiveID || retry.DomainKey != v.DomainKey {
			t.Fatal("native durable replay after batch", retry, err)
		}
	}
	// CPU scope cannot be changed by unrelated network selections.
	cpuOnly := r.Clone()
	cpuOnly.Interfaces = nil
	cpuOnly.NetworkNamespace = ""
	replay, err := s.ReconcileNodeIncidents(ctx, reqs[0].Policy, controller.NodeResourceHistoryQuery{Node: q.Node, Range: &cpuOnly}, reqs[0].Metric, time.Minute)
	if err != nil || replay.DomainKey != batch[0].Reconciliation.DomainKey || replay.Checkpoint.ActiveID != batch[0].Reconciliation.Checkpoint.ActiveID {
		t.Fatal("CPU policy scope changed by batch interface union", replay, err)
	}
	// The raw inventory, references, analysis and range are explicitly
	// detached; an edited or refreshed view has no evaluation capability.
	view.Query.Range.FromNS++
	view.Query.Range.UntilNS++
	view.Query.Range.Interfaces[0] = "other"
	view.Observations[0].CPU.Value.CounterWindow.StartNS++
	view.References[0], view.References[1] = view.References[1], view.References[0]
	*view.Analysis.Capacity[cpu.To].MemoryUnavailable.UsedBytes = 0
	again, err := got.EvaluateGaugeThresholds(ctx, evidence.GaugeMetric{Kind: "memory_unavailable"}, zeroPolicy)
	if err != nil || again.Assessments[cpu.To].State != gauge.Assessments[cpu.To].State ||
		refDigest(again.Provenance(), cpu.To) != pubs[1].PayloadSHA256 {
		t.Fatal("edited node view contaminated bound gauge", again, err)
	}
	// The ordinary Monitoring projection consumes the same verified
	// native source, with a receipt page and exact selected domain.
	rates, err := s.ReadMonitoringRates(ctx, b.id, url.Values{"resource": {protocol.TelemetryNodeResource}, "limit": {"100"}}.Encode(), "")
	if err != nil || rates.State != "historical" {
		t.Fatal("monitoring native rate projection", rates.State, err)
	}
	var rateRow *controller.MonitoringRateRow
	for i := range rates.Rows {
		if rates.Rows[i].To.PayloadSHA256 == pubs[1].PayloadSHA256 {
			rateRow = &rates.Rows[i]
			break
		}
	}
	if rateRow == nil || rateRow.CPU == nil || rateRow.CPU.Reading == nil || rateRow.CPU.Reading.ExecutionFraction == nil ||
		*rateRow.CPU.Reading.ExecutionFraction != *cpu.Reading.ExecutionFraction ||
		rateRow.CPU.From.PayloadSHA256 != pubs[0].PayloadSHA256 || rateRow.Network == nil || rateRow.Network.Reading == nil {
		t.Fatal("ordinary Monitoring did not preserve native pair evidence", rateRow)
	}
	var lo *evidence.NodeInterfaceRates
	for i := range *rateRow.Network.Reading {
		row := &(*rateRow.Network.Reading)[i]
		if row.Name == "lo" {
			lo = row
			break
		}
	}
	if lo == nil || lo.Ingress.Bytes.PerSecond == nil || *lo.Ingress.Bytes.PerSecond != *(*net.Reading)[0].Ingress.Bytes.PerSecond {
		t.Fatal("ordinary Monitoring loopback rate differs from qualified native analysis", lo)
	}
	t.Log("MONITORING_NATIVE_COLLECTOR_PASS: actual Linux CPU/interface acquisition, SQLite, mTLS, PostgreSQL and exact native rate projection")
	t.Logf("actual native collector/mTLS/PostgreSQL CPU tick distribution and local loopback byte rates, path/RAM gauges, two exact source digests PASS")

	// Deterministic native order spans independent publication streams.
	// Retention later removes the middle native position, never a zero fill.
	const ns = int64(time.Second)
	r = evidence.NodeCounterRange{BootID: "node-history-fixture", MountNamespace: "mnt:[2]", TimeNamespace: "time:[3]", NetworkNamespace: "net:[4]", FromNS: 0, UntilNS: 100 * ns, Interfaces: []string{"fixture"}}
	ptr := func(v uint64) *uint64 { return &v }
	obs := func(v string) evidence.ResourceReading[string] {
		return evidence.ResourceReading[string]{State: "observed", Value: &v}
	}
	index := 7
	sample := func(seq uint64, start int64) evidence.NodeResourceEvidence {
		tick := uint64(100 + seq*10)
		wall := time.Unix(100-int64(seq), 123456789)
		cpu := evidence.NodeCPUReading{Source: "linux_proc_stat", LogicalCPUs: ptr(1), LogicalCPUIDs: []uint64{0}, CounterWindow: &evidence.BootTimeWindow{StartNS: start, EndNS: start + ns},
			User: ptr(tick), Nice: ptr(tick), System: ptr(tick), Idle: ptr(tick), IOWait: ptr(tick), IRQ: ptr(tick), SoftIRQ: ptr(tick), Steal: ptr(tick)}
		net := evidence.NodeNetworkReading{Source: "linux_proc_net_dev", CounterWindow: &evidence.BootTimeWindow{StartNS: start + 2*ns, EndNS: start + 3*ns},
			Interfaces: []evidence.NodeInterfaceReading{{Name: "fixture", IfIndex: &index, State: "partial", Ingress: evidence.NodeNetworkDirection{DirectionCounters: engine.DirectionCounters{Bytes: ptr(seq * 100)}}}}}
		return evidence.NodeResourceEvidence{Node: b.id, Epoch: "epoch-a", Resource: protocol.TelemetryNodeResource, CounterSeries: "native-node-fixture", CounterSequence: seq,
			StartedAt: wall, ObservedAt: wall.Add(time.Millisecond), BootID: obs(r.BootID), MountNamespace: obs(r.MountNamespace), TimeNamespace: obs(r.TimeNamespace), NetworkNamespace: obs(r.NetworkNamespace),
			CPU: evidence.ResourceReading[evidence.NodeCPUReading]{State: "partial", Value: &cpu}, Memory: evidence.ResourceReading[evidence.NodeMemoryReading]{State: "unknown"},
			Network: evidence.ResourceReading[evidence.NodeNetworkReading]{State: "partial", Value: &net}, Filesystems: []evidence.NodeFilesystemObservation{}}
	}
	publish := func(stream string, seq int64, v evidence.NodeResourceEvidence) protocol.TelemetryPublication {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: b.id, Epoch: "epoch-a", Stream: stream, Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw}
		var ack protocol.TelemetryPosition
		if err = b.sync.request(ctx, "POST", "/v1/telemetry", p, &ack); err != nil || ack != p.TelemetryPosition {
			t.Fatal("fixture publication", err)
		}
		return p
	}
	p3 := publish("node-analytics-a", 1, sample(3, 10*ns))
	p1 := publish("node-analytics-a", 2, sample(1, 0))
	q.Range = &r
	got = read(q)
	view = got.View()
	if len(view.Analysis.CPU.Intervals) != 1 || view.Analysis.CPU.Intervals[0].Exclusion != "samples_not_adjacent" || view.Analysis.CPU.Intervals[0].Reading != nil {
		t.Fatal("missing native sample fabricated coverage", view.Analysis.CPU)
	}
	cpuPolicy := evidence.ThresholdPolicy{Direction: "high", Trigger: .625, Recover: .5, OpenFor: 9 * time.Second, Severity: "fixture"}
	cpuMetric := evidence.NodeIntervalMetric{CPU: "execution"}
	noIncident, err := got.EvaluateIntervalThreshold(ctx, cpuMetric, cpuPolicy)
	if err != nil || len(noIncident.Timeline.Episodes) != 0 || noIncident.Timeline.QualifiedIntervals != 0 {
		t.Fatal("missing node acquisition opened incident", noIncident, err)
	}
	p2 := publish("node-analytics-b", 1, sample(2, 5*ns))
	got = read(q)
	view = got.View()
	if len(view.Analysis.CPU.Intervals) != 2 || len(view.Analysis.Network.Intervals) != 2 {
		t.Fatal("late cross-stream native pairs missing")
	}
	for i, edge := range view.Analysis.CPU.Intervals {
		if edge.Reading == nil || edge.Reading.TotalTicks != "80" || *edge.Reading.ExecutionFraction != .625 || !edge.WallClockRegressed {
			t.Fatal("CPU interval", edge)
		}
		for j, idx := range []int{edge.From, edge.To} {
			p := []protocol.TelemetryPublication{p1, p2, p3}[i+j]
			ref := view.References[idx]
			if ref.Stream != p.Stream || ref.Sequence != p.Sequence || ref.PayloadSHA256 != p.PayloadSHA256 {
				t.Fatal("late provenance mismatch", ref)
			}
		}
		network := view.Analysis.Network.Intervals[i]
		if network.Reading == nil || *(*network.Reading)[0].Ingress.Bytes.Delta != 100 || (*network.Reading)[0].Egress.Bytes.Delta != nil {
			t.Fatal("network interval", network)
		}
	}
	incident, err := got.EvaluateIntervalThreshold(ctx, cpuMetric, cpuPolicy)
	if err != nil || len(incident.Timeline.Episodes) != 1 || incident.Timeline.Episodes[0].OpenElapsed.MinNS != 9*ns ||
		incident.Timeline.Episodes[0].State != "unconfirmed" || incident.Timeline.Episodes[0].UnconfirmedReason != "unobserved_tail" ||
		refDigest(incident.Timeline.Provenance(), incident.Timeline.Episodes[0].OpenedAt) != p3.PayloadSHA256 {
		t.Fatal("late native threshold/provenance", incident, err)
	}
	// The snapshot is read-only and uses the same cancellation/scope
	// contract as link history. Retention changes future coverage only.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.ReadNodeResourceHistory(cancelled, q); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	cutoff := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	var count int
	if err = db.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations WHERE received_at<$1", cutoff).Scan(&count); err != nil || count != 0 {
		t.Fatal("retention fixture overlaps unrelated evidence", count, err)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND epoch=$3 AND stream=$4 AND sequence=$5", cutoff.Add(-time.Hour), b.id, "epoch-a", p2.Stream, p2.Sequence); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneTelemetryBatch(ctx, cutoff, 10); err != nil || n != 1 {
		t.Fatal("native retention", n, err)
	}
	got = read(q)
	view = got.View()
	if len(view.Analysis.CPU.Intervals) != 1 || view.Analysis.CPU.Intervals[0].Reading != nil || view.Analysis.CPU.Intervals[0].Exclusion != "samples_not_adjacent" {
		t.Fatal("pruned sample fabricated coverage", view.Analysis.CPU)
	}
	afterPrune, err := got.EvaluateIntervalThreshold(ctx, cpuMetric, cpuPolicy)
	if err != nil || len(afterPrune.Timeline.Episodes) != 0 || afterPrune.Timeline.QualifiedIntervals != 0 {
		t.Fatal("pruned native incident evidence fabricated", afterPrune, err)
	}
	if incident.Timeline.Provenance().Len() != afterPrune.Timeline.Provenance().Len()+1 ||
		refDigest(incident.Timeline.Provenance(), incident.Timeline.Episodes[0].OpenedAt) != p3.PayloadSHA256 {
		t.Fatal("node refresh/prune changed earlier bound provenance")
	}
	t.Log("advisory node gauges, qualified interval thresholds, duration bounds, incident provenance and retention reevaluation PASS")
	var ack protocol.TelemetryPosition
	if err = b.sync.request(ctx, "POST", "/v1/telemetry", p2, &ack); !errors.Is(err, httpStatus(409)) {
		t.Fatal("pruned replay accepted", err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal("analytics interfered with management", err)
	}
	t.Log("real PG/mTLS node history: late cross-stream native sequence, exact provenance, measured vs unknown, cancellation, retention gap and pruned replay, management PASS")
}

func refDigest(p evidence.PublicationProvenance, i int) string {
	r, _ := p.Reference(i)
	return r.PayloadSHA256
}
