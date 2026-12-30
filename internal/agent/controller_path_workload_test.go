package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func pathFixturePort(t *testing.T, host string) uint16 {
	t.Helper()
	l, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	p := uint16(l.Addr().(*net.TCPAddr).Port)
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}
func testCoordinatedPathMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	defer a.sync.stopMeasurements()
	defer b.sync.stopMeasurements()
	a.sync.c.Parallelism, b.sync.c.Parallelism = 1, 1
	a.sync.c.EffectTimeout, b.sync.c.EffectTimeout = 100*time.Millisecond, 100*time.Millisecond
	cycle := func(n *fixtureNode) {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatalf("%s cycle: %v", n.id, err)
		}
	}
	epA := protocol.PathEndpoint{Node: a.id, Address: "127.0.0.2", Interface: "lo"}
	epB := protocol.PathEndpoint{Node: b.id, Address: "127.0.0.1", Interface: "lo"}
	rate := uint64(1000000)
	block := uint32(1000)
	dirA := protocol.PathDirection{Direction: "a_to_b", Sender: epA, Receiver: epB, Port: pathFixturePort(t, epB.Address), Protocol: "udp", DurationSeconds: 2, Streams: 1, Bitrate: &rate, PayloadBytes: &block}
	dirB := protocol.PathDirection{Direction: "b_to_a", Sender: epB, Receiver: epA, Port: pathFixturePort(t, epA.Address), Protocol: "tcp", DurationSeconds: 2, Streams: 1, Bitrate: &rate}
	run := protocol.PathRun{ID: "coordinated-native-run", PlanID: "direct-non-stl", Revision: 1, WindowSeconds: 20, Directions: []protocol.PathDirection{dirA, dirB}}
	read := func(id string) controller.PathRunView {
		t.Helper()
		v, err := s.PathRun(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
		t.Fatal("exact replay", err)
	}
	other := run
	other.WindowSeconds++
	if err := s.EnqueuePathRun(ctx, other, "fixture-owner"); err == nil {
		t.Fatal("run identity reused")
	}
	if err := s.Enqueue(ctx, read(run.ID).Children[0].Command, "fixture-owner"); err == nil {
		t.Fatal("standalone child admitted")
	}
	// A peer without the new capability receives no path workload.
	legacy, err := s.Poll(ctx, a.id, protocol.PollRequest{Version: protocol.Version, Node: a.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"address"}, LinkDiagnosis: true})
	if err != nil || len(legacy.Commands) != 0 {
		t.Fatal("legacy path dispatch", legacy, err)
	}
	// Before a receiver is prepared neither sender is dispatchable.
	cycle(a)
	cycle(b)
	for _, c := range read(run.ID).Children {
		if c.Command.Path.Role == "sender" && c.State != "queued" {
			t.Fatal("sender dispatched before receiver readiness", c)
		}
	}
	countActive := func(n *fixtureNode) int {
		n.sync.measureMu.Lock()
		defer n.sync.measureMu.Unlock()
		nactive := 0
		for _, m := range n.sync.measurements {
			if m.runID == run.ID {
				nactive++
			}
		}
		return nactive
	}
	deadline := time.Now().Add(8 * time.Second)
	for countActive(a) < 2 || countActive(b) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("reciprocal roles did not start concurrently: %+v", read(run.ID))
		}
		cycle(a)
		cycle(b)
		time.Sleep(10 * time.Millisecond)
	}
	// Independent ordinary management must still finish while both
	// native roles use the same configured single measurement slot.
	c := a.command("path-independent-inspect", "inspect", 0)
	if err = s.Enqueue(ctx, c, c.Actor); err != nil {
		t.Fatal(err)
	}
	cycle(a)
	j, err := s.Job(ctx, c.ID)
	if err != nil || j.State != "verified" {
		t.Fatal("management delayed by workload", j, err)
	}
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	// Both native reports are durable; simulate a real lost receipt ACK.
	before, err := a.j.Outbox(ctx)
	if err != nil || len(before) != 2 {
		t.Fatal("expected two retained native outcomes", before, err)
	}
	a.fault.loseReceipt = true
	if err = a.sync.cycle(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("expected lost receipt acknowledgement", err)
	}
	after, err := a.j.Outbox(ctx)
	if err != nil || len(after) != 2 || !reflect.DeepEqual(before, after) {
		t.Fatal("lost ACK changed exact outbox", err)
	}
	cycle(a)
	cycle(b)
	v := read(run.ID)
	if v.State != "complete" || len(v.Directions) != 2 {
		t.Fatalf("native coordinated run not qualified: %+v", v.Directions)
	}
	for _, d := range v.Directions {
		if d.State != "observed" || d.Receiver == nil || d.Receiver.Bytes == 0 || d.Receiver.GoodputBPS <= 0 {
			t.Fatal("missing receiver-local evidence", d)
		}
		t.Logf("COORDINATED_PATH_NATIVE %s bytes=%d goodput=%f digest=%s", d.Direction, d.Receiver.Bytes, d.Receiver.GoodputBPS, d.Receiver.ReportSHA256)
	}
	for _, c := range v.Children {
		if c.Receipt == nil || c.Receipt.PathResult == nil || c.Receipt.PathResult.Cleanup != "reaped" {
			t.Fatal("native child not reaped")
		}
		if _, err := s.Authority(ctx, c.Command.Node, c.Command.Scope()); err == nil {
			t.Fatal("invented authority row for workload")
		}
	}
	cycle(a)
	cycle(b)
	if again := read(run.ID); !reflect.DeepEqual(again.Directions, v.Directions) {
		t.Fatal("repeat changed exact receiver evidence")
	}
	// Rank actual independently captured retained reports; repeat the
	// exact selected workload and measure another loopback address pair.
	// This proves orchestration and comparison, not distinct WAN routes.
	measure := func(next protocol.PathRun) {
		t.Helper()
		if err := s.EnqueuePathRun(ctx, next, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(12 * time.Second)
		for {
			cycle(a)
			cycle(b)
			v := read(next.ID)
			if v.State == "complete" {
				return
			}
			if v.State == "partial" || time.Now().After(deadline) {
				t.Fatalf("ranking fixture run %s: %+v", next.ID, v.Directions)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	// Preserve the mixed TCP/UDP capture even when the actual TCP
	// receiver does not expose sufficient native workload/MSS parameters.
	mixed, err := s.RankPaths(ctx, controller.PathRankingQuery{ReferenceRunID: run.ID, ComparisonContext: "controlled mixed workload", Candidates: []controller.PathRankingSelection{{ID: "mixed", RunIDs: []string{run.ID}}}})
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range v.Directions {
		sample := mixed.Candidates[0].Samples[0].Directions[i]
		if !evidence.ReceiverRankingParametersKnown(*d.Receiver) {
			if sample.State != "unknown_parameters" || sample.Receiver == nil || mixed.Candidates[0].ParetoFront != nil {
				t.Fatal("missing actual native parameters must not become ranked evidence", sample)
			}
			t.Logf("PATH_RANK_NATIVE_UNKNOWN_PRESERVED direction=%s protocol=%s control_socket_mss_reported=%t configured_mss_reported=%t", d.Direction, d.Receiver.Workload.Protocol, d.Receiver.Workload.TCPMSSDefault != nil, d.Receiver.Workload.TCPMSS != nil)
		}
	}
	// Use two actual UDP directions for the comparable pair acceptance
	// without weakening TCP evidence requirements or inventing metadata.
	baseline := run
	baseline.ID = "coordinated-ranking-baseline"
	baseline.PlanID = "direct-udp-pair"
	baseline.Directions = append([]protocol.PathDirection(nil), run.Directions...)
	baseline.Directions[1].Protocol = "udp"
	baseline.Directions[1].PayloadBytes = &block
	measure(baseline)
	repeat := baseline
	repeat.ID = "coordinated-ranking-repeat"
	measure(repeat)
	alt := baseline
	alt.ID = "coordinated-ranking-alternative"
	alt.PlanID = "alternate-loopback-endpoints"
	alt.Directions = append([]protocol.PathDirection(nil), baseline.Directions...)
	alt.Directions[0].Sender.Address = "127.0.0.4"
	alt.Directions[0].Receiver.Address = "127.0.0.3"
	alt.Directions[1].Sender.Address = "127.0.0.3"
	alt.Directions[1].Receiver.Address = "127.0.0.4"
	measure(alt)
	rankQuery := controller.PathRankingQuery{ReferenceRunID: baseline.ID, Review: &controller.PathSelectionQuery{ActiveID: "alternative", PrimaryID: "baseline"}, ComparisonContext: "controlled sequential loopback workload fixture", Candidates: []controller.PathRankingSelection{
		{ID: "baseline", RunIDs: []string{baseline.ID, repeat.ID}},
		{ID: "alternative", RunIDs: []string{alt.ID}},
		{ID: "unavailable", RunIDs: []string{"nonexistent-rank-fixture-run"}},
	}}
	rank, err := s.RankPaths(ctx, rankQuery)
	if err != nil {
		t.Fatal(err)
	}
	if rank.State != "advisory_frontier" || len(rank.Candidates) != 3 || rank.Candidates[0].State != "qualified" || rank.Candidates[1].State != "qualified" || rank.Candidates[2].ParetoFront != nil {
		raw, _ := json.Marshal(rank)
		t.Fatalf("actual path ranking not qualified: %s", raw)
	}
	if rank.Review == nil || rank.Review.State != "compare_active_and_recheck_alternatives" ||
		rank.Review.Candidates[0].RelationToActive != "different_declared_attachments" ||
		rank.Review.Candidates[0].PairEvidence != "qualified_retained_pair" ||
		!reflect.DeepEqual(rank.Review.RecheckCandidates, []string{"baseline"}) ||
		!reflect.DeepEqual(rank.Review.Candidates[0].SharedNodes, []string{a.id, b.id}) ||
		rank.Review.Candidates[2].RelationToActive != "unknown" {
		t.Fatal("native active/primary review", rank.Review)
	}
	for _, d := range rank.Candidates[0].Directions {
		if d.QualifiedSamples != 2 || d.Metrics["goodput_median_bps"] <= 0 {
			t.Fatal(d)
		}
	}
	for _, d := range rank.Candidates[1].Samples[0].Directions {
		if d.Comparison != "matching_workload_distinct_path_endpoints" {
			t.Fatal(d)
		}
	}
	// Read the same retained reports through the quality view. There are
	// two independent comparisons, not a synthesized best two-way path.
	qualityQuery := controller.QualityQuery{
		From: v.CreatedAt.Add(-time.Second), Until: rank.AsOf.Add(time.Second), Comparable: true,
		RunIDs:  []string{baseline.ID, repeat.ID, alt.ID},
		Weights: controller.QualityWeights{Speed: 1},
	}
	quality, err := s.TunnelQuality(ctx, qualityQuery)
	if err != nil || len(quality.Measurements) != 6 {
		t.Fatal("quality capture count", len(quality.Measurements), err)
	}
	groups := map[string]int{}
	leaders := map[string]bool{}
	for _, m := range quality.Measurements {
		if m.State != "qualified" || m.GoodputBPS == nil || *m.GoodputBPS <= 0 || m.JitterMS == nil || m.LossPercent == nil || m.RTTMS != nil || m.Group == 0 || m.Attachment != "observed_at_boundaries" || m.Score == nil || m.BestSpeed != m.BestScore {
			t.Fatal("unexpected directional quality", m)
		}
		if prev := groups[m.Direction]; prev != 0 && prev != m.Group {
			t.Fatal("split compatible directions", m)
		}
		groups[m.Direction] = m.Group
		leaders[m.Direction] = leaders[m.Direction] || m.BestSpeed
	}
	if !leaders["a_to_b"] || !leaders["b_to_a"] || groups["a_to_b"] == groups["b_to_a"] {
		t.Fatal("missing or mixed directional comparisons", leaders, groups)
	}
	t.Log("QUALITY_NATIVE_PASS retained repeated and alternative loopback endpoints, separate UDP directions, speed-only scoring")
	// Use the same actual independently captured UDP reports while the
	// selected primary has no retained sample. Advisory ranking still
	// requires a comparable reference; recovery evidence must not.
	missing := baseline
	missing.PlanID = "missing-primary-scope"
	recoveryQuery := controller.RecoveryPathEvidenceQuery{MaxAge: time.Minute, MinimumSamples: 1, Candidates: []controller.RecoveryPathSelection{
		{ID: "primary", Expected: missing, RunIDs: []string{"missing-primary-run"}},
		{ID: "active", Expected: baseline, RunIDs: []string{baseline.ID, repeat.ID}},
		{ID: "standby", Expected: alt, RunIDs: []string{alt.ID}},
	}}
	recovery, err := s.AssessRecoveryPaths(ctx, recoveryQuery)
	if err != nil || len(recovery.Candidates) != 3 || recovery.Candidates[0].Reason != "run_not_found" || recovery.Candidates[1].State != "payload_qualified" || recovery.Candidates[2].State != "payload_qualified" {
		t.Fatalf("independent recovery receiver evidence: %+v %v", recovery, err)
	}
	recoveryQuery.Candidates[1].Expected.Revision++
	recovery, err = s.AssessRecoveryPaths(ctx, recoveryQuery)
	if err != nil || recovery.Candidates[1].Reason != "selected_scope_changed" || recovery.Candidates[2].State != "payload_qualified" {
		t.Fatal("changed active scope affected standby", recovery, err)
	}
	recoveryQuery.Candidates[1].Expected.Revision--
	t.Log("RECOVERY_INDEPENDENT_NATIVE_PAYLOAD_PASS missing primary, exact scope and independently correlated native alternatives")
	testRecoveryPolicyNative(t, ctx, s, a, b, baseline, repeat, alt)
	payload, err := json.Marshal(rankQuery)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/path-rank", bytes.NewReader(payload))
	resp := httptest.NewRecorder()
	s.Local(5*time.Second).ServeHTTP(resp, req)
	var apiRank, expectedAPI controller.PathRankingResult
	encoded, err := json.Marshal(rank)
	if err != nil || json.Unmarshal(encoded, &expectedAPI) != nil {
		t.Fatal("encode expected rank", err)
	}
	if resp.Code != http.StatusOK || json.Unmarshal(resp.Body.Bytes(), &apiRank) != nil || apiRank.State != rank.State || !reflect.DeepEqual(apiRank.Candidates, expectedAPI.Candidates) || !reflect.DeepEqual(apiRank.Review, expectedAPI.Review) {
		t.Fatalf("read-only rank owner API: status=%d body=%s", resp.Code, resp.Body.String())
	}
	if !reflect.DeepEqual(read(run.ID).Directions, v.Directions) {
		t.Fatal("ranking altered retained evidence")
	}
	for _, n := range []*fixtureNode{a, b} {
		if out, e := n.j.Outbox(ctx); e != nil || len(out) != 0 {
			t.Fatal("ranking launched or left an operation", e, len(out))
		}
	}
	t.Log("PATH_SELECTION_NATIVE_MTLS_PASS explicit active/primary, shared nodes, alternate attachments, missing candidate, no new effects")
	t.Logf("PATH_RANK_NATIVE_MTLS_PASS baseline=%s repeats=%d alternate=%s missing=%s; both native directions, exact retained independent measurements, no traffic or new jobs from ranking", rank.Candidates[0].State, len(rank.Candidates[0].Samples), rank.Candidates[1].State, rank.Candidates[2].Samples[0].State)

	// Cancel a run before admission. No child process may start.
	pre := run
	pre.ID = "path-cancel-before"
	pre.Directions = []protocol.PathDirection{dirA}
	if err = s.EnqueuePathRun(ctx, pre, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelPathRun(ctx, pre.ID); err != nil {
		t.Fatal(err)
	}
	cycle(a)
	cycle(b)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	for _, c := range read(pre.ID).Children {
		if c.State != "rejected" || c.Receipt == nil || c.Receipt.PathResult != nil {
			t.Fatal("pre-admission cancellation launched process", c.State)
		}
	}
	// Cancel an actual prepared receiver before starting its sender.
	during := pre
	during.ID = "path-cancel-active"
	during.Directions = []protocol.PathDirection{dirA}
	during.Directions[0].Port = pathFixturePort(t, epB.Address)
	if err = s.EnqueuePathRun(ctx, during, "fixture-owner"); err != nil {
		t.Fatal(err)
	}
	cycle(b)
	deadline = time.Now().Add(5 * time.Second)
	for len(b.sync.pathReadiness()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("receiver not prepared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err = s.CancelPathRun(ctx, during.ID); err != nil {
		t.Fatal(err)
	}
	cycle(b)
	cycle(a)
	b.sync.measureWG.Wait()
	a.sync.measureWG.Wait()
	cycle(b)
	cycle(a)
	for _, c := range read(during.ID).Children {
		if c.Command.Path.Role == "receiver" && (c.Receipt == nil || c.Receipt.PathResult == nil || c.Receipt.PathResult.Outcome != "canceled" || c.Receipt.PathResult.Cleanup != "reaped") {
			t.Fatal("active receiver cancellation not verified", c.State)
		}
		if c.Command.Path.Role == "sender" && c.State != "rejected" {
			t.Fatal("canceled sender started", c.State)
		}
	}
	l, err := net.Listen("tcp4", net.JoinHostPort(epB.Address, fmt.Sprint(during.Directions[0].Port)))
	if err != nil {
		t.Fatal("receiver listener remained", err)
	}
	l.Close()
	// Revocation changes current retained scope, not old measurements.
	if err = s.Revoke(ctx, b.id); err != nil {
		t.Fatal(err)
	}
	revoked, err := s.RankPaths(ctx, rankQuery)
	if err != nil || revoked.Candidates[0].ParetoFront != nil || revoked.Candidates[0].Samples[0].Scope != "node_not_current" || revoked.Candidates[0].Samples[0].Directions[0].Receiver == nil {
		t.Fatal("revoked scope ranked or erased evidence", revoked, err)
	}
	if revoked.Review == nil || len(revoked.Review.RecheckCandidates) != 0 || revoked.Review.State != "active_evidence_unqualified" {
		t.Fatal("revoked scope suggested alternative", revoked.Review)
	}
	recovery, err = s.AssessRecoveryPaths(ctx, recoveryQuery)
	if err != nil || recovery.Candidates[1].State != "unqualified" || recovery.Candidates[2].State != "unqualified" || recovery.Candidates[2].Evidence.Samples[0].Scope != "node_not_current" {
		t.Fatal("recovery used revoked retained scope", recovery, err)
	}
	quality, err = s.TunnelQuality(ctx, qualityQuery)
	if err != nil || len(quality.Measurements) != 6 {
		t.Fatal("revoked quality scope", err)
	}
	for _, m := range quality.Measurements {
		if m.State != "historical_or_unverified_scope" || m.Score != nil || m.BestSpeed || m.Group != 0 {
			t.Fatal("ranked revoked quality evidence", m)
		}
	}
	t.Log("PATH_RANK_REVOKED_SCOPE_PASS")
	t.Log("COORDINATED_PATH_MTLS_NATIVE_PASS reciprocal UDP/TCP, one concurrency slot, exact readiness, actual independent reports, lost ACK, cancellation and management continuity")
}
