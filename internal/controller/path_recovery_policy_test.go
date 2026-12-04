package controller

import (
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRecoveryProofIndependentOfIncident(t *testing.T) {
	rule := sampledFixtureRule()
	clock := protocol.Digest([]byte("clock"))
	writer := protocol.Digest([]byte("writer"))
	at := time.Unix(100, 0).UTC()
	var cp IncidentCheckpoint
	var member ProbeHealthMember
	step := func(seq uint64, state string, offset int64) {
		t.Helper()
		at = at.Add(time.Second)
		member = ProbeHealthMember{State: state, Reason: "fixture", Health: ConfiguredProbeHealth{position: &runtimePosition{ref: CounterObservationRef{Stream: "fixture", Sequence: int64(seq), ReceivedAt: at, PayloadSHA256: protocol.Digest([]byte{byte(seq)})}, order: protocol.RuntimeOrder{Series: "collector", Sequence: seq}, before: offset * int64(time.Second), after: offset * int64(time.Second)}}}
		v, e := advanceProbeHealth(cp, rule, member, probeHealthMemberEndpoint(member, writer, clock), at, writer, clock, func(ProbeHealthRun) string { return protocol.Digest([]byte("incident")) })
		if e != nil {
			t.Fatal(e)
		}
		cp = v.Checkpoint
	}
	proof := func(want string) {
		t.Helper()
		state, reason, _ := recoveryHealthProof(rule, cp, member, writer, clock)
		if state != want {
			t.Fatal(state, reason, cp)
		}
	}
	step(1, "response_observed", 1)
	proof("unknown")
	step(2, "response_observed", 2)
	proof("unknown")
	// Re-read does not create another observation.
	proof("unknown")
	step(3, "response_observed", 4)
	proof("response_confirmed")
	if cp.EventSequence != 0 || cp.ActiveID != "" || cp.Probe.Pending != nil || cp.Probe.CurrentRun.Samples != 2 {
		t.Fatal(cp)
	}
	// New raw head before the checkpoint worker advances is not confirmed.
	prev := cp
	step(4, "response_observed", 5)
	state, _, _ := recoveryHealthProof(rule, prev, member, writer, clock)
	if state != "unknown" {
		t.Fatal(state)
	}
	step(5, "response_observed", 40)
	proof("unknown") // gap restarts confirmation
	step(6, "response_observed", 42)
	proof("response_confirmed")
	member.State = "unknown"
	v, e := advanceProbeHealth(cp, rule, member, nil, at.Add(time.Second), writer, clock, func(ProbeHealthRun) string { return "" })
	if e != nil {
		t.Fatal(e)
	}
	cp = v.Checkpoint
	proof("unknown")
	if cp.Probe.CurrentRun != nil {
		t.Fatal("unknown retained confirmation")
	}
	// Even if the old head reappears it cannot resurrect the proof.
	member.State = "response_observed"
	proof("unknown")
	step(7, "response_issue_observed", 44)
	proof("unknown")
	step(8, "response_issue_observed", 46)
	proof("issue_confirmed")
	if cp.ActiveID == "" || cp.EventSequence != 1 {
		t.Fatal(cp)
	}
	state, _, _ = recoveryHealthProof(rule, cp, member, writer, protocol.Digest([]byte("different clock")))
	if state != "unknown" {
		t.Fatal(state)
	}
}

func TestRecoveryDecisionPriorityFailbackAndUncertainty(t *testing.T) {
	at := time.Now().UTC()
	q := RecoveryPathEvidenceQuery{MaxAge: time.Minute, MinimumSamples: 1}
	reads := map[string]pathRankingRead{}
	for _, id := range []string{"primary", "active", "alternate"} {
		r := recoveryFixture(id, id, at)
		reads[id] = r
		q.Candidates = append(q.Candidates, RecoveryPathSelection{ID: id, Expected: r.View.Intent, RunIDs: []string{id}})
	}
	payload := assessRecoveryPaths(q, reads, at, "epoch", "writer").Candidates
	p := RecoveryPolicy{ActiveID: "active", PrimaryID: "primary", Failback: true}
	makeDecision := func(primary, active, alt string) RecoveryDecision {
		return RecoveryDecision{AsOf: at, Candidates: []RecoveryCandidateDecision{{ID: "primary", HealthState: primary, Payload: payload[0]}, {ID: "active", HealthState: active, Payload: payload[1]}, {ID: "alternate", HealthState: alt, Payload: payload[2]}}}
	}
	for _, tc := range []struct{ primary, active, alt, state, selected string }{
		{"unknown_or_mixed", "directed_issue_confirmed", "responses_confirmed", "candidate_selected_for_review", "alternate"},
		{"responses_confirmed", "responses_confirmed", "responses_confirmed", "candidate_selected_for_review", "primary"},
		{"unknown_or_mixed", "responses_confirmed", "responses_confirmed", "retain_active", ""},
		{"responses_confirmed", "unknown_or_mixed", "responses_confirmed", "unqualified", ""},
		{"unknown_or_mixed", "directed_issue_confirmed", "unknown_or_mixed", "no_qualified_alternative", ""},
	} {
		v := makeDecision(tc.primary, tc.active, tc.alt)
		chooseRecoveryCandidate(p, &v)
		if v.State != tc.state || v.SelectedID != tc.selected {
			t.Fatal(tc, v)
		}
	}
	v := makeDecision("responses_confirmed", "responses_confirmed", "responses_confirmed")
	p.Failback = false
	chooseRecoveryCandidate(p, &v)
	if v.State != "retain_active" {
		t.Fatal(v)
	}
	p.Failback = true
	p.Maintenance = []RecoveryMaintenance{{From: at.Add(-time.Second), Until: at.Add(time.Minute)}}
	v = makeDecision("responses_confirmed", "directed_issue_confirmed", "responses_confirmed")
	chooseRecoveryCandidate(p, &v)
	if v.State != "paused" {
		t.Fatal(v)
	}
	p.Maintenance = nil
	p.Objectives = []PathRankingMetric{{Direction: "a_to_b", Metric: "goodput_spread_bps"}}
	v = makeDecision("unknown_or_mixed", "directed_issue_confirmed", "responses_confirmed")
	chooseRecoveryCandidate(p, &v)
	if v.State != "review_required" || v.Reason != "objective_metric_unavailable" {
		t.Fatal(v)
	}
	if got := aggregateRecoveryHealth([]RecoveryHealthEvidence{{Direction: "a_to_b", State: "issue_confirmed"}, {Direction: "a_to_b", State: "unknown"}, {Direction: "b_to_a", State: "response_confirmed"}}); got != "unknown_or_mixed" {
		t.Fatal(got)
	}
}
