package controller

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func sampledFixtureRule() ProbeHealthRule {
	return ProbeHealthRule{Selection: ProbeHealthSelection{Node: "node-a", ID: "probe-a", Origin: "local", Revision: protocol.Digest([]byte("revision"))}, Freshness: DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, OpenFor: time.Second, RecoveryFor: time.Second, MaxGap: 10 * time.Second, Severity: "warning"}
}
func TestSampledProbeHealthConfirmation(t *testing.T) {
	rule := sampledFixtureRule()
	clock := protocol.Digest([]byte("clock"))
	at := time.Unix(100, 0).UTC()
	var c IncidentCheckpoint
	makeSample := func(seq uint64, before, after int64, state string) ProbeHealthEndpoint {
		return ProbeHealthEndpoint{Reference: CounterObservationRef{Stream: "fixture", Sequence: int64(seq), ReceivedAt: at.Add(time.Duration(seq)), PayloadSHA256: protocol.Digest([]byte{byte(seq)})}, Order: protocol.RuntimeOrder{Series: "collector", Sequence: seq}, ClockDomain: clock, BeforeNS: before * int64(time.Second), AfterNS: after * int64(time.Second), State: state}
	}
	advance := func(e *ProbeHealthEndpoint, state, reason string) []IncidentTransition {
		t.Helper()
		at = at.Add(time.Second)
		v, err := advanceProbeHealth(c, rule, ProbeHealthMember{State: state, Reason: reason}, e, at, "", clock, func(run ProbeHealthRun) string { return protocol.Digest([]byte("incident")) })
		if err != nil {
			t.Fatal(err)
		}
		c = v.Checkpoint
		return v.Transitions
	}
	issue := "response_issue_observed"
	good := "response_observed"
	base := makeSample(1, 1, 2, issue)
	if ev := advance(&base, issue, "http"); len(ev) != 0 || c.Probe.Pending != nil || !c.Probe.BaselineEstablished {
		t.Fatal("baseline opened incident", c, ev)
	}
	a := makeSample(2, 3, 4, issue)
	if ev := advance(&a, issue, "http"); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal(c, ev)
	}
	prev, _ := json.Marshal(c)
	for i := 0; i < 5; i++ {
		if ev := advance(&a, issue, "http"); len(ev) != 0 {
			t.Fatal("duplicate transition", ev)
		}
	}
	after, _ := json.Marshal(c)
	if string(prev) != string(after) {
		t.Fatal("duplicate changed checkpoint")
	}
	b := makeSample(3, 5, 6, issue)
	ev := advance(&b, issue, "http")
	if len(ev) != 1 || ev[0].State != "open" || ev[0].Probe.Samples != 2 || c.EventSequence != 1 || c.ActiveID == "" {
		t.Fatal(c, ev)
	}
	// Compact proof is typed and bound to the selected rule. A corrupted
	// count, mode, endpoint or state must not be promoted on read/reopen.
	if !validSampledTransition(ev[0], rule) || !validProbeHealthCheckpoint(c, rule, false) {
		t.Fatal("committed proof not readable")
	}
	bad := ev[0]
	run := *bad.Probe
	run.Samples = 100
	bad.Probe = &run
	if validSampledTransition(bad, rule) {
		t.Fatal("impossible sample count accepted")
	}
	bad = ev[0]
	bad.EvidenceMode = "historical"
	if validSampledTransition(bad, rule) {
		t.Fatal("wrong evidence mode accepted")
	}
	broken := c
	checkpoint := *broken.Probe
	checkpoint.Last = nil
	broken.Probe = &checkpoint
	if validProbeHealthCheckpoint(broken, rule, false) {
		t.Fatal("broken baseline accepted")
	}
	id := c.ActiveID
	// Missing source is not failure/recovery. Replaying the old head
	// after it returns cannot reconfirm the incident.
	ev = advance(nil, "unknown", "observer_unavailable")
	if len(ev) != 1 || ev[0].State != "unresolved" || ev[0].ProbePrevious == nil || c.ActiveID != id || c.Probe.Pending != nil {
		t.Fatal(c, ev)
	}
	if ev := advance(nil, "unknown", "observer_unavailable"); len(ev) != 0 {
		t.Fatal(ev)
	}
	if ev := advance(&b, issue, "http"); len(ev) != 0 || c.ActiveState != "unresolved" {
		t.Fatal(c, ev)
	}
	r1 := makeSample(4, 7, 8, good)
	r2 := makeSample(5, 9, 10, good)
	if ev := advance(&r1, good, "success"); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal(c, ev)
	}
	if ev := advance(&r1, good, "success"); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal(c, ev)
	}
	ev = advance(&r2, good, "success")
	if len(ev) != 1 || ev[0].State != "resolved" || ev[0].IncidentID != id || c.ActiveID != "" || c.EventSequence != 3 {
		t.Fatal(c, ev)
	}
	if ev := advance(&r1, good, "success"); len(ev) != 0 || c.Probe.State != "unknown" || c.Probe.Last.Reference.Sequence != 5 {
		t.Fatal("older head advanced", c, ev)
	}
}

func TestSampledProbeHealthGapAndDuration(t *testing.T) {
	rule := sampledFixtureRule()
	clock := protocol.Digest([]byte("clock"))
	at := time.Unix(100, 0).UTC()
	var c IncidentCheckpoint
	step := func(seq uint64, before, after int64, series, state string) []IncidentTransition {
		t.Helper()
		e := ProbeHealthEndpoint{Reference: CounterObservationRef{Stream: "fixture", Sequence: int64(seq), ReceivedAt: at.Add(time.Duration(seq)), PayloadSHA256: protocol.Digest([]byte{byte(seq)})}, Order: protocol.RuntimeOrder{Series: series, Sequence: seq}, ClockDomain: clock, BeforeNS: before * int64(time.Second), AfterNS: after * int64(time.Second), State: state}
		at = at.Add(time.Second)
		v, err := advanceProbeHealth(c, rule, ProbeHealthMember{State: state, Reason: "test"}, &e, at, "", clock, func(run ProbeHealthRun) string { return protocol.Digest([]byte("incident")) })
		if err != nil {
			t.Fatal(err)
		}
		c = v.Checkpoint
		return v.Transitions
	}
	issue := "response_issue_observed"
	step(1, 0, 1, "series-a", issue)
	step(2, 2, 4, "series-a", issue)
	if ev := step(3, 3, 5, "series-a", issue); len(ev) != 0 || c.Probe.Pending.Samples != 2 {
		t.Fatal("overlap used as elapsed proof", c, ev)
	}
	// Known gap resets proof even though count previously reached 2.
	if ev := step(4, 30, 31, "series-a", issue); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal("gap not reset", c, ev)
	}
	if ev := step(5, 33, 34, "series-b", issue); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal("incarnation not reset", c, ev)
	}
	if ev := step(6, 35, 36, "series-b", issue); len(ev) != 1 || c.ActiveState != "open" {
		t.Fatal(c, ev)
	}
	if ev := step(7, 60, 61, "series-b", issue); len(ev) != 1 || ev[0].State != "unresolved" || c.Probe.Pending.Samples != 1 {
		t.Fatal("gap did not invalidate active confirmation", c, ev)
	}
	if ev := step(8, 63, 64, "series-b", "response_unconfirmed"); len(ev) != 0 || c.Probe.Pending != nil || c.ActiveState != "unresolved" {
		t.Fatal("unselected unconfirmed response counted", c, ev)
	}
	rule.IncludeUnconfirmed = true
	// Changing an immutable policy revision is rejected by the Store; this
	// pure state-machine test exercises the independently selected rule.
	if ev := step(9, 65, 66, "series-b", "response_unconfirmed"); len(ev) != 0 || c.Probe.Pending.Samples != 1 {
		t.Fatal(c, ev)
	}
	if ev := step(10, 68, 69, "series-b", "response_unconfirmed"); len(ev) != 1 || ev[0].Reason != "sampled_condition_reconfirmed" {
		t.Fatal(c, ev)
	}
	clock = protocol.Digest([]byte("new-clock"))
	if ev := step(11, 0, 1, "series-c", issue); len(ev) != 1 || ev[0].State != "unresolved" || c.Probe.Pending != nil || c.Probe.State != "awaiting_observation" {
		t.Fatal("clock domain replay", c, ev)
	}
}

func TestSampledProbePolicyValidation(t *testing.T) {
	p := ProbeHealthPolicy{ID: "policy", Revision: "v1", Rule: sampledFixtureRule()}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*ProbeHealthPolicy){
		func(v *ProbeHealthPolicy) { v.ID = "" }, func(v *ProbeHealthPolicy) { v.Rule.OpenSamples = 0 }, func(v *ProbeHealthPolicy) { v.Rule.RecoverySamples = 0 },
		func(v *ProbeHealthPolicy) { v.Rule.OpenFor = -time.Second }, func(v *ProbeHealthPolicy) { v.Rule.MaxGap = 0 },
		func(v *ProbeHealthPolicy) { v.Rule.Freshness.ReceiptMaxAge = 0 }, func(v *ProbeHealthPolicy) { v.Rule.Selection.Revision = "bad" },
	} {
		v := p
		edit(&v)
		if v.Validate() == nil {
			t.Fatal("accepted invalid rule", v)
		}
	}
}
