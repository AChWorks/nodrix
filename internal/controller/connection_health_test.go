package controller

import (
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionHealthLayers(t *testing.T) {
	h := newConnectionHealth()
	h.include(ConnectionCheck{Layer: "application", State: "delivery_issue"})
	h.include(ConnectionCheck{Layer: "endpoint", State: "monitor_tcp_ok"})
	h.include(ConnectionCheck{Layer: "overlay", State: "delivery_no_reply"})
	if h.Application != "issue" || h.Endpoint != "observed" || h.Overlay != "unconfirmed" || h.Public != "unmeasured" {
		t.Fatal(h)
	}
	h.include(ConnectionCheck{Layer: "application", State: "delivery_reply"})
	if h.Application != "mixed" {
		t.Fatal(h)
	}
	def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{Kind: "http", Layer: "application", Address: "2001:db8::1", Port: 8080}}
	v := ConfiguredProbeHealth{Node: "a", Management: evidence.ManagementHealth{State: "stale"}, Configuration: &protocol.ProbeConfiguration{Effective: &def}}
	c := projectCheck(v, nil)
	if c.Target != "[2001:db8::1]:8080" || c.Node != "a" || c.Reason != "contact_unverified" || checkSignal(c) != "unknown" {
		t.Fatal(c)
	}
	v.Management.State = "unknown"
	v.Management.Reason = "controller_clock_regressed_or_inconsistent"
	if c = projectCheck(v, nil); c.Reason != "contact_unverified" || checkSignal(c) != "unknown" {
		t.Fatal(c)
	}
	v.Management.State = "recent"
	v.ConfigurationState = "scheduled"
	if c = projectCheck(v, nil); c.Reason != "dependency_changed" || checkSignal(c) != "unknown" {
		t.Fatal(c)
	}
}

func TestConnectionFailureWindow(t *testing.T) {
	sample := func(seq uint64, outcome string) evidence.ProbeEvidence {
		return evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{ObservedAt: time.Unix(int64(seq), 0), RuntimeOrder: protocol.RuntimeOrder{Series: "run", Sequence: seq}}, Outcome: outcome, SpecSHA256: "a", ConfigurationRevision: "v1"}
	}
	head := sample(6, "success")
	other := sample(5, "refused")
	other.RuntimeOrder.Series = "other"
	failure := sample(2, "unexpected_response")
	for _, tc := range []struct {
		name   string
		change func(*evidence.ProbeEvidence)
		want   bool
	}{
		{"exact", func(*evidence.ProbeEvidence) {}, true},
		{"spec", func(o *evidence.ProbeEvidence) { o.SpecSHA256 = "other" }, false},
		{"config", func(o *evidence.ProbeEvidence) { o.ConfigurationRevision = "v2" }, false},
		{"origin", func(o *evidence.ProbeEvidence) { o.ConfigurationOrigin = "managed" }, false},
		{"clock", func(o *evidence.ProbeEvidence) { o.ObservedAt = head.ObservedAt.Add(time.Hour) }, false},
		{"duplicate", func(o *evidence.ProbeEvidence) { o.RuntimeOrder.Sequence = 3 }, false},
		{"timeout", func(o *evidence.ProbeEvidence) { o.Outcome = "timeout" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := checkHistory{head: &head}
			f := failure
			tc.change(&f)
			samples := []evidence.ProbeEvidence{sample(4, "success"), other, head, sample(3, "no_reply"), f, sample(7, "refused")}
			slices.SortFunc(samples, func(a, b evidence.ProbeEvidence) int { return b.ObservedAt.Compare(a.ObservedAt) })
			for _, o := range samples {
				h.add(o)
			}
			c := ConnectionCheck{State: "delivery_reply"}
			h.project(&c)
			if tc.want {
				if c.LastFailureAt == nil || c.RecoveredAt == nil || c.LastFailureAt.Unix() != 2 || c.RecoveredAt.Unix() != 4 {
					t.Fatal(c)
				}
			} else if c.LastFailureAt != nil || c.RecoveredAt != nil {
				t.Fatal(c)
			}
		})
	}
}

func TestConnectionHistoryTimestampTies(t *testing.T) {
	at := time.Unix(100, 0)
	head := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{ObservedAt: at.Add(time.Microsecond), RuntimeOrder: protocol.RuntimeOrder{Series: "run", Sequence: 5}}, SpecSHA256: "current", Outcome: "success"}
	for _, tc := range []struct {
		name          string
		failureOffset time.Duration
		want          bool
	}{
		{"equal", 0, true}, {"submicrosecond", -time.Nanosecond, true}, {"regression", time.Nanosecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := checkHistory{head: &head}
			h.add(head)
			recovery := head
			recovery.RuntimeOrder.Sequence = 4
			recovery.ObservedAt = at.Add(500 * time.Nanosecond)
			failure := recovery
			failure.RuntimeOrder.Sequence = 3
			failure.ObservedAt = recovery.ObservedAt.Add(tc.failureOffset)
			failure.Outcome = "refused"
			h.add(failure)
			h.add(recovery)
			old := failure
			old.RuntimeOrder.Sequence = 2
			old.ObservedAt = at.Add(-time.Second)
			old.SpecSHA256 = "old"
			h.add(old)
			c := ConnectionCheck{State: "delivery_reply"}
			h.project(&c)
			if tc.want {
				if c.LastFailureAt == nil || !c.LastFailureAt.Equal(failure.ObservedAt) || c.RecoveredAt == nil || !c.RecoveredAt.Equal(recovery.ObservedAt) {
					t.Fatal(c)
				}
			} else if c.LastFailureAt != nil || c.RecoveredAt != nil {
				t.Fatal(c)
			}
		})
	}
}

func TestConnectionHistoryGrant(t *testing.T) {
	d := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "private", Dependencies: []protocol.ProbeDependency{{Node: "b", Resource: "backhaul:x"}}}}
	cfg := &protocol.ProbeConfiguration{Effective: &d}
	o := &evidence.ProbeEvidence{SpecSHA256: d.Spec.Revision(), ConfigurationOrigin: cfg.EffectiveOrigin(), ConfigurationRevision: cfg.EffectiveRevision()}
	o.RuntimeOrder = protocol.RuntimeOrder{Series: "run", Sequence: 1}
	v := ConfiguredProbeHealth{Node: "a", Configuration: cfg, RetainedProbe: &ProbeReport{Qualified: true, Observation: o}, position: &runtimePosition{order: o.RuntimeOrder}}
	c := ConnectionCheck{State: "delivery_reply"}
	p := accessPrincipal{Grants: []AccessGrant{{"probe_health", "*", "*", ""}, {"history", "a", "*", ""}}}
	if canReadCheckHistory(&p, v, c) {
		t.Fatal("missing dependency history grant")
	}
	p.Grants = append(p.Grants, AccessGrant{"history", "b", "*", ""})
	if !canReadCheckHistory(&p, v, c) {
		t.Fatal("exact history grant")
	}
	o.SpecSHA256 = "changed"
	if canReadCheckHistory(nil, v, c) {
		t.Fatal("old definition")
	}
}

func TestConnectionObserverFailures(t *testing.T) {
	d := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "observer", Kind: "icmp", Layer: "overlay", Address: "10.0.0.2"}, Interval: "10s"}
	cfg := &protocol.ProbeConfiguration{Effective: &d}
	o := &evidence.ProbeEvidence{SpecSHA256: d.Spec.Revision(), ConfigurationOrigin: cfg.EffectiveOrigin(), ConfigurationRevision: cfg.EffectiveRevision(), Outcome: "unavailable", Stage: "binding", Reason: "source_binding_unavailable"}
	age := time.Second
	p := &ProbeReport{Qualified: true, Observation: o, Source: &evidence.SourceFreshness{State: "recent", UpperAge: &age}}
	v := ConfiguredProbeHealth{Management: evidence.ManagementHealth{State: "recent"}, ConfigurationState: "scheduled", Configuration: cfg, Composition: &ProbeCompositionReport{State: "exact_records"}, RetainedProbe: p}
	check := func(reason, signal string) {
		t.Helper()
		v.State, v.Reason = classifyConfiguredProbe(cfg, *p)
		c := projectCheck(v, nil)
		if c.ObserverState != "recent" || c.Reason != reason || checkSignal(c) != signal || c.LastFailureAt != nil || c.RecoveredAt != nil {
			t.Fatal(c)
		}
	}
	check("observer_binding_failed", "unknown")
	age = 31 * time.Second
	check("stale", "stale")
	age = time.Second
	p.Qualified = false
	check("measurement_unavailable", "unknown")
	p.Qualified = true
	o.Stage, o.Reason = "prepare", "ping_unavailable"
	check("observer_tool_unavailable", "unknown")
	o.Outcome = "canceled"
	check("canceled", "unknown")
	p.Observation = nil
	check("measurement_unavailable", "unknown")
}
