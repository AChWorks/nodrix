package evidence

import (
	"math"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSTLLocalRuntimeAdvisory(t *testing.T) {
	s := rateSample(1, 0, second)
	e := RuntimeExpectation{Node: s.Node, Epoch: s.Epoch, Resource: s.Resource, Fence: *s.Fence, SpecSHA256: s.SpecSHA256}
	check := func(want string) LocalRuntimeAssessment {
		t.Helper()
		v, err := AssessSTLLocalRuntime(*s, e)
		if err != nil || v.State != want || v.PeerState != "unmeasured" || v.ServiceState != "unmeasured" {
			t.Fatal(v, err, want)
		}
		return v
	}
	check("unknown")
	s.Reading.AdminUp = nodePtr(true)
	s.Reading.OperState = "UNKNOWN"
	v := check("unknown")
	if v.Components[1].State != "satisfied" || v.Components[2].Observed != "UNKNOWN" {
		t.Fatal(v)
	}
	s.Reading.OperState = "UP"
	check("local_ready")
	s.Reason = "counter_lineage_retired"
	check("local_ready")
	s.Reading.AdminUp = nodePtr(false)
	check("local_not_ready")
	s.Reading.AdminUp = nodePtr(true)
	s.Reading.OperState = "LOWERLAYERDOWN"
	check("local_not_ready")
	s.Reason = "effect_in_progress"
	check("unknown")
	s.Reason = ""
	s.LocalState = "absent"
	s.Reading = nil
	check("local_not_ready")
	e.Fence++
	if v = check("unknown"); v.Reason != "managed_intent_mismatch_or_unavailable" || len(v.Components) != 0 {
		t.Fatal(v)
	}
}

func TestBackhaulLocalRuntimeAdvisory(t *testing.T) {
	fence := int64(2)
	pid := 123
	r := engine.BackhaulRuntimeReading{Role: protocol.BackhaulServer, ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid, UnitActiveState: "active", UnitFileState: "disabled",
		Listeners: &engine.BackhaulListenerEvidence{Complete: true, Control: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, EntryTCP: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, EntryUDP: engine.ListenerEvidence{State: "not_applicable"}}}
	s := ManagedBackhaulEvidence{Node: "node-a", Epoch: "epoch-a", Resource: "backhaul:service", Fence: &fence, SpecSHA256: protocol.Digest([]byte("spec")), StartedAt: time.Unix(100, 0), ObservedAt: time.Unix(101, 0), Reading: &r, PeerState: "unmeasured", ServiceState: "unmeasured"}
	e := RuntimeExpectation{Node: s.Node, Epoch: s.Epoch, Resource: s.Resource, Fence: fence, SpecSHA256: s.SpecSHA256, BackhaulRole: protocol.BackhaulServer}
	check := func(want string) LocalRuntimeAssessment {
		t.Helper()
		v, err := AssessBackhaulLocalRuntime(s, e)
		if err != nil || v.State != want || v.PeerState != "unmeasured" || v.ServiceState != "unmeasured" {
			t.Fatal(v, err, want)
		}
		return v
	}
	v := check("local_ready")
	if v.Components[5].State != "not_applicable" {
		t.Fatal(v)
	}
	// The same exact managed revision reports its actual listener
	// applicability; a mistaken caller policy must not hide a required UDP entry.
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "absent"}
	v, err := AssessBackhaulLocalRuntime(s, e)
	if err != nil || v.State != "unknown" || v.Components[5].Reason != "udp_applicability_mismatch" {
		t.Errorf("required UDP hidden by caller expectation: %+v, %v", v, err)
	}
	r.Listeners.EntryUDP = engine.ListenerEvidence{}
	v, err = AssessBackhaulLocalRuntime(s, e)
	if err != nil || v.State != "unknown" || v.Components[5].Reason != "udp_applicability_unverified" {
		t.Errorf("missing UDP applicability certified readiness: %+v, %v", v, err)
	}
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "not_applicable"}
	e.RequireUDP = true
	check("unknown")
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "absent"}
	check("local_not_ready")
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "verified", OwnedMatch: true}
	check("local_ready")
	r.Listeners.Complete = false
	check("unknown")
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "conflict", OwnedMatch: true}
	check("local_not_ready")
	r.ProcessState = "unknown"
	check("unknown")
	r.ProcessState = "verified"
	r.Listeners.Complete = true
	r.Listeners.EntryUDP = engine.ListenerEvidence{State: "verified", OwnedMatch: true}
	s.Reason = "adapter_observation_failed"
	s.Failure = &diagnostic.Details{}
	r.Reason = "listener_inventory_unavailable"
	v = check("unknown")
	if v.Components[0].State != "satisfied" || v.Components[2].State != "satisfied" {
		t.Fatal(v)
	}
	// A definite independent missing requirement remains visible
	// even when another native component failed.
	r.Listeners.EntryTCP = engine.ListenerEvidence{State: "absent"}
	check("local_not_ready")
	r.Listeners = nil
	r.Role = protocol.BackhaulClient
	e.BackhaulRole = protocol.BackhaulClient
	e.RequireUDP = false
	s.Reason = ""
	s.Failure = nil
	r.Reason = ""
	check("local_ready")
	pid = 0
	r.ProcessState = "no_main_pid"
	check("local_not_ready")
	r.Role = protocol.BackhaulServer
	check("unknown")
	e.Epoch = "other"
	check("unknown")
}

func TestReceiptFreshnessNeverSourceAge(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		at    time.Time
		state string
	}{{time.Time{}, "unknown"}, {now.Add(time.Nanosecond), "unknown"}, {now, "recent"}, {now.Add(-time.Minute), "recent"}, {now.Add(-time.Minute - time.Nanosecond), "stale"}} {
		v, err := AssessReceiptFreshness(tc.at, now, time.Minute)
		if err != nil || v.State != tc.state || !v.ReceivedAt.Equal(tc.at) || !v.EvaluatedAt.Equal(now) || tc.state == "unknown" && v.Age != nil {
			t.Fatal(tc, v, err)
		}
	}
	v, err := AssessReceiptFreshness(time.Date(1700, 1, 1, 0, 0, 0, 0, time.UTC), now, time.Duration(math.MaxInt64))
	if err != nil || v.State != "stale" || v.Age != nil {
		t.Fatal(v, err)
	}
	if _, err = AssessReceiptFreshness(now, now, 0); err == nil {
		t.Fatal("missing policy")
	}
}

func TestBackhaulUDPTransportRuntime(t *testing.T) {
	fence, pid := int64(2), 123
	ok := engine.ListenerEvidence{State: "verified", OwnedMatch: true}
	r := engine.BackhaulRuntimeReading{Role: protocol.BackhaulServer, Transport: protocol.BackhaulUDP, ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid, UnitActiveState: "active",
		Listeners: &engine.BackhaulListenerEvidence{Complete: true, Control: ok, TunnelUDP: &ok, EntryTCP: engine.ListenerEvidence{State: "not_applicable"}, EntryUDP: ok}}
	s := ManagedBackhaulEvidence{Node: "node-a", Epoch: "epoch-a", Resource: "backhaul:service", Fence: &fence, SpecSHA256: protocol.Digest([]byte("udp")), StartedAt: time.Unix(100, 0), ObservedAt: time.Unix(101, 0), Reading: &r, PeerState: "unmeasured", ServiceState: "unmeasured"}
	e := RuntimeExpectation{Node: s.Node, Epoch: s.Epoch, Resource: s.Resource, Fence: fence, SpecSHA256: s.SpecSHA256, BackhaulRole: r.Role, BackhaulTransport: r.Transport}
	check := func(want string) {
		t.Helper()
		got, err := AssessBackhaulLocalRuntime(s, e)
		if err != nil || got.State != want || got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" {
			t.Fatalf("want %s got %+v %v", want, got, err)
		}
	}
	check("local_ready")
	r.Listeners.TunnelUDP = nil
	check("unknown")
	r.Listeners.TunnelUDP = &engine.ListenerEvidence{State: "absent"}
	check("local_not_ready")
	r.Listeners.TunnelUDP = &ok
	r.Listeners.EntryTCP = ok
	check("unknown")
	r.Listeners.EntryTCP = engine.ListenerEvidence{State: "not_applicable"}
	r.Transport = ""
	check("unknown")
}
