package evidence

import (
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/protocol"
	"testing"
	"time"
)

func TestProbeEvidenceValidationAndSnapshot(t *testing.T) {
	now := time.Now()
	p := NativeProbeSpec{ID: "tcp", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 42, SourceLocation: ProbeLocation{Group: "region-a"}, TargetLocation: ProbeLocation{Group: "region-b"}, Service: &ProbeObjectRef{ID: "service-a", Revision: "one"}, Dependency: &ProbeDependency{Node: "node-a", Epoch: "epoch-a", Resource: "backhaul:one", Fence: 2, SpecSHA256: protocol.Digest([]byte("spec"))}}
	v := ProbeEvidence{TelemetryIdentity: TelemetryIdentity{Node: "node-a", Epoch: "epoch-a", Resource: p.Resource(), StartedAt: now, ObservedAt: now}, Spec: p, SpecSHA256: p.Revision(), Stage: "connect", Outcome: "success", Reason: "observed_response", Connected: true, LocalEndpoint: "127.0.0.1:2345"}
	id, err := TelemetrySampleIdentity(v)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(v)
	if err = id.ValidatePayload(raw); err != nil {
		t.Fatal(err)
	}
	b := NewRetainedBuilder[ProbeEvidence](v.Node, v.Epoch, v.Resource)
	if err = b.Append(ObservationRef{Stream: "stream", Sequence: 1, PayloadSHA256: protocol.Digest(raw)}, raw); err != nil {
		t.Fatal(err)
	}
	snapshot := b.Seal()
	a, _ := snapshot.Observation(0)
	a.Spec.Service.ID = "changed"
	a.Spec.Dependency.Node = "changed"
	again, _ := snapshot.Observation(0)
	if again.Spec.Service.ID != "service-a" || again.Spec.Dependency.Node != "node-a" {
		t.Fatal("aliased retained data")
	}
	v.Connected = false
	if _, err = TelemetrySampleIdentity(v); err == nil {
		t.Fatal("fabricated success admitted")
	}
	v.Outcome = "timeout"
	v.Reason = "attempt_deadline"
	v.LocalEndpoint = ""
	if _, err = TelemetrySampleIdentity(v); err != nil {
		t.Fatal(err)
	}
	v.Spec.SourceLocation.Group = "changed"
	if _, err = TelemetrySampleIdentity(v); err == nil {
		t.Fatal("changed spec digest accepted")
	}
	v.SpecSHA256 = v.Spec.Revision()
	if f := (ProbeFilters{SourceGroup: "region-a"}); f.Matches(v.Spec) {
		t.Fatal("historical filter treated as current")
	}
	if got := InterpretProbe(&v, true); got.Code != "probe_response_unconfirmed" {
		t.Fatal(got)
	}
	if got := InterpretProbe(&v, false); got.Code != "probe_evidence_unqualified" {
		t.Fatal(got)
	}
}

func TestProbeObservedSourceConsistency(t *testing.T) {
	for _, tc := range []struct {
		name, target, source, local string
		success, valid              bool
	}{
		{"matching_ipv4", "192.0.2.1", "192.0.2.2", "192.0.2.2:1000", true, true},
		{"different_ipv4", "192.0.2.1", "192.0.2.2", "192.0.2.3:1000", true, false},
		{"different_family", "192.0.2.1", "", "[2001:db8::2]:1000", true, false},
		{"different_family_v6", "2001:db8::1", "", "192.0.2.2:1000", true, false},
		{"canonical_ipv6", "2001:db8::1", "2001:0db8:0:0:0:0:0:2", "[2001:db8::2]:1000", true, true},
		{"scoped_ipv6", "fe80::1%eth0", "fe80:0:0:0::2%eth0", "[fe80::2%eth0]:1000", true, true},
		{"scoped_ipv6_index", "fe80::1%2", "fe80::2%2", "[fe80::2%2]:1000", true, true},
		{"wrong_scope", "fe80::1%eth0", "fe80::2%eth0", "[fe80::2%eth1]:1000", true, false},
		{"missing_scope", "fe80::1%eth0", "fe80::2%eth0", "[fe80::2]:1000", true, false},
		{"global_scope_not_required", "2001:db8::1", "2001:db8::2%eth0", "[2001:db8::2]:1000", true, true},
		{"unbound_scoped", "fe80::1%eth0", "", "[fe80::2%eth0]:1000", true, true},
		{"unbound_ipv4", "192.0.2.1", "", "192.0.2.3:1000", true, true},
		{"failed_no_endpoint", "192.0.2.1", "192.0.2.2", "", false, true},
		{"failed_contradiction", "192.0.2.1", "192.0.2.2", "192.0.2.3:1000", false, false},
		{"successful_no_endpoint", "192.0.2.1", "", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NativeProbeSpec{ID: "fixture", Kind: "tcp", Layer: "endpoint", Address: tc.target, BindAddress: tc.source, Port: 42}
			now := time.Now()
			v := ProbeEvidence{TelemetryIdentity: TelemetryIdentity{Node: "node-a", Epoch: "epoch-a", Resource: p.Resource(), StartedAt: now, ObservedAt: now}, Spec: p, SpecSHA256: p.Revision(), Stage: "connect", Outcome: "timeout", Reason: "attempt_deadline", LocalEndpoint: tc.local}
			if tc.success {
				v.Outcome, v.Reason, v.Connected = "success", "observed_response", true
			}
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			_, err = DecodeProbeEvidence(raw)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%t err=%v", tc.valid, err)
			}
		})
	}
}
