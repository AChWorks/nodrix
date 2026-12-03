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
