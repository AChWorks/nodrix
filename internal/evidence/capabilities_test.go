package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCapabilityEvidenceShapeAndDetachedSnapshot(t *testing.T) {
	now := time.Now()
	v := CapabilityEvidence{TelemetryIdentity: TelemetryIdentity{Node: "node-a", Epoch: "epoch-a", Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now},
		Configured: []string{"stl"}, Adapters: []engine.AdapterCapability{{Adapter: "stl", StartedAt: now, ObservedAt: now, Profiles: []engine.ModeProfile{{Mode: "gre", Parameters: []engine.Parameter{{Field: "link.local"}}, Payload: []string{"ipv4"}}}, Checks: []engine.CapabilityCheck{{Name: "version", State: "unknown", Reason: "not_found"}}, Qualification: "needs_validation", Artifact: &engine.ArtifactEvidence{Path: "/fixture/stl"}}}, State: "complete"}
	id, err := TelemetrySampleIdentity(v)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(v)
	if err != nil || id.ValidatePayload(raw) != nil {
		t.Fatal("typed payload", err)
	}
	builder := NewRetainedBuilder[CapabilityEvidence](v.Node, v.Epoch, v.Resource)
	if err = builder.Append(ObservationRef{Stream: "fixture", Sequence: 1, PayloadSHA256: protocol.Digest(raw)}, raw); err != nil {
		t.Fatal(err)
	}
	s := builder.Seal()
	a, ok := s.Observation(0)
	if !ok {
		t.Fatal("missing snapshot")
	}
	a.Configured[0] = "other"
	a.Adapters[0].Artifact.Path = "other"
	a.Adapters[0].Profiles[0].Parameters[0].Field = "other"
	a.Adapters[0].Profiles[0].Payload[0] = "other"
	b, _ := s.Observation(0)
	if b.Configured[0] != "stl" || b.Adapters[0].Artifact.Path != "/fixture/stl" || b.Adapters[0].Profiles[0].Parameters[0].Field != "link.local" || b.Adapters[0].Profiles[0].Payload[0] != "ipv4" {
		t.Fatal("snapshot alias")
	}
	v.Adapters[0].Checks[0].Detail = "private native error"
	if _, err = TelemetrySampleIdentity(v); err == nil {
		t.Fatal("raw native diagnostic admitted")
	}
	v.Adapters = []engine.AdapterCapability{}
	if _, err = TelemetrySampleIdentity(v); err == nil {
		t.Fatal("omitted adapter reported complete")
	}
	v.State = "partial"
	v.FailureClass = "timeout"
	if _, err = TelemetrySampleIdentity(v); err != nil {
		t.Fatal("partial evidence rejected", err)
	}
	v.Configured = []string{}
	v.State = "complete"
	v.FailureClass = ""
	if _, err = TelemetrySampleIdentity(v); err != nil {
		t.Fatal("empty registry rejected", err)
	}
}
