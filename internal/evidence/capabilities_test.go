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

func TestCapabilityProviderEvidence(t *testing.T) {
	now := time.Now()
	digest := protocol.Digest([]byte("fixture"))
	flag := false
	provider := &engine.STLProviderCapabilities{
		Schema: 1, IntentSchema: 1, ResponseSchema: 1, ConditionalOperations: []string{"ensure"},
		ExpectedAbsentOperations: []string{}, ExpectedDependentOperations: []string{},
		Modes: []engine.STLProviderMode{{Backend: "future-mode", Encapsulation: "native",
			UnderlayFamilies: []string{"ipv4"}, EnsureSchemas: []int{1}, LocalMTUEdit: &flag}},
	}
	a := engine.AdapterCapability{Adapter: "stl", StartedAt: now, ObservedAt: now,
		Profiles: []engine.ModeProfile{}, Checks: []engine.CapabilityCheck{{Name: "stl_provider_contract", State: "observed"}},
		Artifact: &engine.ArtifactEvidence{ConfiguredSHA256: digest, VerifiedSHA256: digest}, Qualification: "needs_validation", STLProvider: provider}
	v := CapabilityEvidence{TelemetryIdentity: TelemetryIdentity{Node: "node-a", Epoch: "epoch-a", Resource: protocol.TelemetryCapabilityResource, StartedAt: now, ObservedAt: now},
		Configured: []string{"stl"}, Adapters: []engine.AdapterCapability{a}, State: "complete"}
	id, err := TelemetrySampleIdentity(v)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(v)
	if err != nil || id.ValidatePayload(raw) != nil {
		t.Fatal("invalid typed payload", err)
	}
	builder := NewRetainedBuilder[CapabilityEvidence](v.Node, v.Epoch, v.Resource)
	if err = builder.Append(ObservationRef{Stream: "fixture", Sequence: 1, PayloadSHA256: protocol.Digest(raw)}, raw); err != nil {
		t.Fatal(err)
	}
	snap := builder.Seal()
	first, ok := snap.Observation(0)
	if !ok || first.Adapters[0].STLProvider == nil {
		t.Fatal("missing retained provider observation")
	}
	got := first.Adapters[0].STLProvider
	got.ConditionalOperations[0] = "other"
	got.Modes[0].EnsureSchemas[0] = 2
	got.Modes[0].UnderlayFamilies[0] = "other"
	*got.Modes[0].LocalMTUEdit = true
	second, _ := snap.Observation(0)
	got = second.Adapters[0].STLProvider
	if got.ConditionalOperations[0] != "ensure" || got.Modes[0].EnsureSchemas[0] != 1 || got.Modes[0].UnderlayFamilies[0] != "ipv4" || *got.Modes[0].LocalMTUEdit {
		t.Fatal("provider evidence alias")
	}
	for _, tc := range []struct {
		name   string
		change func(*engine.AdapterCapability)
	}{
		{"missing artifact", func(a *engine.AdapterCapability) { a.Artifact = nil }},
		{"unverified artifact", func(a *engine.AdapterCapability) { a.Artifact = &engine.ArtifactEvidence{ConfiguredSHA256: digest} }},
		{"unobserved contract", func(a *engine.AdapterCapability) {
			a.Checks = []engine.CapabilityCheck{{Name: "stl_provider_contract", State: "unknown"}}
		}},
		{"duplicate profile", func(a *engine.AdapterCapability) {
			a.STLProvider.Modes = append(a.STLProvider.Modes, a.STLProvider.Modes[0])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := cloneCapabilitySample(v)
			tc.change(&bad.Adapters[0])
			if bad.ValidateReport() == nil {
				t.Fatal("invalid provider observation admitted")
			}
		})
	}
	legacy := cloneCapabilitySample(v)
	legacy.Adapters[0].STLProvider = nil
	if err := legacy.ValidateReport(); err != nil {
		t.Fatal("legacy report no longer valid", err)
	}
	wrong := cloneCapabilitySample(v)
	wrong.Configured[0], wrong.Adapters[0].Adapter = "backhaul", "backhaul"
	if wrong.ValidateReport() == nil {
		t.Fatal("STL contract attached to unrelated adapter")
	}
}
