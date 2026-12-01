package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRetainedRouteEvidenceDetachment(t *testing.T) {
	pair := pairFixture()
	sample := routeSample(pair.AtoB)
	rawSpec, _ := json.Marshal(pair.AtoB.Resource)
	sample.SpecSHA256 = protocol.Digest(rawSpec)
	anchor := protocol.SourceAnchor("route-anchor")
	order := protocol.RuntimeOrder{Series: "route-series", Sequence: 7}
	typed := WithRuntimeCapture(*sample, anchor, order)
	id, err := TelemetrySampleIdentity(typed)
	if err != nil || id.SourceAnchor != anchor || id.RuntimeOrder != order {
		t.Fatal(id, err)
	}
	raw, err := json.Marshal(typed)
	if err != nil || id.ValidatePayload(raw) != nil {
		t.Fatal(err)
	}
	builder := NewRetainedBuilder[ManagedRouteEvidence](sample.Node, sample.Epoch, sample.Resource)
	ref := ObservationRef{Stream: "stream", Sequence: 1, PayloadSHA256: protocol.Digest(raw), ReceivedAt: time.Now()}
	if err = builder.Append(ref, raw); err != nil {
		t.Fatal(err)
	}
	snap := builder.Seal()
	copied, ok := snap.Observation(0)
	if !ok || copied.Route == nil || copied.Reading == nil || copied.Reading.Selection == nil {
		t.Fatal(copied)
	}
	*copied.Route.Metric = 1234
	*copied.Fence = 123
	*copied.Reading.Selection.Metric = 1234
	copied.Reading.Selection.State = "different"
	retained, ok := snap.Observation(0)
	if !ok || *retained.Route.Metric != *sample.Route.Metric || *retained.Fence != *sample.Fence || *retained.Reading.Selection.Metric != *sample.Reading.Selection.Metric || retained.Reading.Selection.State != "selected" {
		t.Fatal("retained route aliased", retained)
	}
	sample.PeerState = "healthy"
	raw, _ = json.Marshal(sample)
	if _, err = TelemetrySampleIdentity(*sample); err == nil || id.ValidatePayload(raw) == nil {
		t.Fatal("route telemetry claimed peer health")
	}
}
