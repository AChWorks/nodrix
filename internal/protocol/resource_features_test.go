package protocol

import (
	"encoding/json"
	"testing"
)

func TestGREFouWireIdentityAndFeature(t *testing.T) {
	l := Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30"}
	v := Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &l}
	c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "ensure", Resource: v}
	legacy, err := json.Marshal(c)
	if err != nil || c.Validate() != nil || c.RequiresExtendedStorage() || !c.ResourceFeatureSupported(nil) {
		t.Fatal(c, err)
	}
	var oldShape struct {
		Resource struct{ Link map[string]json.RawMessage }
	}
	if err = json.Unmarshal(legacy, &oldShape); err != nil || oldShape.Resource.Link["udp_port"] != nil {
		t.Fatal("legacy shape changed", err)
	}
	oldFP := c.Fingerprint()
	l.Backend, l.UDPPort = STLModeGREFou, 55347
	if c.Validate() != nil || !c.RequiresExtendedStorage() || c.RequiredResourceFeature() != ResourceFeatureGREFou || c.Fingerprint() == oldFP || c.ResourceFeatureSupported(nil) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("FOU wire not differentiated")
	}
	raw, _ := json.Marshal(c)
	// Simulate a legacy decoder losing the additional port, but not
	// the distinct mode. It cannot become a valid native GRE command.
	var lost Command
	if json.Unmarshal(raw, &lost) != nil {
		t.Fatal("decode")
	}
	lost.Resource.Link.UDPPort = 0
	if lost.Validate() == nil || lost.Fingerprint() == c.Fingerprint() || !lost.RequiresExtendedStorage() {
		t.Fatal("lossy shape admitted")
	}
	l.Backend = "gre"
	if c.Validate() == nil {
		t.Fatal("native GRE accepted FOU-only port")
	}
	l.Backend = "ipip"
	if c.Validate() == nil {
		t.Fatal("IPIP accepted FOU-only port")
	}
}

func TestGREFouTelemetryMarker(t *testing.T) {
	raw := json.RawMessage(`{"resource":"stl:lnk_11111111111111111111111111111111","backend":"gre-fou"}`)
	p := TelemetryPublication{TelemetryPosition: TelemetryPosition{Version: Version, Node: "node", Epoch: "epoch", Stream: "stream", Sequence: 1, LastSequence: 1, PayloadSHA256: Digest(raw)}, Observation: raw}
	if p.Validate() == nil {
		t.Fatal("unmarked extended observation admitted")
	}
	p.ResourceFeature = ResourceFeatureGREFou
	if p.Validate() != nil || !p.RequiresExtendedStorage() {
		t.Fatal("valid marker rejected")
	}
	p.ResourceFeature = "other"
	if p.Validate() == nil {
		t.Fatal("contradictory marker accepted")
	}
}
