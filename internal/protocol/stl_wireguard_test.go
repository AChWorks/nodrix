package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"
)

func TestNativeWireGuardWireAndTelemetry(t *testing.T) {
	w := &WireGuardLink{LocalPublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		PeerPublicKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)), ListenPort: 51820, PeerPort: 51821,
		LocalRoutedPrefixes: []string{"10.2.0.1/32"}, PeerRoutedPrefixes: []string{"10.2.0.2/32", "10.3.0.0/24", "10.2.0.2/32"}}
	v := Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111",
		Link: &Link{Backend: STLModeWireGuard, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30", WireGuard: w}}
	c := Command{Version: Version, ID: "op", Node: "node", Epoch: "epoch", Actor: "fixture", Action: "adopt", Resource: v}
	if c.Validate() != nil || c.RequiredResourceFeature() != ResourceFeatureSTLWireGuard || !c.RequiresExtendedStorage() ||
		c.ResourceFeatureSupported([]string{ResourceFeatureGREFou, ResourceFeatureFRP}) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("native WG feature identity missing")
	}
	allowed, err := v.Link.WireGuardAllowedIPs()
	if err != nil || !slices.Equal(allowed, []string{"10.1.0.2/32", "10.2.0.2/32", "10.3.0.0/24"}) {
		t.Fatal(allowed, err)
	}
	original := c.Fingerprint()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var lossy Command
	if err = json.Unmarshal(b, &lossy); err != nil {
		t.Fatal(err)
	}
	lossy.Resource.Link.WireGuard = nil
	if lossy.Validate() == nil || lossy.Fingerprint() == original || !lossy.RequiresExtendedStorage() {
		t.Fatal("lossy WG admitted")
	}
	for _, backend := range NativeSTLBackends() {
		v.Link.Backend = backend
		if v.Validate() == nil {
			t.Fatal("WG config admitted on plain mode")
		}
	}
	v.Link.Backend = STLModeWireGuard
	w.PeerRoutedPrefixes = []string{"10.2.0.2/24"}
	if v.Validate() == nil {
		t.Fatal("host bits admitted as network CIDR")
	}
	w.PeerRoutedPrefixes = []string{"0.0.0.0/0"}
	if v.Validate() != nil {
		t.Fatal("explicit canonical prefix arbitrarily disallowed")
	}
	raw := json.RawMessage(`{"resource":"stl:lnk_11111111111111111111111111111111","backend":"wireguard"}`)
	p := TelemetryPublication{TelemetryPosition: TelemetryPosition{Version: Version, Node: "node", Epoch: "epoch", Stream: "stream", Sequence: 1, LastSequence: 1, PayloadSHA256: Digest(raw)}, Observation: raw}
	if p.Validate() == nil {
		t.Fatal("missing WG feature accepted")
	}
	p.ResourceFeature = ResourceFeatureSTLWireGuard
	if p.Validate() != nil || !p.RequiresExtendedStorage() {
		t.Fatal("valid WG feature rejected")
	}
}
