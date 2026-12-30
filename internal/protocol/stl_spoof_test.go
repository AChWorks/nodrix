package protocol

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSpoofResourceCodec(t *testing.T) {
	s := &STLSpoofConfig{Role: "recipient", OuterProtocol: "udp", ListenPort: 5000, PeerPort: 5001,
		LocalPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", PeerPublicKey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"}
	l := &Link{Backend: STLModeSpoof, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/32", Peer: "10.0.0.2/32",
		Carrier: &STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stlsfixture", Spoof: s}}
	v := Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: l}
	c := Command{ID: "inspect", Node: "node-a", Epoch: "epoch-a", Actor: "actor", Action: "inspect", Resource: v, InstanceLifecycle: &InstanceLifecycleSelection{}}
	c.Version = c.WireVersion()
	if err := c.Validate(); err != nil || c.Version != CommandSTLProtectedVersion || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal(err)
	}
	for _, feature := range []string{ResourceFeatureSTLSpoof, ResourceFeatureSTLCarrier, ResourceFeatureSTLProtected, ResourceFeatureInstanceLifecycle} {
		if c.ResourceFeatureSupported(slices.DeleteFunc(ResourceFeatures(), func(f string) bool { return f == feature })) {
			t.Fatal("missing", feature)
		}
	}
	raw, _ := json.Marshal(c)
	var round Command
	if json.Unmarshal(raw, &round) != nil || round.Fingerprint() != c.Fingerprint() {
		t.Fatal("public resource round trip")
	}
	for _, bad := range []string{"192.0.2.1:5000", "::1:6000", "10.2.3.4:0", "10.2.3.4:6000,10.2.3.4:6000"} {
		s.BindAlternates = bad
		if v.Validate() == nil {
			t.Fatal("invalid alternate", bad)
		}
	}
	s.BindAlternates = ""
	s.PeerPublicKey = ""
	if v.Validate() == nil {
		t.Fatal("recipient without peer identity")
	}
	s.Role = "creator"
	if err := v.Validate(); err != nil {
		t.Fatal("creator without peer identity", err)
	}
	l.Carrier.MASQUE = &STLMASQUEConfig{}
	if v.Validate() == nil {
		t.Fatal("mixed modes")
	}
}
