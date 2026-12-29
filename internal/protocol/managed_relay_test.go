package protocol

import "testing"

func TestManagedRelayCodec(t *testing.T) {
	target, err := RelayTarget("https://CTRL.example./")
	if err != nil || target != "ctrl.example:443" {
		t.Fatal(target, err)
	}
	for _, bad := range []string{"http://test", "https://user@example.com", "https://example.com/a", "https://0.0.0.0:123", "https://[::]:0", "https://example.com:"} {
		if _, e := RelayTarget(bad); e == nil {
			t.Fatal("bad target", bad)
		}
	}
	s := ManagedRelay{Method: RelayTCP, Management: RelayEndpoint{Listen: "[::1]:8001", Address: "relay.example:443", Target: target}}
	c := Command{Version: CommandManagedRelayVersion, ID: "op", Node: "n", Epoch: "e", Actor: "panel-owner:test", Action: "ensure", Resource: Resource{Engine: "relay", Instance: "hub", Relay: &s}}
	if err := c.Validate(); err != nil || c.ResourceFeatureSupported(nil) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal(err)
	}
	for _, change := range []func(*ManagedRelay){
		func(v *ManagedRelay) { v.Method = "unknown" },
		func(v *ManagedRelay) { v.Management.Listen = ":8001" },
		func(v *ManagedRelay) { v.Management.Listen = "example.com:8001" },
		func(v *ManagedRelay) { v.Management.Target = "RELAY.EXAMPLE.:443" },
		func(v *ManagedRelay) { v.Management.Address = ":1234" },
		func(v *ManagedRelay) {
			v.Enrollment = &RelayEndpoint{Listen: v.Management.Listen, Address: "relay.example:444", Target: "other.example:444"}
		},
	} {
		next := s
		change(&next)
		if next.Validate() == nil {
			t.Fatal("bad spec", next)
		}
	}
	c.Version = Version
	if c.Validate() == nil {
		t.Fatal("unsupported codec accepted")
	}
}
