package controller

import (
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSpoofInventoryAndAddressReferences(t *testing.T) {
	s := &protocol.STLSpoofConfig{Role: "recipient", BindIPv4: "10.1.2.3", BindAlternates: "10.1.2.4:1200,10.1.2.3:1400", PeerAlternates: "192.0.2.4:9900", LocalAlternates: "10.1.2.3:9900", Interface: "10.1.2.3"}
	r := protocol.Resource{Engine: "stl", Link: &protocol.Link{Backend: protocol.STLModeSpoof, Carrier: &protocol.STLCarrierLink{Spoof: s}}}
	mode, role := monitoringInstanceRecordedModeRole(r)
	if mode != "spoof" || role != "recipient" {
		t.Fatal(mode, role)
	}
	c := addressReferenceCollector{address: "10.1.2.3", replacement: "192.0.2.4"}
	c.resource("", r)
	want := []AddressReference{
		{"link.carrier.spoof.bind_ipv4", "bind", "current"},
		{"link.carrier.spoof.local_alternates[0]", "local", "current"},
		{"link.carrier.spoof.peer_alternates[0]", "peer", "replacement"},
		{"link.carrier.spoof.bind_alternates[1]", "bind", "current"},
	}
	if !slices.Equal(c.items, want) {
		t.Fatal(c.items)
	}
}
