package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Machine capability rows in the selected provider contract. A backend
// with multiple transports does not imply multiple pairing formats.
func TestSTLProviderInventory(t *testing.T) {
	want := []string{"gre/native", "gre/fou", "gre/gue", "ipip/native", "ipip/fou", "ipip/gue", "l2tpv3/native", "wireguard/udp", "ipsec/esp", "ipsec/nat-t", "wireguard-wss/udp", "wireguard-quic/udp", "masque/tls", "spoof/udp", "spoof/native"}
	var got []string
	record := func(l protocol.Link) {
		b, e := l.STLNativeMode()
		got = append(got, b+"/"+e)
	}
	for _, mode := range connectionSTLModes() {
		if mode == protocol.STLModeSpoof {
			continue
		}
		record(protocol.Link{Backend: mode})
	}
	for _, outer := range []string{"udp", "icmp"} {
		record(protocol.Link{Backend: protocol.STLModeSpoof, Carrier: &protocol.STLCarrierLink{Spoof: &protocol.STLSpoofConfig{OuterProtocol: outer}}})
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if managedSTLBackends(protocol.STLModeSpoof, engine.STLPreparationPackages) != "spoof" || !connectionQuickMode(protocol.STLModeSpoof) || !slices.Contains(connectionSTLModes(), protocol.STLModeSpoof) {
		t.Fatal("provider selection or pairing mismatch")
	}
}
func TestSpoofConnectionReview(t *testing.T) {
	l := &protocol.Link{Backend: protocol.STLModeSpoof, Carrier: &protocol.STLCarrierLink{Spoof: &protocol.STLSpoofConfig{Role: "creator", ListenPort: 31000, BindIPv4: "192.0.2.122", BindPort: 32000, OuterProtocol: "auto"}}}
	view := connectionReviewMember("en", protocol.Command{Resource: protocol.Resource{Engine: "stl", Link: l}})
	if !strings.Contains(view.Title, "Spoof Direct TUN") {
		t.Fatal(view.Title)
	}
	for label, v := range map[string]string{"Advertised port": "31000", "Local receiver": "192.0.2.122:32000", "Outer protocol": "auto"} {
		if !slices.ContainsFunc(view.Fields, func(f connectionReviewField) bool { return f.Label == label && f.Value == v }) {
			t.Fatal(label, view.Fields)
		}
	}
}
