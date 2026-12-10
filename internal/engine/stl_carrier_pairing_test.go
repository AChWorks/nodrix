package engine

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func reviewedCarrierFixture(mode string) protocol.STLQuickPairing {
	p := protocol.STLQuickPairing{Handoff: protocol.HandoffSelection{ID: "fixture", Sender: "a", Recipient: "b", Mode: mode, LinkID: providerFixtureID}}
	c := &protocol.STLCarrierCreate{LinkID: providerFixtureID, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.90.0.1/30", Peer: "10.90.0.2/30"}
	switch mode {
	case "wss":
		c.WSS = &protocol.STLWSSConfig{Role: "listen", TCPPort: 1443, TLSServerName: "fixture.example"}
		c.PeerForwardUDPPort = 51900
	case "quic":
		c.QUIC = &protocol.STLQUICConfig{Role: "listen", UDPPort: 1443, TLSServerName: "fixture.example"}
		c.PeerForwardUDPPort = 51900
	case "masque":
		c.MASQUE = &protocol.STLMASQUEConfig{Role: "listen", TCPPort: 1443, TLSServerName: "fixture.example"}
		c.Local, c.Peer = "10.90.0.1/32", "10.90.0.2/32"
		c.UnderlayLocal, c.UnderlayPeer = "2001:0db8::1", "2001:db8::2"
	}
	if mode != "masque" {
		c.WireGuard = &protocol.STLCarrierWireGuardCreate{ListenPort: 51820, PeerPort: 51821, PeerKeepalive: 25}
	}
	p.Carrier = c
	return p
}

func carrierCapabilitiesFixture(mode string) STLProviderCapabilities {
	encapsulation := "udp"
	if mode == "masque" {
		encapsulation = "tls"
	}
	return STLProviderCapabilities{Schema: 1, IntentSchema: 1, ResponseSchema: 1, Modes: []STLProviderMode{{
		Backend: STLCarrierBackend(mode), Encapsulation: encapsulation, Implementation: "supported",
		CreateCommand: "create-" + mode, CreateSchemas: []int{1}, PairingFormat: "protected_" + mode + "_json", PairingSchemas: []int{1},
		UnderlayFamilies: []string{"ipv4", "ipv6"}, LinkAddressFamilies: []string{"ipv4"},
	}}}
}

func TestReviewedCarrierRequestAndClaims(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque"} {
		t.Run(mode, func(t *testing.T) {
			p := reviewedCarrierFixture(mode)
			caps := carrierCapabilitiesFixture(mode)
			req, err := reviewedCarrierRequest(*p.Carrier, caps)
			if err != nil || req.Schema != 1 || req.ID != p.Handoff.LinkID {
				t.Fatal("native schema", req, err)
			}
			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, field := range []string{"private_key", "provider_incarnation", "confirmation", "certificate_file"} {
				if strings.Contains(string(raw), field) {
					t.Fatal("unexpected creator field", field)
				}
			}
			var want []string
			switch mode {
			case "wss":
				want = []string{"udp:[::]:51820", "tcp:192.0.2.1:1443"}
			case "quic":
				want = []string{"udp:[::]:51820", "udp:192.0.2.1:1443"}
			case "masque":
				want = []string{"tcp:[2001:db8::1]:1443"}
			}
			got, err := ReviewedCarrierClaims(p, "a")
			if err != nil || !slices.Equal(got, want) {
				t.Fatal("reservation claims", got, want, err)
			}
			receiver, err := p.Reservation("b")
			if err != nil || receiver.Validate() == nil {
				t.Fatal("reservation promoted to committed identity")
			}
			cmd := protocol.Command{Version: protocol.CommandSTLQuickPairingVersion, ID: "create", Node: "a", Epoch: "epoch", Actor: "owner", Action: "ensure", QuickPairing: &protocol.STLQuickPairingOperation{Selection: p}}
			cmd.Resource, _ = p.Reservation("a")
			if cmd.Validate() != nil || !cmd.ResourceFeatureSupported(protocol.ResourceFeatures()) {
				t.Fatal("typed reviewed command rejected", cmd.Validate())
			}
			older := slices.DeleteFunc(protocol.ResourceFeatures(), func(s string) bool { return s == protocol.ResourceFeatureSTLCarrierPairing })
			if cmd.ResourceFeatureSupported(older) {
				t.Fatal("older agent received unsupported reviewed carrier")
			}
			if mode == "quic" {
				f := false
				p.Carrier.QUIC.PublicHTTP3 = &f
				if _, err = reviewedCarrierRequest(*p.Carrier, caps); err == nil {
					t.Fatal("v1 silently dropped explicit v2 selection")
				}
				caps.Modes[0].CreateSchemas = []int{1, 2}
				caps.Modes[0].PairingSchemas = []int{1, 2}
				if r, err := reviewedCarrierRequest(*p.Carrier, caps); err != nil || r.Schema != 2 {
					t.Fatal("v2 selection", r, err)
				}
			}
			caps.Modes[0].PairingSchemas = nil
			if _, err = reviewedCarrierRequest(*p.Carrier, caps); err == nil {
				t.Fatal("missing native pairing contract admitted")
			}
		})
	}
}

func TestReviewedCarrierPreResultRecoveryPreservesOriginal(t *testing.T) {
	for _, mode := range []string{"wss", "quic", "masque"} {
		p := reviewedCarrierFixture(mode)
		// No selected binary: pre-result ambiguity must not invoke ordinary
		// reconfiguring Ensure or create a substitute identity.
		_, err := (STL{}).RecoverReviewedQuickLinkSender(context.Background(), p, []byte("fixture original"), nil)
		if err == nil || !strings.Contains(err.Error(), "retained original-result evidence") {
			t.Fatal(mode, err)
		}
	}
}
