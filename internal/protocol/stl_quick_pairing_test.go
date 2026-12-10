package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

const quickPairID = "lnk_1234567890abcdef1234567890abcdef"

func quickPairSelection(mode string) HandoffSelection {
	return HandoffSelection{ID: "pair-fixture", Sender: "a", Recipient: "b", Mode: mode, LinkID: quickPairID}
}

func quickWGResource(c STLWireGuardCreate, localKey, peerKey byte, incarnation string) Resource {
	key := func(v byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{v}, 32)) }
	return Resource{Engine: "stl", Instance: c.LinkID, Link: &Link{
		Backend: STLModeWireGuard, UnderlayLocal: c.UnderlayLocal, UnderlayPeer: c.UnderlayPeer,
		Local: c.Local, Peer: c.Peer, WireGuard: &WireGuardLink{
			LocalPublicKey: key(localKey), PeerPublicKey: key(peerKey),
			ListenPort: c.ListenPort, PeerPort: c.PeerPort, LocalKeepalive: c.LocalKeepalive,
			PeerKeepalive: c.PeerKeepalive, LocalRoutedPrefixes: c.LocalRoutedPrefixes,
			PeerRoutedPrefixes: c.PeerRoutedPrefixes, ProviderIncarnation: incarnation,
		},
	}}
}

func TestReviewedQuickPairingWireGuard(t *testing.T) {
	c := STLWireGuardCreate{LinkID: quickPairID, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2",
		Local: "10.1.0.1/30", Peer: "10.1.0.2/30", ListenPort: 51820, PeerPort: 51900,
		PeerKeepalive: 20, LocalRoutedPrefixes: []string{"10.2.0.0/24", "10.2.0.0/24"},
		PeerRoutedPrefixes: []string{"0.0.0.0/0"}}
	pair := STLQuickPairing{Handoff: quickPairSelection("wireguard"), WireGuard: &c}
	// The initial review has only public requested inputs. Preserve it
	// exactly across serialization, without guessing native identities.
	raw, err := json.Marshal(pair)
	if err != nil || pair.Validate() != nil {
		t.Fatal("valid native selection rejected", err)
	}
	for _, field := range []string{"public_key", "private_key", "provider_incarnation", "confirmation"} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatal("review requires a generated identity or protected field")
		}
	}
	var retained STLQuickPairing
	if err := json.Unmarshal(raw, &retained); err != nil {
		t.Fatal(err)
	}
	roundtrip, err := json.Marshal(retained)
	if err != nil || !bytes.Equal(raw, roundtrip) {
		t.Fatal("reviewed selection changed", err)
	}
	senderConfig, err := c.Canonical()
	if err != nil || len(c.LocalRoutedPrefixes) != 2 || len(senderConfig.LocalRoutedPrefixes) != 1 {
		t.Fatal("canonical routing changed original review", err)
	}
	sender := quickWGResource(senderConfig, 1, 2, "i1:11111111111111111111111111111111")
	recipient := quickWGResource(senderConfig.Recipient(), 2, 1, "i1:22222222222222222222222222222222")
	if !retained.MatchesPair(sender, recipient) {
		t.Fatal("exact asymmetric native pair rejected")
	}
	wrongKey := quickWGResource(senderConfig.Recipient(), 3, 1, "")
	if retained.MatchesPair(sender, wrongKey) || retained.MatchesPair(sender, sender) {
		t.Fatal("different generated keys or endpoint direction accepted")
	}
	changed := senderConfig.Recipient()
	changed.ListenPort++
	if retained.MatchesPair(sender, quickWGResource(changed, 2, 1, "")) {
		t.Fatal("different reviewed port accepted")
	}
	changed = senderConfig.Recipient()
	changed.PeerRoutedPrefixes = nil
	if retained.MatchesPair(sender, quickWGResource(changed, 2, 1, "")) {
		t.Fatal("different native routed intent accepted")
	}
	foreign := sender
	foreign.Instance = "lnk_99999999999999999999999999999999"
	if retained.MatchesSender(foreign) {
		t.Fatal("unrelated link accepted")
	}
	retained.Handoff.LinkID = foreign.Instance
	if retained.Validate() == nil {
		t.Fatal("mismatched transfer and creator identities accepted")
	}
}

func TestReviewedQuickPairingIPsec(t *testing.T) {
	for _, encap := range []string{"esp", "nat-t"} {
		t.Run(encap, func(t *testing.T) {
			e := STLIPsecEndpoint{LinkID: quickPairID, Encapsulation: encap, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30"}
			mtu := STLMTUPolicy{Mode: "manual", Bytes: 1360}
			pair := STLQuickPairing{Handoff: quickPairSelection("ipsec"), IPsec: &STLIPsecCreate{STLIPsecEndpoint: e, MTU: &mtu}}
			makeResource := func(v STLIPsecEndpoint, incarnation string) Resource {
				mode := STLModeIPsecESP
				if v.Encapsulation == "nat-t" {
					mode = STLModeIPsecNATT
				}
				return Resource{Engine: "stl", Instance: v.LinkID, Link: &Link{Backend: mode, UnderlayLocal: v.UnderlayLocal, UnderlayPeer: v.UnderlayPeer, Local: v.Local, Peer: v.Peer,
					IPsec: &STLIPsecLink{ProviderIncarnation: incarnation}, Native: &STLPlainConfig{MTU: &mtu}}}
			}
			sender := makeResource(e, "i1:11111111111111111111111111111111")
			recipient := makeResource(e.Recipient(), "i1:22222222222222222222222222222222")
			// Recipient's local native default need not equal sender MTU.
			recipient.Link.Native = nil
			if pair.Validate() != nil || !pair.MatchesPair(sender, recipient) {
				t.Fatal("valid native pairing/defaults rejected")
			}
			other := *recipient.Link
			other.Backend = STLModeIPsecESP
			if encap == "esp" {
				other.Backend = STLModeIPsecNATT
			}
			wrong := recipient
			wrong.Link = &other
			if pair.MatchesPair(sender, wrong) {
				t.Fatal("different native encapsulation accepted")
			}
			sender.Link.Native = nil
			if pair.MatchesSender(sender) {
				t.Fatal("explicit sender MTU lost")
			}
			pair.IPsec.MTU = nil
			if !pair.MatchesPair(sender, recipient) {
				t.Fatal("omitted native MTU needlessly restricted")
			}
		})
	}
}
