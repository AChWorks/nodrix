package protocol

import "errors"

// These are the reviewed public inputs of the native creator, before
// STL has generated any public keys or provider incarnation. They are
// not managed Resource specifications and contain no protected offer
// bytes, private keys, provider confirmation or fabricated readback.
type STLWireGuardCreate struct {
	LinkID              string   `json:"link_id"`
	UnderlayLocal       string   `json:"underlay_local"`
	UnderlayPeer        string   `json:"underlay_peer"`
	Local               string   `json:"local"`
	Peer                string   `json:"peer"`
	ListenPort          uint16   `json:"listen_port"`
	PeerPort            uint16   `json:"peer_port"`
	LocalKeepalive      uint16   `json:"local_keepalive,omitempty"`
	PeerKeepalive       uint16   `json:"peer_keepalive,omitempty"`
	LocalRoutedPrefixes []string `json:"local_routed_prefixes,omitempty"`
	PeerRoutedPrefixes  []string `json:"peer_routed_prefixes,omitempty"`
}

// Canonical reuses the native creator's existing intrinsic validation
// and set-valued route normalization. No generated identities are needed.
func (c STLWireGuardCreate) Canonical() (STLWireGuardCreate, error) {
	if !ValidSTLLinkID(c.LinkID) || c.ListenPort == 0 || c.PeerPort == 0 {
		return c, errors.New("select exact new WireGuard Link identity and UDP ports")
	}
	if err := ValidateSTLIPv4Endpoints(c.UnderlayLocal, c.UnderlayPeer, c.Local, c.Peer); err != nil {
		return c, err
	}
	local, err := WireGuardPrefixSet(c.LocalRoutedPrefixes)
	if err != nil {
		return c, err
	}
	peer, err := WireGuardPrefixSet(c.PeerRoutedPrefixes)
	if err != nil {
		return c, err
	}
	c.LocalRoutedPrefixes, c.PeerRoutedPrefixes = local, peer
	return c, nil
}

func (c STLWireGuardCreate) Validate() error {
	_, err := c.Canonical()
	return err
}

func (c STLWireGuardCreate) Recipient() STLWireGuardCreate {
	c.UnderlayLocal, c.UnderlayPeer = c.UnderlayPeer, c.UnderlayLocal
	c.Local, c.Peer = c.Peer, c.Local
	c.ListenPort, c.PeerPort = c.PeerPort, c.ListenPort
	c.LocalKeepalive, c.PeerKeepalive = c.PeerKeepalive, c.LocalKeepalive
	c.LocalRoutedPrefixes, c.PeerRoutedPrefixes = c.PeerRoutedPrefixes, c.LocalRoutedPrefixes
	return c
}

// MatchesResource compares reviewed public endpoint inputs with the
// native projection. The caller separately verifies the native resource
// and its generated identity through the existing provider boundary.
func (c STLWireGuardCreate) MatchesResource(v Resource) bool {
	if v.Engine != "stl" || v.Instance != c.LinkID || v.Link == nil || v.Link.WireGuard == nil || v.Link.Backend != STLModeWireGuard {
		return false
	}
	l, w := v.Link, v.Link.WireGuard
	return l.UnderlayLocal == c.UnderlayLocal && l.UnderlayPeer == c.UnderlayPeer &&
		l.Local == c.Local && l.Peer == c.Peer && w.ListenPort == c.ListenPort && w.PeerPort == c.PeerPort &&
		w.LocalKeepalive == c.LocalKeepalive && w.PeerKeepalive == c.PeerKeepalive &&
		SameWireGuardPrefixSet(w.LocalRoutedPrefixes, c.LocalRoutedPrefixes) && SameWireGuardPrefixSet(w.PeerRoutedPrefixes, c.PeerRoutedPrefixes)
}

type STLIPsecEndpoint struct {
	LinkID        string `json:"link_id"`
	Encapsulation string `json:"encapsulation"`
	UnderlayLocal string `json:"underlay_local"`
	UnderlayPeer  string `json:"underlay_peer"`
	Local         string `json:"local"`
	Peer          string `json:"peer"`
}

func (e STLIPsecEndpoint) Validate() error {
	if !ValidSTLLinkID(e.LinkID) || (e.Encapsulation != "esp" && e.Encapsulation != "nat-t") {
		return errors.New("select exact IPsec Link ID and native ESP or NAT-T")
	}
	return ValidateSTLIPv4Endpoints(e.UnderlayLocal, e.UnderlayPeer, e.Local, e.Peer)
}

func (e STLIPsecEndpoint) Recipient() STLIPsecEndpoint {
	e.UnderlayLocal, e.UnderlayPeer = e.UnderlayPeer, e.UnderlayLocal
	e.Local, e.Peer = e.Peer, e.Local
	return e
}

func (e STLIPsecEndpoint) MatchesResource(v Resource) bool {
	if v.Engine != "stl" || v.Instance != e.LinkID || v.Link == nil || !v.Link.IsIPsec() {
		return false
	}
	_, encap := v.Link.STLNativeMode()
	return encap == e.Encapsulation && v.Link.UnderlayLocal == e.UnderlayLocal &&
		v.Link.UnderlayPeer == e.UnderlayPeer && v.Link.Local == e.Local && v.Link.Peer == e.Peer
}

type STLIPsecCreate struct {
	STLIPsecEndpoint
	MTU *STLMTUPolicy `json:"mtu,omitempty"`
}

func (c STLIPsecCreate) MatchesResource(v Resource) bool {
	return c.STLIPsecEndpoint.MatchesResource(v) &&
		(c.MTU == nil || v.Link.Native != nil && v.Link.Native.MTU != nil && *v.Link.Native.MTU == *c.MTU)
}

// Native Quick Link and carrier families use a common reviewed selection;
// the carrier inputs retain their distinct provider-specific shape. This value
// describes the selected transfer and native inputs, not an admission,
// executable command or receipt. Do not generate keys to fill it.
type STLQuickPairing struct {
	Handoff   HandoffSelection    `json:"handoff"`
	WireGuard *STLWireGuardCreate `json:"wireguard,omitempty"`
	IPsec     *STLIPsecCreate     `json:"ipsec,omitempty"`
	Carrier   *STLCarrierCreate   `json:"carrier,omitempty"`
}

func (p STLQuickPairing) Validate() error {
	if err := p.Handoff.Validate(); err != nil {
		return err
	}
	switch p.Handoff.Mode {
	case "wireguard":
		if p.WireGuard != nil && p.IPsec == nil && p.Carrier == nil && p.WireGuard.LinkID == p.Handoff.LinkID {
			return p.WireGuard.Validate()
		}
	case "ipsec":
		if p.IPsec != nil && p.WireGuard == nil && p.Carrier == nil && p.IPsec.LinkID == p.Handoff.LinkID {
			if err := p.IPsec.Validate(); err != nil {
				return err
			}
			if p.IPsec.MTU != nil {
				return p.IPsec.MTU.Validate()
			}
			return nil
		}
	case "wss", "quic", "masque", STLModeSpoof:
		if p.Carrier != nil && p.WireGuard == nil && p.IPsec == nil && p.Carrier.LinkID == p.Handoff.LinkID && p.Carrier.Mode() == p.Handoff.Mode {
			return p.Carrier.Validate()
		}
	}
	return errors.New("select exact native protected creator and matching transfer identity")
}

func (p STLQuickPairing) MatchesSender(v Resource) bool {
	if p.Validate() != nil || v.Validate() != nil || v.Key() != p.Handoff.Resource() {
		return false
	}
	if p.WireGuard != nil {
		return p.WireGuard.MatchesResource(v)
	}
	if p.Carrier != nil {
		return p.Carrier.matchesResource(v, false)
	}
	return p.IPsec.MatchesResource(v)
}

// MatchesPair binds independently observed public endpoints to the
// reviewed selection, including the actual complementary WireGuard keys.
// IPsec private-material equivalence is established by exact native import
// of the retained original, never inferred from matching public addresses.
func (p STLQuickPairing) MatchesPair(sender, recipient Resource) bool {
	if !p.MatchesSender(sender) || recipient.Validate() != nil || recipient.Key() != p.Handoff.Resource() {
		return false
	}
	if p.WireGuard != nil {
		if !p.WireGuard.Recipient().MatchesResource(recipient) {
			return false
		}
		a, b := sender.Link.WireGuard, recipient.Link.WireGuard
		return a.LocalPublicKey == b.PeerPublicKey && a.PeerPublicKey == b.LocalPublicKey
	}
	if p.Carrier != nil {
		if !p.Carrier.matchesResource(recipient, true) {
			return false
		}
		if p.Carrier.Spoof != nil {
			a, b := sender.Link.Carrier.Spoof, recipient.Link.Carrier.Spoof
			return b.PeerPublicKey == a.LocalPublicKey && (a.PeerPublicKey == "" || a.PeerPublicKey == b.LocalPublicKey)
		}
		if a, b := sender.Link.WireGuard, recipient.Link.WireGuard; a != nil && b != nil {
			return a.LocalPublicKey == b.PeerPublicKey && a.PeerPublicKey == b.LocalPublicKey
		}
		return sender.Link.WireGuard == nil && recipient.Link.WireGuard == nil
	}
	return p.IPsec.Recipient().MatchesResource(recipient)
}
