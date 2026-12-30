package protocol

import (
	"errors"
	"net/netip"

	"github.com/AChWorks/nodrix/internal/certificates"
)

// Public reviewed carrier inputs, distinct from generated managed identity.
// Native creation, private material and final admission remain with STL.
type STLCarrierCreate struct {
	Spoof                         *STLSpoofCreate            `json:"spoof,omitempty"`
	LinkID                        string                     `json:"link_id"`
	UnderlayLocal                 string                     `json:"underlay_local"`
	UnderlayPeer                  string                     `json:"underlay_peer"`
	Local                         string                     `json:"local"`
	Peer                          string                     `json:"peer"`
	WSS                           *STLWSSConfig              `json:"wss,omitempty"`
	QUIC                          *STLQUICConfig             `json:"quic,omitempty"`
	MASQUE                        *STLMASQUEConfig           `json:"masque,omitempty"`
	WireGuard                     *STLCarrierWireGuardCreate `json:"wireguard,omitempty"`
	PeerForwardUDPPort            uint16                     `json:"peer_forward_udp_port,omitempty"`
	MTU                           *STLMTUPolicy              `json:"mtu,omitempty"`
	CertificateValidityDays       int                        `json:"certificate_validity_days,omitempty"`
	ListenerCertificateGeneration string                     `json:"listener_certificate_generation,omitempty"`
}

type STLCarrierWireGuardCreate struct {
	ListenPort     uint16 `json:"listen_port"`
	PeerPort       uint16 `json:"peer_port"`
	LocalKeepalive uint16 `json:"local_keepalive,omitempty"`
	PeerKeepalive  uint16 `json:"peer_keepalive,omitempty"`
}

func (c STLCarrierCreate) Mode() string {
	if c.Spoof != nil {
		if c.WSS != nil || c.QUIC != nil || c.MASQUE != nil {
			return ""
		}
		return STLModeSpoof
	}
	switch {
	case c.WSS != nil && c.QUIC == nil && c.MASQUE == nil:
		return "wss"
	case c.QUIC != nil && c.WSS == nil && c.MASQUE == nil:
		return "quic"
	case c.MASQUE != nil && c.WSS == nil && c.QUIC == nil:
		return "masque"
	default:
		return ""
	}
}

func validateCarrierAddresses(backend, underlayLocal, underlayPeer, local, peer string) error {
	if backend != STLModeMASQUE {
		return ValidateSTLIPv4Endpoints(underlayLocal, underlayPeer, local, peer)
	}
	a, e := netip.ParseAddr(underlayLocal)
	b, f := netip.ParseAddr(underlayPeer)
	l, g := netip.ParsePrefix(local)
	p, h := netip.ParsePrefix(peer)
	if e != nil || f != nil || g != nil || h != nil || a.BitLen() != b.BitLen() ||
		a.IsUnspecified() || b.IsUnspecified() || a.IsMulticast() || b.IsMulticast() || a.Zone() != "" || b.Zone() != "" ||
		a == b || !l.Addr().Is4() || !p.Addr().Is4() || l.Addr() == p.Addr() {
		return errors.New("invalid public MASQUE endpoint selection")
	}
	return nil
}

func nativeRoleOpposite(role string) string {
	if role == "listen" {
		return "dial"
	}
	return "listen"
}

func (c STLCarrierCreate) reservation(recipient bool) Resource {
	address := func(s string) string {
		if a, err := netip.ParseAddr(s); err == nil {
			return a.String()
		}
		return s
	}
	prefix := func(s string) string {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.String()
		}
		return s
	}
	l := &Link{UnderlayLocal: address(c.UnderlayLocal), UnderlayPeer: address(c.UnderlayPeer), Local: prefix(c.Local), Peer: prefix(c.Peer), Carrier: &STLCarrierLink{}}
	if recipient {
		l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer = l.UnderlayPeer, l.UnderlayLocal, l.Peer, l.Local
	}
	switch c.Mode() {
	case STLModeSpoof:
		l.Backend, l.Carrier.Spoof = STLModeSpoof, c.spoofReservation(recipient)
	case "wss":
		x := *c.WSS
		if recipient {
			x.Role, x.ForwardUDPPort = nativeRoleOpposite(x.Role), c.PeerForwardUDPPort
		}
		l.Backend, l.Carrier.WSS = STLModeWSS, &x
	case "quic":
		x := *c.QUIC
		if recipient {
			x.Role, x.ForwardUDPPort = nativeRoleOpposite(x.Role), c.PeerForwardUDPPort
		}
		l.Backend, l.Carrier.QUIC = STLModeQUIC, &x
	case "masque":
		x := *c.MASQUE
		if recipient {
			x.Role = nativeRoleOpposite(x.Role)
		}
		l.Backend, l.Carrier.MASQUE = STLModeMASQUE, &x
	}
	if c.WireGuard != nil {
		w := *c.WireGuard
		if recipient {
			w.ListenPort, w.PeerPort = w.PeerPort, w.ListenPort
			w.LocalKeepalive, w.PeerKeepalive = w.PeerKeepalive, w.LocalKeepalive
		}
		l.WireGuard = &WireGuardLink{ListenPort: w.ListenPort, PeerPort: w.PeerPort, LocalKeepalive: w.LocalKeepalive, PeerKeepalive: w.PeerKeepalive}
	}
	if c.MTU != nil && c.Spoof == nil {
		l.Native = &STLPlainConfig{MTU: c.MTU}
	}
	return Resource{Engine: "stl", Instance: c.LinkID, Link: l}
}

func validCarrierPortSelection(role string, port, forward, peerForward uint16) bool {
	return port != 0 && ((role == "dial" && forward != 0 && peerForward == 0) ||
		(role == "listen" && forward == 0 && peerForward != 0))
}

func (c STLCarrierCreate) Validate() error {
	if !ValidSTLLinkID(c.LinkID) || c.Mode() == "" {
		return errors.New("select exact carrier creator family and Link identity")
	}
	v := c.reservation(false)
	if err := validateCarrierAddresses(v.Link.Backend, c.UnderlayLocal, c.UnderlayPeer, c.Local, c.Peer); err != nil {
		return err
	}
	if c.Spoof != nil {
		return c.validateSpoofCreate()
	}
	if c.MASQUE != nil {
		m := c.MASQUE
		if c.WireGuard != nil || c.PeerForwardUDPPort != 0 ||
			(m.Role != "dial" && m.Role != "listen") ||
			!((m.Transport == "" || m.Transport == "h2") && m.TCPPort != 0 && m.UDPPort == 0 ||
				m.Transport == "h3" && m.UDPPort != 0 && m.TCPPort == 0) {
			return errors.New("select MASQUE role and native transport ports")
		}
		if m.ServerTrust == "system" {
			if !certificates.GenerationID(c.ListenerCertificateGeneration) {
				return errors.New("select the local MASQUE listener certificate generation")
			}
		} else if c.ListenerCertificateGeneration != "" {
			return errors.New("listener certificate selection belongs to native system trust")
		}
		if c.MTU != nil {
			return c.MTU.Validate()
		}
		return nil
	}
	if c.WireGuard == nil || c.WireGuard.ListenPort == 0 || c.WireGuard.PeerPort == 0 ||
		c.MTU != nil || c.CertificateValidityDays != 0 || c.ListenerCertificateGeneration != "" {
		return errors.New("select carrier WireGuard ports and applicable native options")
	}
	if c.WSS != nil && !validCarrierPortSelection(c.WSS.Role, c.WSS.TCPPort, c.WSS.ForwardUDPPort, c.PeerForwardUDPPort) ||
		c.QUIC != nil && !validCarrierPortSelection(c.QUIC.Role, c.QUIC.UDPPort, c.QUIC.ForwardUDPPort, c.PeerForwardUDPPort) {
		return errors.New("select native dial/listen roles and forwarding ports")
	}
	return nil
}

// Only compare the reviewed public request with provider readback. Omitted
// options follow native defaults; generated keys are compared bilaterally
// after import, not guessed from the original.
func (c STLCarrierCreate) matchesResource(v Resource, recipient bool) bool {
	if v.Validate() != nil || v.Engine != "stl" || v.Instance != c.LinkID || !v.Link.IsCarrier() {
		return false
	}
	l, want := v.Link, c.reservation(recipient).Link
	if l.Backend != want.Backend || l.UnderlayLocal != want.UnderlayLocal || l.UnderlayPeer != want.UnderlayPeer ||
		l.Local != want.Local || l.Peer != want.Peer {
		return false
	}
	if c.Spoof != nil {
		a, w := l.Carrier.Spoof, want.Carrier.Spoof
		mtu := STLMTUPolicy{Mode: "auto"}
		if c.MTU != nil {
			mtu = *c.MTU
		}
		return a != nil && a.Role == w.Role && !a.ManageIngress && a.BindAlternates == "" && (a.BindIPv4 == "" || a.BindIPv4 == l.UnderlayLocal) && (a.BindPort == 0 || a.BindPort == w.ListenPort) && a.ListenPort == w.ListenPort && a.PeerPort == w.PeerPort &&
			a.LocalAlternates == w.LocalAlternates && a.PeerAlternates == w.PeerAlternates && a.OuterProtocol == w.OuterProtocol &&
			a.PrivateMTU == mtu
	}
	if c.MTU != nil && (l.Native == nil || l.Native.MTU == nil || *l.Native.MTU != *c.MTU) {
		return false
	}
	if w := want.WireGuard; w != nil {
		a := l.WireGuard
		if a == nil || a.ListenPort != w.ListenPort || a.PeerPort != w.PeerPort ||
			a.LocalKeepalive != w.LocalKeepalive || a.PeerKeepalive != w.PeerKeepalive ||
			len(a.LocalRoutedPrefixes) != 0 || len(a.PeerRoutedPrefixes) != 0 {
			return false
		}
	}
	boolEqual := func(w, a *bool) bool { return a != nil && (w == nil && !*a || w != nil && *w == *a) }
	switch c.Mode() {
	case "wss":
		w, a := want.Carrier.WSS, l.Carrier.WSS
		return a.Role == w.Role && a.TCPPort == w.TCPPort && a.ForwardUDPPort == w.ForwardUDPPort &&
			a.TLSServerName == w.TLSServerName && boolEqual(w.PublicTLS, a.PublicTLS)
	case "quic":
		w, a := want.Carrier.QUIC, l.Carrier.QUIC
		normalized := func(s string) string {
			if s == "plain" {
				return ""
			}
			return s
		}
		return a.Role == w.Role && a.UDPPort == w.UDPPort && a.ForwardUDPPort == w.ForwardUDPPort &&
			a.TLSServerName == w.TLSServerName && normalized(w.Obfuscation) == normalized(a.Obfuscation) && boolEqual(w.PublicHTTP3, a.PublicHTTP3)
	case "masque":
		w, a := want.Carrier.MASQUE, l.Carrier.MASQUE
		normalized := func(s string) string {
			if s == "" {
				return "h2"
			}
			return s
		}
		return a.Role == w.Role && a.TCPPort == w.TCPPort && a.UDPPort == w.UDPPort &&
			normalized(a.Transport) == normalized(w.Transport) && a.TLSServerName == w.TLSServerName &&
			a.ServerTrust == w.ServerTrust && boolEqual(w.PublicTLS, a.PublicTLS)
	}
	return false
}
