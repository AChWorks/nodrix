package protocol

import (
	"errors"
	"net/netip"
	"strings"
)

const (
	STLModeWSS                = "wireguard-wss"
	STLModeQUIC               = "wireguard-quic"
	STLModeMASQUE             = "masque"
	ResourceFeatureSTLCarrier = "stl_native_carrier_v1"
)

// Public committed carrier configuration, not a pairing request.
// The provider owns all protected material and runtime planning. The
// interface is the provider's selected saved private attachment, not
// an operator-supplied device name or a predicted naming algorithm.
type STLCarrierLink struct {
	ProviderIncarnation string           `json:"provider_incarnation"`
	Interface           string           `json:"interface"`
	WSS                 *STLWSSConfig    `json:"wss,omitempty"`
	QUIC                *STLQUICConfig   `json:"quic,omitempty"`
	MASQUE              *STLMASQUEConfig `json:"masque,omitempty"`
}
type STLWSSConfig struct {
	Role           string `json:"role"`
	TCPPort        uint16 `json:"tcp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port"`
	TLSServerName  string `json:"tls_server_name"`
	PublicTLS      *bool  `json:"public_tls"`
}
type STLQUICConfig struct {
	Role           string `json:"role"`
	UDPPort        uint16 `json:"udp_port"`
	ForwardUDPPort uint16 `json:"forward_udp_port"`
	TLSServerName  string `json:"tls_server_name"`
	Obfuscation    string `json:"obfuscation"`
	PublicHTTP3    *bool  `json:"public_http3"`
}
type STLMASQUEConfig struct {
	Role          string `json:"role"`
	TCPPort       uint16 `json:"tcp_port"`
	UDPPort       uint16 `json:"udp_port"`
	Transport     string `json:"transport"`
	TLSServerName string `json:"tls_server_name"`
	PublicTLS     *bool  `json:"public_tls"`
	ServerTrust   string `json:"server_trust"`
}

func (l Link) IsCarrier() bool {
	switch l.Backend {
	case STLModeWSS, STLModeQUIC, STLModeMASQUE:
		return true
	}
	return false
}

func (l Link) IsProtectedSTL() bool {
	return l.IsIPsec() || l.IsCarrier() || l.Backend == STLModeWireGuard
}

// Only validate the public codec and the fields needed for manager-owned
// attachment/dependency/port reservations. Do not duplicate native TLS,
// topology, credential or runtime admission.
func (l Link) validateCarrier() error {
	c := l.Carrier
	if c == nil || !ValidSTLProviderToken(c.ProviderIncarnation, "i1:") ||
		c.Interface == "" || len(c.Interface) > 15 || c.Interface == "." || c.Interface == ".." ||
		strings.ContainsAny(c.Interface, "/:\x00\r\n\t ") || l.IPsec != nil || l.Key != nil || l.UDPPort != 0 ||
		l.Native != nil && l.Native.GRE != nil {
		return errors.New("select the committed public carrier identity and attachment, not private or GRE fields")
	}
	rolePort := func(role string, port, forward uint16) bool {
		return port != 0 && (role == "dial" && forward != 0 || role == "listen" && forward == 0)
	}
	switch l.Backend {
	case STLModeWSS, STLModeQUIC:
		if l.WireGuard == nil || l.WireGuard.ProviderIncarnation != "" || l.WireGuard.Validate() != nil || c.MASQUE != nil {
			return errors.New("select the carrier's public WireGuard configuration and single carrier incarnation")
		}
		if err := ValidateSTLIPv4Endpoints(l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer); err != nil {
			return err
		}
		if l.Backend == STLModeWSS {
			if c.WSS == nil || c.QUIC != nil || c.WSS.PublicTLS == nil || !rolePort(c.WSS.Role, c.WSS.TCPPort, c.WSS.ForwardUDPPort) {
				return errors.New("incomplete public WSS role or listener configuration")
			}
		} else if c.QUIC == nil || c.WSS != nil || c.QUIC.PublicHTTP3 == nil || !rolePort(c.QUIC.Role, c.QUIC.UDPPort, c.QUIC.ForwardUDPPort) {
			return errors.New("incomplete public QUIC role or listener configuration")
		}
	case STLModeMASQUE:
		m := c.MASQUE
		if m == nil || c.WSS != nil || c.QUIC != nil || l.WireGuard != nil || m.PublicTLS == nil ||
			(m.Role != "dial" && m.Role != "listen") {
			return errors.New("incomplete public MASQUE configuration")
		}
		switch m.Transport {
		case "", "h2":
			if m.TCPPort == 0 || m.UDPPort != 0 {
				return errors.New("invalid public MASQUE HTTP/2 socket selection")
			}
		case "h3":
			if m.UDPPort == 0 || m.TCPPort != 0 {
				return errors.New("invalid public MASQUE HTTP/3 socket selection")
			}
		default:
			return errors.New("unknown MASQUE transport socket contract")
		}
		a, e := netip.ParseAddr(l.UnderlayLocal)
		b, f := netip.ParseAddr(l.UnderlayPeer)
		local, g := netip.ParsePrefix(l.Local)
		peer, h := netip.ParsePrefix(l.Peer)
		if e != nil || f != nil || g != nil || h != nil || a.BitLen() != b.BitLen() || a.IsUnspecified() || b.IsUnspecified() || a.IsMulticast() || b.IsMulticast() || a.Zone() != "" || b.Zone() != "" ||
			a == b || !local.Addr().Is4() || !peer.Addr().Is4() || local.Addr() == peer.Addr() {
			return errors.New("invalid public MASQUE endpoint selection")
		}
	default:
		return errors.New("unknown native carrier mode")
	}
	return l.validateNativeTuning()
}
