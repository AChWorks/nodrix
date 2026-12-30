package protocol

import (
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
)

const (
	STLModeSpoof            = "spoof"
	ResourceFeatureSTLSpoof = "stl_native_spoof_v1"
)

// STLSpoofConfig mirrors only the public committed provider intent.
// Interface is the outgoing NIC. The private TUN is STLCarrierLink.Interface.
// PrivateMTU belongs to the provider and is separate from local queue tuning.
type STLSpoofConfig struct {
	OuterProtocol    string       `json:"outer_protocol"`
	TxProfile        string       `json:"tx_profile"`
	Role             string       `json:"role"`
	LocalAlternates  string       `json:"local_alternates"`
	PeerAlternates   string       `json:"peer_alternates"`
	PrivateMTU       STLMTUPolicy `json:"private_mtu"`
	ManageIngress    bool         `json:"manage_ingress"`
	DiscoveryPPS     int          `json:"discovery_pps"`
	BackgroundPPS    int          `json:"background_pps"`
	ListenPort       uint16       `json:"listen_port"`
	PeerPort         uint16       `json:"peer_port"`
	BindIPv4         string       `json:"bind_ipv4"`
	BindPort         uint16       `json:"bind_port"`
	BindAlternates   string       `json:"bind_alternates"`
	IngressInterface string       `json:"ingress_interface"`
	Interface        string       `json:"interface"`
	LocalPublicKey   string       `json:"local_public_key"`
	PeerPublicKey    string       `json:"peer_public_key"`
}

// ReceiveBindings returns actual post-NAT local receivers. Advertised
// alternates and peer destinations do not reserve local sockets.
func (s STLSpoofConfig) ReceiveBindings(underlay string) ([]netip.AddrPort, error) {
	addr, port := s.BindIPv4, s.BindPort
	if addr == "" {
		addr = underlay
	}
	if port == 0 {
		port = s.ListenPort
	}
	return spoofEndpoints(addr, port, s.BindAlternates)
}

func spoofEndpoints(address string, port uint16, alternates string) ([]netip.AddrPort, error) {
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() || port == 0 {
		return nil, errors.New("invalid Spoof IPv4 endpoint")
	}
	primary := netip.AddrPortFrom(ip, port)
	result := []netip.AddrPort{primary}
	if alternates == "" {
		return result, nil
	}
	seen := map[netip.AddrPort]bool{primary: true}
	for raw := range strings.SplitSeq(alternates, ",") {
		ep, err := netip.ParseAddrPort(raw)
		if err != nil || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || ep.Port() == 0 || ep.String() != raw || seen[ep] {
			return nil, errors.New("invalid alternate Spoof IPv4 endpoint")
		}
		seen[ep] = true
		result = append(result, ep)
	}
	return result, nil
}

func validSpoofKey(key string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return len(key) == 43 && err == nil && len(raw) == 32 && [32]byte(raw) != [32]byte{}
}

func (l Link) validateSpoof() error {
	s := l.Carrier.Spoof
	if s.Role != "creator" && s.Role != "recipient" || !validSpoofKey(s.LocalPublicKey) ||
		(s.Role == "recipient" || s.PeerPublicKey != "") && !validSpoofKey(s.PeerPublicKey) || s.LocalPublicKey == s.PeerPublicKey {
		return errors.New("invalid public Spoof identity")
	}
	if err := ValidateSTLIPv4Endpoints(l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer); err != nil {
		return err
	}
	if !strings.HasSuffix(l.Local, "/32") || !strings.HasSuffix(l.Peer, "/32") {
		return errors.New("expected private Spoof host routes")
	}
	if s.PrivateMTU != (STLMTUPolicy{}) && s.PrivateMTU.Validate() != nil {
		return errors.New("invalid saved Spoof private MTU")
	}
	if _, err := spoofEndpoints(l.UnderlayLocal, s.ListenPort, s.LocalAlternates); err != nil {
		return err
	}
	if _, err := spoofEndpoints(l.UnderlayPeer, s.PeerPort, s.PeerAlternates); err != nil {
		return err
	}
	_, err := s.ReceiveBindings(l.UnderlayLocal)
	return err
}
