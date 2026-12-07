package protocol

import (
	"errors"
	"net/netip"
)

const (
	STLModeIPsecESP             = "ipsec-esp"
	STLModeIPsecNATT            = "ipsec-nat-t"
	ResourceFeatureSTLProtected = "stl_native_protected_v1"
	CommandSTLProtectedVersion  = 8
)

// The protected PSK never enters the public resource or journal. The
// incarnation binds management to the exact committed provider lifetime.
type STLIPsecLink struct {
	ProviderIncarnation string `json:"provider_incarnation"`
}

func (l Link) IsIPsec() bool {
	return l.Backend == STLModeIPsecESP || l.Backend == STLModeIPsecNATT
}

// Same intrinsic address contract as the native IPsec profile. Do not
// infer public Internet reachability from concrete-unicast syntax.
func ValidateSTLIPsecEndpoints(ul, up, local, peer string) error {
	if err := ValidateSTLIPv4Endpoints(ul, up, local, peer); err != nil {
		return err
	}
	a, _ := netip.ParseAddr(ul)
	b, _ := netip.ParseAddr(up)
	c, _ := netip.ParsePrefix(local)
	d, _ := netip.ParsePrefix(peer)
	for _, ip := range []netip.Addr{a, b, c.Addr(), d.Addr()} {
		octets := ip.As4()
		if !ip.IsGlobalUnicast() || octets[0] == 0 || octets[0] >= 240 {
			return errors.New("native IPsec requires concrete unicast IPv4 endpoints")
		}
	}
	if c.Bits() != 31 || d.Bits() != 31 || c.Masked() != d.Masked() {
		return errors.New("native IPsec requires the provider's matched IPv4 /31 Link Address pair")
	}
	return nil
}

func (l Link) validateIPsec() error {
	if l.IPsec == nil || !ValidSTLProviderToken(l.IPsec.ProviderIncarnation, "i1:") || l.WireGuard != nil || l.Key != nil || l.UDPPort != 0 || l.Native != nil && l.Native.GRE != nil {
		return errors.New("native IPsec requires the selected committed public incarnation, not credential or GRE fields")
	}
	if err := ValidateSTLIPsecEndpoints(l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer); err != nil {
		return err
	}
	return l.validateNativeTuning()
}
