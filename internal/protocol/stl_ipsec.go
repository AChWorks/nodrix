package protocol

import (
	"errors"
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

func (l Link) validateIPsec() error {
	if l.IPsec == nil || !ValidSTLProviderToken(l.IPsec.ProviderIncarnation, "i1:") || l.WireGuard != nil || l.Key != nil || l.UDPPort != 0 || l.Native != nil && l.Native.GRE != nil {
		return errors.New("native IPsec requires the selected committed public incarnation, not credential or GRE fields")
	}
	if err := ValidateSTLIPv4Endpoints(l.UnderlayLocal, l.UnderlayPeer, l.Local, l.Peer); err != nil {
		return err
	}
	return l.validateNativeTuning()
}
