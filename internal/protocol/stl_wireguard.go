package protocol

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// This is a public local-end specification, not a protected pairing
// request. STL owns private keys, credential persistence and peer setup.
// A distinct mode prevents an older decoder from treating the link as GRE.
const STLModeWireGuard = "wireguard"
const ResourceFeatureSTLWireGuard = "stl_wireguard_native_v1"

type WireGuardLink struct {
	LocalPublicKey      string   `json:"local_public_key"`
	PeerPublicKey       string   `json:"peer_public_key"`
	ListenPort          uint16   `json:"listen_port"`
	PeerPort            uint16   `json:"peer_port"`
	LocalKeepalive      uint16   `json:"local_keepalive"`
	PeerKeepalive       uint16   `json:"peer_keepalive"`
	LocalRoutedPrefixes []string `json:"local_routed_prefixes,omitempty"`
	PeerRoutedPrefixes  []string `json:"peer_routed_prefixes,omitempty"`
	// Optional exact committed lifetime. Older saved records may not yet
	// have one; do not invent it or use it as an authentication token.
	ProviderIncarnation string `json:"provider_incarnation,omitempty"`
}

func ValidSTLProviderToken(token, prefix string) bool {
	if len(token) != len(prefix)+32 || !strings.HasPrefix(token, prefix) {
		return false
	}
	b, err := hex.DecodeString(token[len(prefix):])
	return err == nil && hex.EncodeToString(b) == token[len(prefix):]
}

func validWireGuardPublicKey(key string) bool {
	b, err := base64.StdEncoding.DecodeString(key)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == key && !slices.Equal(b, make([]byte, 32))
}

// Canonical comparison of the upstream's set-valued IPv4 network CIDRs.
// Do not infer a /0, collapse overlapping networks or expand a peer's
// declared set; duplicates/order are not different native intent.
func WireGuardPrefixSet(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	for _, v := range values {
		p, err := netip.ParsePrefix(v)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, errors.New("expected explicit IPv4 network CIDR in WireGuard routed prefixes")
		}
		out = append(out, p.String())
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Shared endpoint validation for plain links, native public managed
// WireGuard and the local protected creator request.
func ValidateSTLIPv4Endpoints(underlayLocal, underlayPeer, local, peer string) error {
	a, e := netip.ParseAddr(underlayLocal)
	b, f := netip.ParseAddr(underlayPeer)
	c, g := netip.ParsePrefix(local)
	d, h := netip.ParsePrefix(peer)
	if e != nil || f != nil || g != nil || h != nil || !a.Is4() || !b.Is4() || !c.Addr().Is4() || !d.Addr().Is4() ||
		a == b || c.Addr() == d.Addr() {
		return errors.New("invalid native IPv4 endpoint pair")
	}
	if a.IsUnspecified() || b.IsUnspecified() || a.IsMulticast() || b.IsMulticast() {
		return errors.New("invalid unicast underlay")
	}
	return nil
}

func (w WireGuardLink) Validate() error {
	if !validWireGuardPublicKey(w.LocalPublicKey) || !validWireGuardPublicKey(w.PeerPublicKey) ||
		w.LocalPublicKey == w.PeerPublicKey || w.ListenPort == 0 || w.PeerPort == 0 ||
		(w.ProviderIncarnation != "" && !ValidSTLProviderToken(w.ProviderIncarnation, "i1:")) {
		return errors.New("native WireGuard requires exact distinct public keys, explicit UDP ports and valid optional provider identity")
	}
	if _, err := WireGuardPrefixSet(w.LocalRoutedPrefixes); err != nil {
		return err
	}
	_, err := WireGuardPrefixSet(w.PeerRoutedPrefixes)
	return err
}

// Keep the provider's traditional peer overlay /32 alongside the
// explicitly endpoint-attributed routed prefixes.
func (l Link) WireGuardAllowedIPs() ([]string, error) {
	if l.Backend != STLModeWireGuard || l.WireGuard == nil {
		return nil, errors.New("native WireGuard link required")
	}
	peer, err := netip.ParsePrefix(l.Peer)
	if err != nil || !peer.Addr().Is4() {
		return nil, errors.New("invalid WireGuard peer Link Address")
	}
	return WireGuardPrefixSet(append(slices.Clone(l.WireGuard.PeerRoutedPrefixes), netip.PrefixFrom(peer.Addr(), 32).String()))
}
