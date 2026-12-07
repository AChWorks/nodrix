package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Project the current public provider intent into an ordinary typed managed
// resource. This never returns a credential, handoff or arbitrary raw State.
func wireGuardResource(i stlSavedIntent) (protocol.Resource, error) {
	if i.State != "committed" || i.Link == nil || len(i.PendingOperations) != 0 ||
		i.Link.Backend != "wireguard" || i.Link.Encapsulation != "udp" || i.Link.WireGuard == nil {
		return protocol.Resource{}, errors.New("selected committed native WireGuard intent unavailable")
	}
	w := i.Link.WireGuard
	if w.LocalKeepalive == nil || w.PeerKeepalive == nil || w.LocalRoutedPrefixes == nil || w.PeerRoutedPrefixes == nil {
		return protocol.Resource{}, errors.New("incomplete saved WireGuard public peer or routed-prefix evidence")
	}
	local, err := protocol.WireGuardPrefixSet(w.LocalRoutedPrefixes)
	if err != nil {
		return protocol.Resource{}, err
	}
	peer, err := protocol.WireGuardPrefixSet(w.PeerRoutedPrefixes)
	if err != nil {
		return protocol.Resource{}, err
	}
	l := &protocol.Link{Backend: protocol.STLModeWireGuard, UnderlayLocal: i.Link.UnderlayLocal, UnderlayPeer: i.Link.UnderlayPeer, Local: i.Link.Local, Peer: i.Link.Peer,
		WireGuard: &protocol.WireGuardLink{LocalPublicKey: w.LocalPublicKey, PeerPublicKey: w.PeerPublicKey, ListenPort: w.ListenPort, PeerPort: w.PeerPort,
			LocalKeepalive: *w.LocalKeepalive, PeerKeepalive: *w.PeerKeepalive, LocalRoutedPrefixes: local, PeerRoutedPrefixes: peer, ProviderIncarnation: i.Link.ProviderIdentity.Incarnation}}
	v := protocol.Resource{Engine: "stl", Instance: i.ID, Link: l}
	if err = v.Validate(); err != nil {
		return protocol.Resource{}, err
	}
	return v, nil
}

func equalWireGuardPrefixes(a, b []string) bool {
	x, err := protocol.WireGuardPrefixSet(a)
	y, err2 := protocol.WireGuardPrefixSet(b)
	return err == nil && err2 == nil && slices.Equal(x, y)
}

func sameWireGuardResource(want, actual protocol.Resource) bool {
	if want.Validate() != nil || actual.Validate() != nil || want.Key() != actual.Key() || want.Link == nil || actual.Link == nil ||
		want.Link.Backend != protocol.STLModeWireGuard || actual.Link.Backend != protocol.STLModeWireGuard {
		return false
	}
	a, b := *want.Link, *actual.Link
	x, y := *a.WireGuard, *b.WireGuard
	a.WireGuard, b.WireGuard = nil, nil
	if !reflect.DeepEqual(a, b) || !equalWireGuardPrefixes(x.LocalRoutedPrefixes, y.LocalRoutedPrefixes) ||
		!equalWireGuardPrefixes(x.PeerRoutedPrefixes, y.PeerRoutedPrefixes) {
		return false
	}
	x.LocalRoutedPrefixes, x.PeerRoutedPrefixes, y.LocalRoutedPrefixes, y.PeerRoutedPrefixes = nil, nil, nil, nil
	// Unknown legacy incarnation is not fabricated. An explicitly
	// selected lifetime must match the current committed identity.
	if x.ProviderIncarnation == "" {
		y.ProviderIncarnation = ""
	}
	return reflect.DeepEqual(x, y)
}

func sameWireGuardIntent(want, actual protocol.Resource, saved *stlSavedLink) bool {
	if want.Link == nil || actual.Link == nil || saved == nil || !exactSTLTuning(want.Link, saved) {
		return false
	}
	w := *want.Link
	w.Native = nil
	want.Link = &w
	return sameWireGuardResource(want, actual)
}

type stlWireGuardStatus struct {
	Interface string `json:"interface"`
	IfIndex   int    `json:"ifindex"`
}

func selectedSTLKernel(rows []kernelLink, id string) (*kernelLink, error) {
	var out *kernelLink
	for n := range rows {
		if rows[n].Alias != "stl:"+id {
			continue
		}
		if out != nil {
			return nil, errors.New("duplicate STL kernel identity")
		}
		out = &rows[n]
	}
	return out, nil
}

// ReadWireGuardResource is the nonsecret adoption input. It is not a
// Journal adoption, authorization grant or proof of bilateral traffic.
func (s STL) ReadWireGuardResource(ctx context.Context, id string) (protocol.Resource, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return protocol.Resource{}, err
	}
	v, err := wireGuardResource(i)
	if err != nil {
		return protocol.Resource{}, err
	}
	o, err := s.inspectProviderIntent(ctx, v, i, nil)
	if err != nil {
		return protocol.Resource{}, err
	}
	if !o.Exact || !o.Present || !o.Owned {
		return protocol.Resource{}, ErrForeign
	}
	return v, nil
}

// Keep ordinary route ownership inspection independent of a destination
// admission. A provider's cryptokey route policy can change; a previously
// owned route still needs a usable scoped cleanup path.
func wireGuardAllowsDestination(prefixes []string, destination string) bool {
	a, err := netip.ParseAddr(destination)
	if err != nil {
		return false
	}
	for _, value := range prefixes {
		p, err := netip.ParsePrefix(value)
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// Used by the route's existing provider resolution. The optional
// destination is checked only for a new route, never for scoped removal.
func (s STL) resolveWireGuardAttachment(ctx context.Context, id, destination string, status stlResult) (string, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return "", err
	}
	v, err := wireGuardResource(i)
	if err != nil {
		return "", err
	}
	if !stlProviderActive(v, i, status) {
		return "", ErrForeign
	}
	if err = s.confirmHistoricalIntent(ctx, i); err != nil {
		return "", err
	}
	if destination != "" && !wireGuardAllowsDestination(i.Link.WireGuard.ExpectedAllowedIPs, destination) {
		return "", errors.New("selected native WireGuard peer AllowedIPs do not include the route destination")
	}
	return s.resolveProviderAttachment(ctx, id, status)
}
