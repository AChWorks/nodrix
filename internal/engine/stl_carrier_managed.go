package engine

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Project only committed public configuration. Do not retain or recreate
// a protected offer, native internal claims, TLS material or runtime plan.
func carrierResource(i stlSavedIntent) (protocol.Resource, error) {
	s := i.Link
	if s == nil || i.State != "committed" || i.ID != s.ID || len(i.PendingOperations) != 0 ||
		!s.ProviderIdentity.valid() || s.ProviderIdentity == (stlProviderIdentity{}) ||
		(s.DesiredLifecycle != "active" && s.DesiredLifecycle != "paused") || s.SupersededBy != "" {
		return protocol.Resource{}, ErrForeign
	}
	c := &protocol.STLCarrierLink{ProviderIncarnation: s.ProviderIdentity.Incarnation, Interface: s.ThroughputInterface}
	l := &protocol.Link{Backend: s.Backend, UnderlayLocal: s.UnderlayLocal, UnderlayPeer: s.UnderlayPeer,
		Local: s.Local, Peer: s.Peer, Carrier: c}
	if !l.IsCarrier() {
		return protocol.Resource{}, ErrForeign
	}
	if s.Spoof != nil {
		spoof := *s.Spoof
		c.Spoof = &spoof
	}
	b, e := l.STLNativeMode()
	if b != s.Backend || e != s.Encapsulation {
		return protocol.Resource{}, ErrForeign
	}
	c.WSS, c.QUIC = s.WSS, s.QUIC
	if s.MASQUE != nil {
		m := s.MASQUE.STLMASQUEConfig
		c.MASQUE = &m
	}
	usesWG := l.Backend == protocol.STLModeWSS || l.Backend == protocol.STLModeQUIC
	if !usesWG && s.WireGuard != nil || l.Backend == protocol.STLModeSpoof && (s.GRE != nil || s.IPIP != nil) {
		return protocol.Resource{}, ErrForeign
	}
	if usesWG {
		var err error
		l.WireGuard, err = savedWireGuardLink(s)
		if err != nil {
			return protocol.Resource{}, err
		}
	}
	n := &protocol.STLPlainConfig{}
	if s.MTU != nil && s.MTU.Mode != "" {
		m := *s.MTU
		n.MTU = &m
	}
	if s.TXQueue != nil {
		q := *s.TXQueue
		n.TXQueue = &q
	}
	if n.MTU != nil || n.TXQueue != nil {
		l.Native = n
	}
	v := protocol.Resource{Engine: "stl", Instance: i.ID, Link: l}
	if err := v.Validate(); err != nil {
		return protocol.Resource{}, err
	}
	return v, nil
}

func exactCarrierIntent(v protocol.Resource, i stlSavedIntent) bool {
	if v.Link == nil || !v.Link.IsCarrier() || v.Validate() != nil || i.Link == nil || !exactSTLTuning(v.Link, i.Link) {
		return false
	}
	actual, err := carrierResource(i)
	if err != nil || actual.Key() != v.Key() {
		return false
	}
	x, y := *v.Link, *actual.Link
	// STL pins the creator's first authenticated recipient after provisioning.
	// The pin is provider-owned only when absent from the original selection.
	// A supplied pin, local key, incarnation and every other field stay exact.
	// The freshly read saved revision still fences every subsequent effect.
	if x.Backend == protocol.STLModeSpoof && x.Carrier.Spoof.Role == "creator" &&
		x.Carrier.Spoof.PeerPublicKey == "" && y.Backend == protocol.STLModeSpoof {
		y.Carrier.Spoof.PeerPublicKey = ""
	}
	// Explicit tuning remains exact; omitted policies retain the same
	// provider-owned semantics as ordinary native STL management.
	x.Native, y.Native = nil, nil
	a, b := x.WireGuard, y.WireGuard
	x.WireGuard, y.WireGuard = nil, nil
	return reflect.DeepEqual(x, y) && sameWireGuardPublic(a, b, false)
}

func (s STL) ReadCarrierResource(ctx context.Context, mode, id string) (protocol.Resource, error) {
	return s.readCarrierResource(ctx, mode, id, false)
}

// An import result requires active local ownership; ordinary resource
// discovery still permits an independently paused native instance.
func (s STL) readCarrierResource(ctx context.Context, mode, id string, activeOnly bool) (protocol.Resource, error) {
	i, err := s.ReadCarrierIntent(ctx, mode, id)
	if err != nil {
		return protocol.Resource{}, err
	}
	v, err := carrierResource(i.Intent)
	if err != nil {
		return protocol.Resource{}, err
	}
	o, _, err := s.observeInstance(ctx, v)
	if err != nil || !o.Owned || (o.State != protocol.InstanceActive && (activeOnly || o.State != protocol.InstanceStopped)) {
		return protocol.Resource{}, errors.Join(ErrForeign, err)
	}
	return v, nil
}

// ReviewedCarrierClaims projects the exact admitted public reservation.
// A reservation deliberately lacks generated keys and incarnation, so it
// must not pass ordinary committed Resource validation or lifecycle.
func ReviewedCarrierClaims(pair protocol.STLQuickPairing, node string) ([]string, error) {
	if pair.Carrier == nil {
		return nil, errors.New("selected pairing is not a carrier")
	}
	v, err := pair.Reservation(node)
	if err != nil {
		return nil, err
	}
	return carrierClaims(v.Link), nil
}

// STL owns its internal/exclusive native claims. Only reflect the real
// public local sockets that can collide with NODRIX-owned other engines.
// Peer destinations and dynamically allocated client source ports are not
// reservations. No native admission/credential logic is replicated here.
func carrierClaims(l *protocol.Link) []string {
	var out []string
	add := func(network string, addr netip.Addr, port uint16) {
		if port != 0 {
			claim := bindClaim(network, netip.AddrPortFrom(addr, port).String())
			if claim != "" && !slices.Contains(out, claim) {
				out = append(out, claim)
			}
		}
	}
	local, _ := netip.ParseAddr(l.UnderlayLocal)
	loopback := netip.MustParseAddr("127.0.0.1")
	if l.WireGuard != nil {
		add("udp", netip.IPv4Unspecified(), l.WireGuard.ListenPort)
	}
	switch l.Backend {
	case protocol.STLModeWSS:
		c := l.Carrier.WSS
		if c.Role == "listen" {
			add("tcp", local, c.TCPPort)
		} else {
			add("udp", loopback, c.ForwardUDPPort)
		}
	case protocol.STLModeQUIC:
		c := l.Carrier.QUIC
		if c.Role == "listen" {
			add("udp", local, c.UDPPort)
		} else {
			add("udp", loopback, c.ForwardUDPPort)
		}
	case protocol.STLModeSpoof:
		// Only the UDP-capable receive profiles reserve public UDP endpoints.
		// Native protocol identifiers do not denote TCP/UDP listen sockets.
		if _, encap := l.STLNativeMode(); encap == "udp" {
			bindings, err := l.Carrier.Spoof.ReceiveBindings(l.UnderlayLocal)
			if err != nil {
				return nil
			}
			for _, bind := range bindings {
				add("udp", bind.Addr(), bind.Port())
			}
		}
	case protocol.STLModeMASQUE:
		c := l.Carrier.MASQUE
		if c.Role == "listen" {
			if c.Transport == "h3" {
				add("udp", local, c.UDPPort)
			} else {
				add("tcp", local, c.TCPPort)
			}
		}
	}
	return out
}

func carrierAllowsDestination(i stlSavedIntent, destination string) bool {
	if destination == "" {
		return true // existing route cleanup is not new destination admission
	}
	if i.Link.WireGuard != nil {
		return wireGuardAllowsDestination(i.Link.WireGuard.ExpectedAllowedIPs, destination)
	}
	// MASQUE and Spoof TUNs forward only the selected
	// private IPv4 host pair. Do not promise general routed prefixes.
	peer, e := netip.ParsePrefix(i.Link.Peer)
	dst, f := netip.ParseAddr(destination)
	return e == nil && f == nil && dst == peer.Addr()
}

func (s STL) resolveCarrierAttachment(ctx context.Context, id, destination string, status stlResult) (string, error) {
	i, err := s.routeReadback().intent(ctx, id)
	if err != nil {
		return "", err
	}
	v, err := carrierResource(i)
	if err != nil || !stlProviderActive(v, i, status) {
		return "", errors.Join(ErrForeign, err)
	}
	if !carrierAllowsDestination(i, destination) {
		return "", errors.New("destination is outside the selected native carrier's private peer route policy")
	}
	return s.resolveProviderAttachment(ctx, id, status)
}
