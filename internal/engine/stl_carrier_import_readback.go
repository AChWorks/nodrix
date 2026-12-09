package engine

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// An invocation receipt is not a native resource. Keep the receipt even
// when observation fails: the original import may already have committed.
// The reader is read-only and must return an owned, active native resource.
func completeCarrierImportReadback(ctx context.Context, review ProtectedHandoffReview, result ProtectedImportResult, read func(context.Context, string, string) (protocol.Resource, error)) (ProtectedImportResult, error) {
	r := result.Carrier
	if result.Resource != nil || r == nil || r.ID != review.id || !carrierPairingMode(review.mode) ||
		r.Operation != "import-"+review.mode {
		return result, errors.New("native carrier import receipt differs from selection")
	}
	v, err := read(ctx, review.mode, review.id)
	if err != nil {
		return result, err
	}
	if !matchesCarrierRecipient(review, v) {
		return result, errors.New("native carrier readback differs from reviewed recipient; reconcile original import")
	}
	result.Resource = &v
	return result, nil
}

// Compare only facts exposed by the provider's public preview and its
// committed public resource. This is local readback, not full pair proof.
// Missing preview fields must not be reconstructed from protected bytes.
func matchesCarrierRecipient(review ProtectedHandoffReview, v protocol.Resource) bool {
	return v.Validate() == nil && matchesCarrierPublicRecipient(review, v)
}

// Also accepts the exact reviewed reservation, which has no generated
// provider identity yet. Only compare fields actually exposed by preview.
func matchesCarrierPublicRecipient(review ProtectedHandoffReview, v protocol.Resource) bool {
	p := review.carrier
	if v.Engine != "stl" || v.Instance != review.id ||
		p.ID != review.id || p.Backend != STLCarrierBackend(review.mode) ||
		v.Link == nil || v.Link.Carrier == nil || !v.Link.IsCarrier() || v.Link.Backend != p.Backend {
		return false
	}
	l, c := v.Link, v.Link.Carrier
	sameReceiver := func(r STLCarrierReceiver, role string) bool {
		return r.Role == role && r.Underlay == l.UnderlayLocal && r.PrivateIP == l.Local
	}
	sameBool := func(a, b *bool) bool { return a != nil && (b != nil && *a == *b || b == nil && !*a) }
	switch review.mode {
	case "wss":
		a, b := p.WSS, c.WSS
		return a != nil && b != nil && sameReceiver(a.STLCarrierReceiver, b.Role) && sameBool(a.PublicTLS, b.PublicTLS)
	case "quic":
		a, b := p.QUIC, c.QUIC
		if a == nil || b == nil || l.WireGuard == nil {
			return false
		}
		obfuscation := b.Obfuscation
		if obfuscation == "" {
			obfuscation = "plain"
		}
		return sameReceiver(a.STLCarrierReceiver, b.Role) &&
			a.PeerUnderlay == l.UnderlayPeer && a.PeerPrivateIP == l.Peer &&
			a.UDPPort == b.UDPPort && a.ForwardUDPPort == b.ForwardUDPPort &&
			a.WGListenPort == l.WireGuard.ListenPort && a.WGPeerPort == l.WireGuard.PeerPort &&
			a.Obfuscation == obfuscation && sameBool(a.PublicHTTP3, b.PublicHTTP3)
	case "masque":
		a, b := p.MASQUE, c.MASQUE
		if a == nil || b == nil {
			return false
		}
		transport := b.Transport
		if transport == "" {
			transport = "h2"
		}
		return a.Role == b.Role && a.LocalUnderlay == l.UnderlayLocal && a.PeerUnderlay == l.UnderlayPeer &&
			a.LocalPrivate == l.Local && a.PeerPrivate == l.Peer && a.TCPPort == b.TCPPort && a.UDPPort == b.UDPPort &&
			a.Transport == transport && a.TLSServerName == b.TLSServerName && a.ServerTrust == b.ServerTrust &&
			sameBool(a.PublicTLS, b.PublicTLS)
	default:
		return false
	}
}
