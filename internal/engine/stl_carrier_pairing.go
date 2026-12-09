package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"

	"github.com/AChWorks/nodrix/internal/certificates"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only public creator fields from the selected provider's versioned API.
// Local certificate paths and protected material are not remote inputs.
type carrierCreatorRequest struct {
	Schema                  int                    `json:"schema_version"`
	ID                      string                 `json:"link_id"`
	Underlay                wireGuardPair          `json:"underlay"`
	Addresses               wireGuardPair          `json:"addresses"`
	Role                    string                 `json:"role"`
	ListenPort              uint16                 `json:"listen_port,omitempty"`
	PeerPort                uint16                 `json:"peer_port,omitempty"`
	LocalKeepalive          uint16                 `json:"local_keepalive,omitempty"`
	PeerKeepalive           uint16                 `json:"peer_keepalive,omitempty"`
	TCPPort                 uint16                 `json:"tcp_port,omitempty"`
	UDPPort                 uint16                 `json:"udp_port,omitempty"`
	LocalForwardUDPPort     uint16                 `json:"local_forward_udp_port,omitempty"`
	RemoteForwardUDPPort    uint16                 `json:"remote_forward_udp_port,omitempty"`
	TLSServerName           string                 `json:"tls_server_name,omitempty"`
	PublicTLS               *bool                  `json:"public_tls,omitempty"`
	PublicHTTP3             *bool                  `json:"public_http3,omitempty"`
	Obfuscation             string                 `json:"obfuscation,omitempty"`
	Transport               string                 `json:"transport,omitempty"`
	ServerTrust             string                 `json:"server_trust,omitempty"`
	CertificateValidityDays int                    `json:"certificate_validity_days,omitempty"`
	MTU                     *protocol.STLMTUPolicy `json:"mtu,omitempty"`
}

func reviewedCarrierRequest(c protocol.STLCarrierCreate, caps STLProviderCapabilities) (carrierCreatorRequest, error) {
	var r carrierCreatorRequest
	if err := c.Validate(); err != nil {
		return r, err
	}
	mode := c.Mode()
	encap := "udp"
	if mode == "masque" {
		encap = "tls"
	}
	m, ok := caps.mode(STLCarrierBackend(mode), encap)
	family := "ipv4"
	if ip, _ := netip.ParseAddr(c.UnderlayLocal); ip.Is6() {
		family = "ipv6"
	}
	if !ok || caps.IntentSchema != 1 || caps.ResponseSchema != 1 ||
		m.CreateCommand != "create-"+mode || m.PairingFormat != "protected_"+mode+"_json" ||
		!slices.Contains(m.UnderlayFamilies, family) || !slices.Contains(m.LinkAddressFamilies, "ipv4") {
		return r, errors.New("selected provider lacks the reviewed carrier creation contract")
	}
	r = carrierCreatorRequest{Schema: 1, ID: c.LinkID,
		Underlay: wireGuardPair{c.UnderlayLocal, c.UnderlayPeer}, Addresses: wireGuardPair{c.Local, c.Peer}}
	if c.WireGuard != nil {
		w := c.WireGuard
		r.ListenPort, r.PeerPort, r.LocalKeepalive, r.PeerKeepalive = w.ListenPort, w.PeerPort, w.LocalKeepalive, w.PeerKeepalive
		r.RemoteForwardUDPPort = c.PeerForwardUDPPort
	}
	switch mode {
	case "wss":
		w := c.WSS
		r.Role, r.TCPPort, r.LocalForwardUDPPort, r.TLSServerName, r.PublicTLS = w.Role, w.TCPPort, w.ForwardUDPPort, w.TLSServerName, w.PublicTLS
	case "quic":
		q := c.QUIC
		r.Role, r.UDPPort, r.LocalForwardUDPPort, r.TLSServerName, r.Obfuscation, r.PublicHTTP3 = q.Role, q.UDPPort, q.ForwardUDPPort, q.TLSServerName, q.Obfuscation, q.PublicHTTP3
		if q.Obfuscation != "" || q.PublicHTTP3 != nil || !slices.Contains(m.CreateSchemas, 1) || !slices.Contains(m.PairingSchemas, 1) {
			r.Schema = 2
		}
	case "masque":
		p := c.MASQUE
		r.Role, r.TCPPort, r.UDPPort, r.Transport, r.TLSServerName = p.Role, p.TCPPort, p.UDPPort, p.Transport, p.TLSServerName
		r.PublicTLS, r.ServerTrust, r.CertificateValidityDays, r.MTU = p.PublicTLS, p.ServerTrust, c.CertificateValidityDays, c.MTU
	}
	if !slices.Contains(m.CreateSchemas, r.Schema) || !slices.Contains(m.PairingSchemas, r.Schema) {
		return carrierCreatorRequest{}, errors.New("selected provider lacks the requested carrier creator and handoff schema")
	}
	return r, nil
}

func (s STL) checkReviewedCarrierCapability(ctx context.Context, c protocol.STLCarrierCreate) (carrierCreatorRequest, error) {
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return carrierCreatorRequest{}, err
	}
	return reviewedCarrierRequest(c, caps)
}

// Resolve only on the selected local listener. The reviewed command names
// an immutable generation in the existing Agent certificate store, not a
// remote path or private key. The native provider independently checks
// its system trust and hostname requirements when it opens the files.
func (s STL) reviewedCarrierLocalOptions(c protocol.STLCarrierCreate, recipient bool) (STLCarrierLocalOptions, error) {
	var options STLCarrierLocalOptions
	if err := c.Validate(); err != nil {
		return options, err
	}
	if c.MASQUE == nil || c.MASQUE.ServerTrust != "system" {
		return options, nil
	}
	listener := c.MASQUE.Role == "listen"
	if recipient {
		listener = !listener
	}
	if !listener {
		return options, nil
	}
	if s.Certificates == "" {
		return options, errors.New("local Agent certificate store not configured for the selected MASQUE listener")
	}
	cert, key, meta, err := certificates.Load(s.Certificates, c.ListenerCertificateGeneration, uint32(os.Geteuid()))
	defer clear(cert)
	defer clear(key)
	if err != nil {
		return options, errors.New("selected local MASQUE certificate generation is unavailable or invalid")
	}
	return STLCarrierLocalOptions{CertificateFile: meta.CertificatePath, PrivateKeyFile: meta.KeyPath}, nil
}

func (s STL) createReviewedCarrier(ctx context.Context, pair protocol.STLQuickPairing, path string) (protocol.Resource, error) {
	if err := s.checkNewQuickPairingIdentity(ctx, pair.Handoff.LinkID); err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	r, err := s.checkReviewedCarrierCapability(ctx, *pair.Carrier)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	local, err := s.reviewedCarrierLocalOptions(*pair.Carrier, false)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	if _, err = s.CreateCarrier(ctx, pair.Handoff.Mode, bytes.NewReader(raw), path, local); err != nil {
		return protocol.Resource{}, err
	}
	actual, err := s.readCarrierResource(ctx, pair.Handoff.Mode, pair.Handoff.LinkID, true)
	if err != nil {
		return protocol.Resource{}, err
	}
	original, err := ReadOriginalHandoff(path)
	if err != nil {
		return protocol.Resource{}, err
	}
	defer clear(original)
	if err = s.VerifyReviewedQuickLinkOriginal(ctx, pair, actual, original); err != nil {
		return protocol.Resource{}, err
	}
	return actual, nil
}

func (s STL) importReviewedCarrier(ctx context.Context, pair protocol.STLQuickPairing, sender protocol.Resource, original []byte) (protocol.Resource, error) {
	if !pair.MatchesCommittedSender(sender) {
		return protocol.Resource{}, NoEffect(errors.New("reviewed carrier differs from verified sender"))
	}
	if _, err := s.checkReviewedCarrierCapability(ctx, *pair.Carrier); err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	review, err := s.PreviewProtectedHandoff(ctx, pair.Handoff.Mode, pair.Handoff.LinkID, original)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	if !review.MatchesQuickLinkRecipient(pair, sender) {
		return protocol.Resource{}, NoEffect(errors.New("native carrier original differs from reviewed recipient"))
	}
	local, err := s.reviewedCarrierLocalOptions(*pair.Carrier, true)
	if err != nil {
		return protocol.Resource{}, NoEffect(err)
	}
	result, err := s.ImportProtectedHandoff(ctx, review, original, local)
	if err != nil {
		return protocol.Resource{}, err
	}
	if result.Resource == nil || result.Carrier == nil || !pair.MatchesPair(sender, *result.Resource) {
		return protocol.Resource{}, errors.New("native carrier pair readback unconfirmed; preserve exact original")
	}
	return *result.Resource, nil
}

func matchesReviewedCarrierPreview(pair protocol.STLQuickPairing, review ProtectedHandoffReview) bool {
	if pair.Carrier == nil || pair.Handoff.Mode != review.mode || pair.Handoff.LinkID != review.id {
		return false
	}
	receiver, err := pair.Reservation(pair.Handoff.Recipient)
	if err != nil || !matchesCarrierPublicRecipient(review, receiver) {
		return false
	}
	if m := review.carrier.MASQUE; m != nil {
		required := receiver.Link.Carrier.MASQUE.Role == "listen" && receiver.Link.Carrier.MASQUE.ServerTrust == "system"
		if m.LocalCertificateRequired == nil || *m.LocalCertificateRequired != required {
			return false
		}
	}
	if p := review.carrier.QUIC; p != nil {
		sender, err := pair.Reservation(pair.Handoff.Sender)
		return err == nil && sender.Link.Carrier.QUIC != nil &&
			p.PeerRole == sender.Link.Carrier.QUIC.Role &&
			p.PeerForwardUDPPort == sender.Link.Carrier.QUIC.ForwardUDPPort
	}
	return true
}
