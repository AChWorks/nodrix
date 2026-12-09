package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type stlIPsecStatus struct {
	Interface string `json:"interface"`
	IfIndex   int    `json:"if_index"`
	SA        *bool  `json:"security_association_present"`
}

func ipsecMode(encap string) string {
	switch encap {
	case "esp":
		return protocol.STLModeIPsecESP
	case "nat-t":
		return protocol.STLModeIPsecNATT
	}
	return ""
}

func ipsecResource(i stlSavedIntent) (protocol.Resource, error) {
	if i.Link == nil || i.Link.Backend != "ipsec" || i.State != "committed" || len(i.PendingOperations) != 0 || i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		return protocol.Resource{}, ErrForeign
	}
	s := i.Link
	l := &protocol.Link{Backend: ipsecMode(s.Encapsulation), UnderlayLocal: s.UnderlayLocal, UnderlayPeer: s.UnderlayPeer, Local: s.Local, Peer: s.Peer, IPsec: &protocol.STLIPsecLink{ProviderIncarnation: s.ProviderIdentity.Incarnation}}
	// Preserve the explicitly selected endpoint-local policies from the
	// provider; a legacy empty MTU mode is not a fabricated preference.
	n := &protocol.STLPlainConfig{}
	if s.MTU != nil && s.MTU.Mode != "" {
		m := *s.MTU
		n.MTU = &m
	}
	if s.TXQueue != nil && s.TXQueue.Managed {
		q := *s.TXQueue
		n.TXQueue = &q
	}
	if n.MTU != nil || n.TXQueue != nil {
		l.Native = n
	}
	v := protocol.Resource{Engine: "stl", Instance: i.ID, Link: l}
	return v, v.Validate()
}

func exactIPsecIntent(v protocol.Resource, i stlSavedIntent) bool {
	return v.Link != nil && v.Link.IsIPsec() && v.Validate() == nil && exactPlainSTLSpec(v, i) &&
		i.Link.ProviderIdentity != (stlProviderIdentity{}) && v.Link.IPsec.ProviderIncarnation == i.Link.ProviderIdentity.Incarnation
}

func (s STL) ReadIPsecResource(ctx context.Context, id string) (protocol.Resource, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return protocol.Resource{}, err
	}
	v, err := ipsecResource(i)
	if err != nil {
		return protocol.Resource{}, err
	}
	o, _, err := s.observeInstance(ctx, v)
	if err != nil || !o.Owned || o.State != protocol.InstanceActive && o.State != protocol.InstanceStopped {
		return protocol.Resource{}, errors.Join(ErrForeign, err)
	}
	return v, nil
}

// Public link-local IKE status. An installed SA is not a receiver proof.
type IPsecObservation struct {
	Resource                   protocol.Resource `json:"resource"`
	LocalConfigured            bool              `json:"local_configured"`
	SecurityAssociationPresent *bool             `json:"security_association_present,omitempty"`
}

func (s STL) ObserveIPsec(ctx context.Context, v protocol.Resource) (IPsecObservation, error) {
	if v.Link == nil || !v.Link.IsIPsec() || v.Validate() != nil {
		return IPsecObservation{}, errors.New("selected committed IPsec resource required")
	}
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return IPsecObservation{}, err
	}
	status, err := s.call(ctx, nil, "link", "status", v.Instance)
	if err != nil {
		return IPsecObservation{}, err
	}
	return ipsecObservation(v, i, status)
}

func ipsecObservation(v protocol.Resource, i stlSavedIntent, status stlResult) (IPsecObservation, error) {
	if !stlProviderActive(v, i, status) {
		return IPsecObservation{}, ErrForeign
	}
	o := IPsecObservation{Resource: v, LocalConfigured: true}
	if status.IPsec != nil {
		o.SecurityAssociationPresent = status.IPsec.SA
	}
	return o, nil
}

// IPsecInitiation is the native local invocation receipt, not a
// proof of established IKE/SA, peer traffic or a revision-guarded operation.
type IPsecInitiation struct {
	Schema     int    `json:"schema_version"`
	Operation  string `json:"operation"`
	ID         string `json:"link_id"`
	Initiation string `json:"initiation"`
}

func decodeIPsecInitiation(raw []byte, id string) (IPsecInitiation, error) {
	var r IPsecInitiation
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != "link_connect-ipsec" || r.ID != id || r.Initiation != "accepted" {
		return IPsecInitiation{}, errors.New("IPsec initiation outcome not confirmed; inspect exact native state")
	}
	return r, nil
}

// Native Connect is an explicit local operator invocation, not a guarded
// remote operation. The current provider checks its own state under its
// native locks, including existing matching SAs. NODRIX checks the chosen
// public intent before invoking it but cannot bind that check atomically
// to a provider revision. Do not gate the invocation on optional SA
// telemetry, reimplement native idempotence or require a subsequent probe.
func (s STL) ConnectIPsec(ctx context.Context, v protocol.Resource) (IPsecInitiation, error) {
	if v.Engine != "stl" || v.Link == nil || !v.Link.IsIPsec() || v.Validate() != nil {
		return IPsecInitiation{}, errors.New("selected committed IPsec resource required")
	}
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return IPsecInitiation{}, err
	}
	if !exactIPsecIntent(v, i) {
		return IPsecInitiation{}, ErrForeign
	}
	raw, err := s.pairingCall(ctx, nil, "link", "connect-ipsec", v.Instance, "--confirm", v.Instance)
	if err != nil {
		return IPsecInitiation{}, err
	}
	return decodeIPsecInitiation(raw, v.Instance)
}

func (s STL) resolveIPsecAttachment(ctx context.Context, id, destination string, status stlResult) (string, error) {
	i, err := s.savedIntent(ctx, id)
	if err != nil {
		return "", err
	}
	v, err := ipsecResource(i)
	if err != nil {
		return "", err
	}
	if !stlProviderActive(v, i, status) {
		return "", ErrForeign
	}
	// Native IPsec profile has exact host traffic selectors, not a
	// general routed-prefix contract. Never infer broader coverage.
	if destination != "" {
		peer, _ := netip.ParsePrefix(v.Link.Peer)
		dst, err := netip.ParseAddr(destination)
		if err != nil || dst != peer.Addr() {
			return "", errors.New("destination is outside the native IPsec peer host selector")
		}
	}
	return s.resolveProviderAttachment(ctx, id, status)
}
