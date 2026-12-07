package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type stlIPsecStatus struct {
	Interface  string `json:"interface"`
	IfIndex    int    `json:"if_index"`
	XFRMID     uint32 `json:"xfrm_id"`
	Configured bool   `json:"connection_configured"`
	SA         *bool  `json:"security_association_present"`
}

// These are published deterministic native handles and claims, not
// authority to manage an arbitrary XFRM device.
func ipsecHandles(id string) (string, uint32) {
	if !protocol.ValidSTLLinkID(id) {
		return "", 0
	}
	hex := protocol.Digest([]byte("stl/ipsec/xfrm/v1/" + id[4:]))
	n, _ := strconv.ParseUint(hex[:8], 16, 32)
	if n == 0 {
		n = 1
	}
	return "stlx" + id[4:15], uint32(n)
}

// iproute2 has emitted both numeric and quoted hexadecimal IDs.
func readXFRMID(raw json.RawMessage) uint32 {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		value = string(raw)
	}
	base := 10
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		value = value[2:]
		base = 16
	}
	n, err := strconv.ParseUint(value, base, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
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

func ipsecNativeObservation(v protocol.Resource, i stlSavedIntent, status stlResult, k *kernelLink, digest string) Observation {
	o := Observation{Present: true, Detail: "IPsec selected saved intent or local XFRM/strongSwan identity not verified"}
	if !exactIPsecIntent(v, i) || !stlLifecycleWitness(i, status) || !status.Verified || status.LocalActivation.State != "up" || i.Link.DesiredLifecycle != "active" || k == nil || status.IPsec == nil {
		return o
	}
	name, xfrm := ipsecHandles(v.Instance)
	d := status.IPsec
	index := positiveInt(k.Index)
	// The installed provider independently verifies exact interface,
	// connection and shared PSK admission without exposing protected bytes.
	if k.Alias != "stl:"+v.Instance || k.Info.Kind != "xfrm" || k.Name != name || index == nil ||
		*index != d.IfIndex || *index != status.LocalActivation.IfIndex || d.Interface != name || d.XFRMID != xfrm ||
		!d.Configured || d.SA == nil || readXFRMID(k.Info.Data.XFRMID) != xfrm {
		return o
	}
	if !exactSTLTuningKernel(v.Link, status.LocalActivation, k, status.TXQueue) {
		return o
	}
	in, out := kernelCounters(k.Stats64)
	o.Exact, o.Owned = true, true
	o.Detail = "exact IPsec local configuration verified; IKEv2/SA and peer traffic are separate"
	o.PassiveLink = &NativeLinkReading{Source: LinuxStats64Source, ArtifactSHA256: digest, Interface: k.Name, IfIndex: *index, MTUBytes: positiveInt(k.MTU), AdminUp: nativeAdminUp(k.Flags), OperState: nativeOperState(k.OperState), Ingress: in, Egress: out}
	if status.Link.ThroughputInterface == name && protocol.ValidSTLThroughputRevision(status.Link.ThroughputRevision) {
		o.ThroughputRevision = status.Link.ThroughputRevision
	}
	return o
}

func (s STL) inspectIPsec(ctx context.Context, v protocol.Resource) (Observation, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return Observation{}, err
	}
	return s.inspectIPsecIntent(ctx, v, i, nil)
}
func (s STL) inspectIPsecIntent(ctx context.Context, v protocol.Resource, i stlSavedIntent, observed *stlResult) (Observation, error) {
	rows, err := s.kernel(ctx, true)
	if err != nil {
		return Observation{}, err
	}
	k, err := selectedSTLKernel(rows, v.Instance)
	if err != nil {
		return Observation{}, err
	}
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		if k != nil {
			return Observation{Present: true, Detail: "unclaimed IPsec interface"}, nil
		}
		return Observation{Exact: true, Detail: "IPsec saved intent and owned kernel alias absent; protected retirement is separate"}, nil
	}
	if !exactIPsecIntent(v, i) {
		return Observation{Present: true, Detail: "selected IPsec saved intent differs or requires native reconciliation"}, nil
	}
	if k == nil {
		return Observation{Present: true, Owned: true, Detail: "exact saved IPsec intent; local attachment absent"}, nil
	}
	var status stlResult
	if observed != nil {
		status = *observed
	} else {
		status, err = s.call(ctx, nil, "link", "status", v.Instance)
		if err != nil {
			return Observation{}, err
		}
	}
	o := ipsecNativeObservation(v, i, status, k, s.Digest)
	after, err := s.savedIntent(ctx, v.Instance)
	if err != nil || !exactIPsecIntent(v, after) || after.Link.ProviderIdentity != i.Link.ProviderIdentity || after.Link.DesiredLifecycle != i.Link.DesiredLifecycle {
		return Observation{}, errors.New("selected IPsec intent changed during observation")
	}
	return o, nil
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

func (s STL) ipsecSelection(ctx context.Context, v protocol.Resource) (*STLSavedPrecondition, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return nil, err
	}
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		return nil, nil
	}
	if !exactIPsecIntent(v, i) {
		return nil, ErrForeign
	}
	return &STLSavedPrecondition{LinkID: i.ID, ExpectedIncarnation: i.Link.ProviderIdentity.Incarnation, ExpectedRevision: i.Link.ProviderIdentity.Revision}, nil
}

func (s STL) ensureIPsecSelected(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	current, err := s.ipsecSelection(ctx, v)
	if err != nil {
		return NoEffect(err)
	}
	if current == nil {
		return NoEffect(errors.New("use the native protected IPsec pairing/activation path; ordinary Ensure cannot provision a PSK"))
	}
	if p == nil {
		p = current
	} else if *p != *current {
		return NoEffect(ErrForeign)
	}
	r, err := s.callSelected(ctx, nil, v.Instance, "repair", p, "link", "repair", v.Instance, "--confirm", v.Instance)
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_repair" || r.Removed {
		return errors.New("unexpected IPsec repair receipt")
	}
	return nil
}

// Public link-local IKE status. An installed SA is not a receiver proof.
type IPsecObservation struct {
	Resource                   protocol.Resource `json:"resource"`
	LocalConfigured            bool              `json:"local_configured"`
	SecurityAssociationPresent bool              `json:"security_association_present"`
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
	o, err := s.inspectIPsecIntent(ctx, v, i, &status)
	if err != nil || !o.Exact || !o.Owned || status.IPsec == nil || status.IPsec.SA == nil {
		return IPsecObservation{}, errors.Join(ErrForeign, err)
	}
	return IPsecObservation{Resource: v, LocalConfigured: true, SecurityAssociationPresent: *status.IPsec.SA}, nil
}

// Native Connect intentionally has no implicit retry or automatic
// dispatch: the provider owns the Link's explicit IKE initiation.
func (s STL) ConnectIPsec(ctx context.Context, v protocol.Resource) (IPsecObservation, error) {
	before, err := s.ObserveIPsec(ctx, v)
	if err != nil {
		return IPsecObservation{}, err
	}
	if before.SecurityAssociationPresent {
		return before, nil
	}
	raw, err := s.pairingCall(ctx, nil, "link", "connect-ipsec", v.Instance, "--confirm", v.Instance)
	if err != nil {
		return IPsecObservation{}, err
	}
	var r struct {
		Schema     int    `json:"schema_version"`
		Operation  string `json:"operation"`
		ID         string `json:"link_id"`
		Initiation string `json:"initiation"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 || r.Operation != "link_connect-ipsec" || r.ID != v.Instance || r.Initiation != "accepted" {
		return IPsecObservation{}, errors.New("IPsec initiation outcome not confirmed; inspect exact native state")
	}
	return s.ObserveIPsec(ctx, v)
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
	o, err := s.inspectIPsecIntent(ctx, v, i, &status)
	if err != nil || !o.Exact || o.PassiveLink == nil {
		return "", errors.Join(ErrForeign, err)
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
	return o.PassiveLink.Interface, nil
}
