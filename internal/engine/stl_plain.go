package engine

import (
	"context"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Compare only the public typed fields, never internal State. The provider
// owns native GRE option verification, L2TPv3 derived identities and kernel
// planning. Bind status to the exact saved revision before using it.
func exactPlainSTLSpec(v protocol.Resource, i stlSavedIntent) bool {
	l, s := v.Link, i.Link
	if l == nil || s == nil || i.State != "committed" || i.ID != v.Instance || len(i.PendingOperations) != 0 {
		return false
	}
	backend, encap := l.STLNativeMode()
	if s.ID != v.Instance || s.Backend != backend || s.Encapsulation != encap || s.Local != l.Local || s.Peer != l.Peer ||
		s.UnderlayLocal != l.UnderlayLocal || s.UnderlayPeer != l.UnderlayPeer {
		return false
	}
	if backend == "gre" {
		if s.GRE == nil || s.GRE.KeyEnabled != (l.Key != nil) || (l.Key != nil && s.GRE.Key != *l.Key) || s.GRE.UDPPort != l.UDPPort {
			return false
		}
		if l.UsesPlainNativeConfig() {
			var opts protocol.STLGREOptions
			if l.Native != nil && l.Native.GRE != nil {
				opts = *l.Native.GRE
			}
			if s.GRE.Options() != opts {
				return false
			}
		}
	}
	if backend == "ipip" && l.UsesPlainNativeConfig() {
		if s.IPIP == nil || s.IPIP.Configured != l.UDPPort || s.IPIP.Planned != l.EffectiveUDPPort(v.Instance) {
			return false
		}
	}
	// An omitted MTU remains provider-owned, including existing local tuning.
	// Explicit policy must match the saved intent and (manual) live MTU.
	if l.Native != nil && l.Native.MTU != nil {
		if s.MTU == nil || *s.MTU != *l.Native.MTU {
			return false
		}
	}
	return true
}

type stlSavedGRE struct {
	KeyEnabled bool   `json:"key_enabled"`
	Key        uint32 `json:"key"`
	UDPPort    uint16 `json:"udp_port"`
	protocol.STLGREOptions
}

func (g stlSavedGRE) Options() protocol.STLGREOptions { return g.STLGREOptions }

func (s STL) plainCapability(ctx context.Context, l protocol.Link) error {
	c, err := s.providerCapabilities(ctx)
	if err != nil {
		return err
	}
	b, e := l.STLNativeMode()
	m, ok := c.mode(b, e)
	if !ok || c.IntentSchema != 1 || c.ResponseSchema != 1 || !slices.Contains(m.EnsureSchemas, l.PlainEnsureSchema()) {
		return errors.New("selected STL provider does not advertise the exact native Ensure schema")
	}
	return nil
}

func (s STL) inspectPlain(ctx context.Context, v protocol.Resource) (Observation, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return Observation{}, err
	}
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
			return Observation{Present: true, Detail: "unclaimed native STL interface"}, nil
		}
		return Observation{Exact: true, Detail: "STL saved intent and owned kernel alias absent"}, nil
	}
	if !exactPlainSTLSpec(v, i) || i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		return Observation{Present: true, Detail: "selected STL saved intent differs or requires reconciliation"}, nil
	}
	status, err := s.call(ctx, nil, "link", "status", v.Instance)
	if err != nil {
		return Observation{}, err
	}
	if !stlLifecycleWitness(i, status) || status.LocalActivation.State != "up" {
		return Observation{Present: true, Detail: "selected STL live identity differs"}, nil
	}
	o := nativeLinkObservation(status, k, v, s.Digest)
	if o.Exact && (o.PassiveLink == nil || o.PassiveLink.IfIndex != status.LocalActivation.IfIndex) {
		o.Exact, o.Owned, o.PassiveLink, o.ThroughputRevision = false, false, nil, ""
		o.Detail = "STL native interface observation identity differs"
	}
	if o.Exact && v.Link.Native != nil && v.Link.Native.MTU != nil && v.Link.Native.MTU.Mode == "manual" {
		if o.PassiveLink == nil || o.PassiveLink.MTUBytes == nil || *o.PassiveLink.MTUBytes != v.Link.Native.MTU.Bytes {
			o.Exact = false
			o.PassiveLink = nil
			o.ThroughputRevision = ""
			o.Detail = "STL saved ownership verified, manual MTU differs"
		}
	}
	if o.Exact {
		o, err = s.verifyPlainReceiver(ctx, v, o)
		if err != nil {
			return Observation{}, err
		}
	}
	after, err := s.savedIntent(ctx, v.Instance)
	if err != nil || !exactPlainSTLSpec(v, after) || after.Link.ProviderIdentity != i.Link.ProviderIdentity ||
		after.Link.DesiredLifecycle != i.Link.DesiredLifecycle {
		return Observation{}, errors.New("selected STL intent changed during native inspection")
	}
	return o, nil
}

// Use the provider's conditional operation for new codec shapes. This is
// the same ownership boundary already used by native WireGuard/lifecycle.
func (s STL) plainSelection(ctx context.Context, v protocol.Resource, ensure bool) (*STLSavedPrecondition, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return nil, err
	}
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		if !ensure {
			return nil, nil
		}
		return &STLSavedPrecondition{LinkID: v.Instance, ExpectedAbsent: true}, nil
	}
	if !exactPlainSTLSpec(v, i) || i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		return nil, ErrForeign
	}
	return &STLSavedPrecondition{LinkID: v.Instance, ExpectedIncarnation: i.Link.ProviderIdentity.Incarnation, ExpectedRevision: i.Link.ProviderIdentity.Revision}, nil
}

func (s STL) verifyPlainReceiver(ctx context.Context, v protocol.Resource, o Observation) (Observation, error) {
	b, e := v.Link.STLNativeMode()
	if e != "fou" && e != "gue" {
		return o, nil
	}
	present, conflict, err := verifySTLUDPReceiver(ctx, s.ip, v.Link.UnderlayLocal, v.Link.UnderlayPeer, v.Link.EffectiveUDPPort(v.Instance), b, e)
	if err != nil {
		return Observation{}, err
	}
	if !present || conflict {
		o.Exact, o.PassiveLink, o.ThroughputRevision = false, nil, ""
		o.Owned = !conflict
		o.Detail = "STL UDP encapsulation interface verified, receive mapping absent or differs"
	}
	return o, nil
}
