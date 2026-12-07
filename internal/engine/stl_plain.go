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
		// An omitted advanced option remains provider-owned, including
		// on a legacy link receiving its first explicit tuning policy.
		if l.Native != nil && l.Native.GRE != nil && s.GRE.Options() != *l.Native.GRE {
			return false
		}
	}
	if backend == "ipip" && l.UsesPlainNativeConfig() {
		if s.IPIP == nil || s.IPIP.Configured != l.UDPPort {
			return false
		}
	}
	// An omitted MTU remains provider-owned, including existing local tuning.
	// Explicit policy must match the provider's saved intent.
	return exactSTLTuning(l, s)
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
