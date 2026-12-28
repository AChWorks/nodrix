package controller

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRecordedInstanceModeRole(t *testing.T) {
	for _, tc := range []struct {
		name, mode, role string
		resource         protocol.Resource
	}{
		{"stl wss", protocol.STLModeWSS, "dial", protocol.Resource{Link: &protocol.Link{Backend: protocol.STLModeWSS, Carrier: &protocol.STLCarrierLink{WSS: &protocol.STLWSSConfig{Role: "dial"}}}}},
		{"stl quic", protocol.STLModeQUIC, "listen", protocol.Resource{Link: &protocol.Link{Backend: protocol.STLModeQUIC, Carrier: &protocol.STLCarrierLink{QUIC: &protocol.STLQUICConfig{Role: "listen"}}}}},
		{"stl masque", protocol.STLModeMASQUE, "dial", protocol.Resource{Link: &protocol.Link{Backend: protocol.STLModeMASQUE, Carrier: &protocol.STLCarrierLink{MASQUE: &protocol.STLMASQUEConfig{Role: "dial"}}}}},
		{"stl no inferred role", protocol.STLModeWireGuard, "", protocol.Resource{Link: &protocol.Link{Backend: protocol.STLModeWireGuard}}},
		{"stl mismatched carrier", protocol.STLModeWSS, "", protocol.Resource{Link: &protocol.Link{Backend: protocol.STLModeWSS, Carrier: &protocol.STLCarrierLink{QUIC: &protocol.STLQUICConfig{Role: "listen"}}}}},
		{"backhaul", "wss", "client", protocol.Resource{Backhaul: &protocol.Backhaul{Transport: "wss", Role: "client"}}},
		{"frp mixed proxies", "tcp, udp", "client", protocol.Resource{FRP: &protocol.FRP{Client: &protocol.FRPClient{Proxies: []protocol.FRPProxy{{Protocol: "udp"}, {Protocol: "tcp"}, {Protocol: "tcp"}}}}}},
		{"frp empty client", "", "client", protocol.Resource{FRP: &protocol.FRP{Client: &protocol.FRPClient{}}}},
		{"frp server", "", "server", protocol.Resource{FRP: &protocol.FRP{Server: &protocol.FRPServer{}}}},
		{"missing record", "", "", protocol.Resource{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, role := monitoringInstanceRecordedModeRole(tc.resource)
			if mode != tc.mode || role != tc.role {
				t.Fatalf("got %q/%q, want %q/%q", mode, role, tc.mode, tc.role)
			}
		})
	}
}

func TestRecordedSTLCarrierModeRole(t *testing.T) {
	public := false
	resource := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{
		Backend: protocol.STLModeWSS, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/32", Peer: "10.1.0.2/32",
		WireGuard: &protocol.WireGuardLink{LocalPublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", PeerPublicKey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", ListenPort: 51820, PeerPort: 51821},
		Carrier: &protocol.STLCarrierLink{ProviderIncarnation: "i1:11111111111111111111111111111111", Interface: "stl-test",
			WSS: &protocol.STLWSSConfig{Role: "dial", TCPPort: 443, ForwardUDPPort: 51900, PublicTLS: &public}},
	}}
	raw, err := json.Marshal(resource)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := (currentResourceRecord{spec: raw}).resource(resource.Key())
	if err != nil {
		t.Fatal(err)
	}
	mode, role := monitoringInstanceRecordedModeRole(spec)
	if mode != protocol.STLModeWSS || role != "dial" {
		t.Fatalf("retained carrier mode/role: %q/%q", mode, role)
	}
}

// Invoked by the isolated fleet fixture with existing real retained reports.
func checkEngineFleetDiscovery(t *testing.T, ctx context.Context, s *Store, h *HumanAccess, session HumanAccessSession, allowed, other string) {
	t.Helper()
	p, err := h.ReadEngineDiscovery(ctx, session, "", "", 1)
	if err != nil || len(p.Items) != 1 || p.Items[0].Node != allowed || p.Items[0].Report == nil {
		t.Fatalf("capability-only scope: %+v, %v", p, err)
	}
	if p.NextCursor != "" {
		t.Fatalf("foreign node entered cursor: %+v", p)
	}
	p, err = h.ReadEngineDiscovery(ctx, session, other, "", 1)
	if err != nil || len(p.Items) != 0 {
		t.Fatalf("foreign node disclosed: %+v, %v", p, err)
	}
	owner, err := s.ReadEngineDiscovery(ctx, "", "", 1)
	if err != nil || len(owner.Items) != 1 || owner.NextCursor == "" {
		t.Fatalf("owner discovery pagination: %+v, %v", owner, err)
	}
	next, err := s.ReadEngineDiscovery(ctx, "", owner.NextCursor, 1)
	if err != nil || len(next.Items) != 1 || next.Items[0].Node == owner.Items[0].Node {
		t.Fatalf("next discovery page: %+v, %v", next, err)
	}
	if _, err := s.ReadEngineDiscovery(ctx, allowed, owner.NextCursor, 1); !errors.Is(err, ErrBrowseQuery) {
		t.Fatalf("cursor accepted with another node filter: %v", err)
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	counted := &instanceGroupCountingTx{Tx: tx}
	for _, size := range []int64{1, 25} {
		counted.queries = 0
		_, err = s.readEngineDiscoveryFrom(ctx, counted, at, "", BrowseQuery{Limit: size, accessBinding: "engine-discovery"})
		if err != nil || counted.queries > 4 {
			t.Fatalf("unbounded discovery query count for %d: %d, %v", size, counted.queries, err)
		}
	}
}
