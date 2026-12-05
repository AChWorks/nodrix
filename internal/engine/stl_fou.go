package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

// STL's native GRE v1 contract binds identical nonzero source/destination
// encapsulation ports. Do not accept a different or unknown native shape.
type kernelTunnelEncapsulation struct {
	Type  string `json:"type"`
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
}

func observedFOUPort(encap *kernelTunnelEncapsulation) (uint16, bool) {
	if encap == nil || encap.Type != "fou" || encap.Sport == 0 || encap.Sport != encap.Dport {
		return 0, false
	}
	return encap.Sport, true
}

func exactFOUEncapsulation(encap *kernelTunnelEncapsulation, port uint16) bool {
	p, ok := observedFOUPort(encap)
	return ok && p == port
}

// Match upstream's exact source-bound underlay resolution and FOU receive
// tuple. The interface status alone cannot establish this mapping.
// Never create, remove or repair a native mapping here: STL owns it.
func verifyFOUReceiver(ctx context.Context, run func(context.Context, ...string) ([]byte, error), local, peer string, port uint16) (present, conflict bool, err error) {
	src, se := netip.ParseAddr(local)
	dst, de := netip.ParseAddr(peer)
	if se != nil || de != nil || !src.Is4() || !dst.Is4() || port == 0 {
		return false, false, errors.New("invalid FOU receiver scope")
	}
	route, err := run(ctx, "-4", "-json", "route", "get", dst.String(), "from", src.String())
	if err != nil {
		return false, false, err
	}
	var routes []struct {
		Device string `json:"dev"`
		From   string `json:"from"`
	}
	if json.Unmarshal(route, &routes) != nil || len(routes) != 1 || routes[0].Device == "" || strings.ContainsAny(routes[0].Device, "\x00\r\n") || routes[0].From != src.String() {
		return false, false, errors.New("source-bound FOU underlay device not independently verified")
	}
	raw, err := run(ctx, "-json", "fou", "show")
	if err != nil {
		return false, false, err
	}
	return inspectFOUReceiver(raw, src, dst, port, routes[0].Device)
}

func inspectFOUReceiver(raw []byte, local, peer netip.Addr, port uint16, device string) (present, conflict bool, err error) {
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || rows == nil {
		return false, false, errors.New("invalid FOU receive mapping inventory")
	}
	for _, row := range rows {
		var v struct {
			Port     uint16          `json:"port"`
			IPProto  uint8           `json:"ipproto"`
			Local    string          `json:"local"`
			Peer     string          `json:"peer"`
			PeerPort uint16          `json:"peer_port"`
			Device   string          `json:"dev"`
			GUE      json.RawMessage `json:"gue"`
		}
		if json.Unmarshal(row, &v) != nil || v.Port == 0 {
			return false, false, errors.New("invalid FOU receive mapping entry")
		}
		if v.Port != port {
			continue
		}
		// A second mapping at this port is not an exact single owned tuple.
		if present || len(v.GUE) != 0 || v.IPProto != 47 || v.Local != local.String() || v.Peer != peer.String() || v.PeerPort != port || v.Device != device {
			conflict = true
		} else {
			present = true
		}
	}
	return present, conflict, nil
}
