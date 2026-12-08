package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

// Legacy provider status predates the exact public intent contract. Only
// this historical fallback needs the local encapsulation field to match
// the selected public configuration. New providers own this check.
type kernelTunnelEncapsulation struct {
	Type  string `json:"type"`
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
}

func exactUDPEncapsulation(encap *kernelTunnelEncapsulation, mode string, port uint16) bool {
	return encap != nil && encap.Type == mode && port != 0 && encap.Sport == port && encap.Dport == port
}

// Only the legacy provider fallback needs this independent readback. Match
// upstream's exact source-bound underlay resolution and FOU receive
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
