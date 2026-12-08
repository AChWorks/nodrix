package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// The kernel encapsulation projection supplies the historical interface
// match and the selected GRE/FOU attachment's receive-tuple identity.
// Do not use it to reimplement other modern provider verification.
type kernelTunnelEncapsulation struct {
	Type  string `json:"type"`
	Sport uint16 `json:"sport"`
	Dport uint16 `json:"dport"`
}

func exactUDPEncapsulation(encap *kernelTunnelEncapsulation, mode string, port uint16) bool {
	return encap != nil && encap.Type == mode && port != 0 && encap.Sport == port && encap.Dport == port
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

// A successful native GRE Status attests the selected interface, not
// necessarily the receive tuple. The released status contract (including
// the canonical lease) reads the FOU inventory but does not publish an
// exact mapping witness. Preserve the pre-existing GRE/FOU readback,
// independent of saved-intent support and optional metrics. Only STL owns
// native effects; this is not a second provider verifier or a peer probe.
func checkGREFouReceiver(ctx context.Context, v protocol.Resource, runIP func(context.Context, ...string) ([]byte, error)) (present, conflict bool, err error) {
	if v.Link == nil || v.Link.Backend != protocol.STLModeGREFou {
		return true, false, nil
	}
	return verifyFOUReceiver(ctx, runIP, v.Link.UnderlayLocal, v.Link.UnderlayPeer, v.Link.UDPPort)
}

func qualifyGREFouObservation(ctx context.Context, v protocol.Resource, o Observation, runIP func(context.Context, ...string) ([]byte, error)) (Observation, error) {
	if !o.Exact || v.Link == nil || v.Link.Backend != protocol.STLModeGREFou {
		return o, nil
	}
	present, conflict, err := checkGREFouReceiver(ctx, v, runIP)
	if err != nil {
		return Observation{}, err
	}
	if !present || conflict {
		o.Exact, o.PassiveLink, o.ThroughputRevision = false, nil, ""
		o.Owned = !conflict
		o.Detail = "STL GRE/FOU interface verified, receive mapping absent or differs"
	}
	return o, nil
}

// Both attachment contracts select the exact kernel interface first.
// Use its existing public encapsulation and underlay tuple, never an
// inferred port or a different interface with a matching name.
func verifyGREFouAttachmentReceiver(ctx context.Context, k kernelLink, runIP func(context.Context, ...string) ([]byte, error)) error {
	d := k.Info.Data
	if k.Info.Kind != "gre" || d.Encap == nil || !exactUDPEncapsulation(d.Encap, "fou", d.Encap.Dport) {
		return errors.New("STL FOU attachment interface identity unavailable")
	}
	present, conflict, err := verifyFOUReceiver(ctx, runIP, d.Local, d.Remote, d.Encap.Dport)
	if err != nil {
		return err
	}
	if !present || conflict {
		return errors.New("STL FOU attachment receive mapping not verified")
	}
	return nil
}
