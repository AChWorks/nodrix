package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// RouteBinding owns only a single explicit main-table host route. It never
// replaces an entry, changes an address, installs a default route, or modifies
// STL-owned link state. The Journal supplies durable ownership and claims.
type RouteBinding struct {
	STL STL
	// Narrow seams for deterministic parser/effect tests without host changes.
	runIP    func(context.Context, ...string) ([]byte, error)
	findLink func(context.Context, string) (string, error)
}

func (r RouteBinding) ip(ctx context.Context, args ...string) ([]byte, error) {
	if r.runIP != nil {
		return r.runIP(ctx, args...)
	}
	out, err := exec.CommandContext(ctx, r.STL.IP, args...).Output()
	if err != nil {
		return nil, fmt.Errorf("native route %s: %w", args[0], err)
	}
	return out, nil
}

func (r RouteBinding) link(ctx context.Context, id string) (string, error) {
	if r.findLink != nil {
		return r.findLink(ctx, id)
	}
	status, err := r.STL.call(ctx, nil, "link", "status", id)
	if err != nil {
		return "", err
	}
	if !status.Verified || status.Link.ID != id || status.Link.Encapsulation != "native" ||
		(status.Link.Backend != "gre" && status.Link.Backend != "ipip") {
		return "", errors.New("STL dependency is not a verified native link")
	}
	links, err := r.STL.kernel(ctx)
	if err != nil {
		return "", err
	}
	name := ""
	for _, l := range links {
		if l.Alias != "stl:"+id {
			continue
		}
		if name != "" || l.Name == "" || l.Info.Kind != status.Link.Backend {
			return "", errors.New("ambiguous or mismatched STL interface identity")
		}
		name = l.Name
	}
	if name == "" {
		return "", errors.New("STL interface dependency absent")
	}
	return name, nil
}

type routeRow struct {
	// ip -j -d -N supplies numeric type, protocol and scope as strings.
	Type     string   `json:"type"`
	Dst      string   `json:"dst"`
	Dev      string   `json:"dev"`
	Protocol string   `json:"protocol"`
	Scope    string   `json:"scope"`
	Source   string   `json:"prefsrc"`
	Metric   uint32   `json:"metric"`
	Flags    []string `json:"flags"`
}

func hostDestination(s string) (netip.Addr, bool) {
	if a, e := netip.ParseAddr(s); e == nil {
		return a, a.Is4()
	}
	p, e := netip.ParsePrefix(s)
	return p.Addr(), e == nil && p.Addr().Is4() && p.Bits() == 32
}

// Return the actual entry in the requested metric slot, not the result of
// "route get", which can select another route or hide competing entries.
func (r RouteBinding) slot(ctx context.Context, b *protocol.RouteBinding) (*routeRow, bool, error) {
	out, err := r.ip(ctx, "-j", "-d", "-N", "-4", "route", "show", "table", "main", "exact", b.Destination+"/32")
	if err != nil {
		return nil, false, err
	}
	var rows []json.RawMessage
	if err = json.Unmarshal(out, &rows); err != nil || rows == nil {
		return nil, false, errors.New("invalid native route inventory")
	}
	var found *routeRow
	exactShape := true
	for _, raw := range rows {
		var row routeRow
		if err = json.Unmarshal(raw, &row); err != nil {
			return nil, false, err
		}
		dst, ok := hostDestination(row.Dst)
		if !ok || dst.String() != b.Destination {
			return nil, false, errors.New("unexpected destination in exact native route inventory")
		}
		if row.Metric != *b.Metric {
			continue
		}
		if found != nil {
			return found, false, nil
		}
		found = &row
		// A gateway, nexthop group, TOS, encapsulation, expiry or any
		// unqualified additional attribute is not our direct static route.
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			return nil, false, err
		}
		for field := range fields {
			switch field {
			case "type", "dst", "dev", "protocol", "scope", "prefsrc", "metric", "flags":
			default:
				exactShape = false
			}
		}
		for _, flag := range row.Flags {
			if flag != "linkdown" { // kernel observation, not an ownership attribute
				exactShape = false
			}
		}
	}
	return found, exactShape, nil
}

func (r RouteBinding) sourcePresent(ctx context.Context, source string) (bool, error) {
	out, err := r.ip(ctx, "-j", "-4", "address", "show", "dev", "lo")
	if err != nil {
		return false, err
	}
	var rows []struct {
		Name      string `json:"ifname"`
		Addresses []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Prefix int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err = json.Unmarshal(out, &rows); err != nil || len(rows) != 1 || rows[0].Name != "lo" {
		return false, errors.New("cannot verify logical loopback address")
	}
	for _, a := range rows[0].Addresses {
		if a.Family == "inet" && a.Local == source && a.Prefix == 32 {
			return true, nil
		}
	}
	return false, nil
}

func (r RouteBinding) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	if v.Engine != "route" || v.Validate() != nil {
		return Observation{}, errors.New("invalid native route binding")
	}
	b := v.Route
	row, shape, err := r.slot(ctx, b)
	if err != nil {
		return Observation{}, err
	}
	if row == nil {
		return Observation{Exact: true, Detail: "exact host-route metric slot absent"}, nil
	}
	// Foreign route metadata is rejected before touching the dependency.
	if !shape || row.Type != "1" || row.Protocol != "4" || row.Scope != "253" || row.Source != b.Source {
		return Observation{Present: true, Detail: "occupied route slot has different or unsupported attributes"}, nil
	}
	dev, err := r.link(ctx, b.LinkID)
	if err != nil {
		return Observation{}, err
	}
	if row.Dev != dev {
		return Observation{Present: true, Detail: "route slot belongs to another interface"}, nil
	}
	source, err := r.sourcePresent(ctx, b.Source)
	if err != nil {
		return Observation{}, err
	}
	if !source {
		return Observation{Present: true, Owned: true, Detail: "exact route identity; logical source address absent"}, nil
	}
	return Observation{Present: true, Exact: true, Owned: true, Detail: "exact native host route; active path and peer payload not measured"}, nil
}

func routeArgs(action, dev string, b *protocol.RouteBinding) []string {
	return []string{"-4", "route", action, b.Destination + "/32", "table", "main",
		"dev", dev, "src", b.Source, "proto", "static", "scope", "link",
		"metric", strconv.FormatUint(uint64(*b.Metric), 10)}
}

func (r RouteBinding) Ensure(ctx context.Context, v protocol.Resource) error {
	o, err := r.Inspect(ctx, v)
	if err != nil {
		return err
	}
	if o.Present {
		// The journal handles an already owned exact route as a readback.
		// A route that appeared after admission must not be silently adopted.
		return ErrForeign
	}
	dev, err := r.link(ctx, v.Route.LinkID)
	if err != nil {
		return err
	}
	ok, err := r.sourcePresent(ctx, v.Route.Source)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("provision and verify the logical /32 source address before adding its route")
	}
	// add is exclusive; a competing writer cannot be overwritten.
	_, err = r.ip(ctx, routeArgs("add", dev, v.Route)...)
	return err
}

func (r RouteBinding) Remove(ctx context.Context, v protocol.Resource) error {
	o, err := r.Inspect(ctx, v)
	if err != nil || !o.Present {
		return err
	}
	if !o.Owned {
		return ErrForeign
	}
	dev, err := r.link(ctx, v.Route.LinkID)
	if err != nil {
		return err
	}
	// Delete only this exact route, never a prefix-wide flush or replace.
	_, err = r.ip(ctx, routeArgs("del", dev, v.Route)...)
	return err
}

func (r RouteBinding) Claims(v protocol.Resource) []string {
	b := v.Route
	return []string{"route:main:ipv4:" + b.Destination + "/32:" + strconv.FormatUint(uint64(*b.Metric), 10)}
}
