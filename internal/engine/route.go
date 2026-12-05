package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// RouteBinding owns only a single explicit main-table host route. It never
// replaces an entry, changes an address, installs a default route, or modifies
// attachment-provider-owned link state. The Journal supplies durable ownership and claims.
type RouteBinding struct {
	ipPath             string
	resolveAttachment  func(context.Context, protocol.AttachmentRef) (string, error)
	resolveDestination func(context.Context, protocol.AttachmentRef, string) (string, error)
	// Narrow seam for deterministic parser/effect tests without host changes.
	runIP func(context.Context, ...string) ([]byte, error)
}

// NewRouteBinding uses the existing adapter registry for provider-specific
// attachment readback, separately from the native route executable.
func NewRouteBinding(ip string, registry Registry) RouteBinding {
	return RouteBinding{ipPath: ip, resolveAttachment: registry.ResolveRouteAttachment, resolveDestination: registry.ResolveRouteDestination}
}

func (r RouteBinding) ip(ctx context.Context, args ...string) ([]byte, error) {
	if r.runIP != nil {
		return r.runIP(ctx, args...)
	}
	return nativeIP(ctx, r.ipPath, args...)
}

func (r RouteBinding) attachment(ctx context.Context, b *protocol.RouteBinding) (string, error) {
	if r.resolveAttachment == nil {
		return "", errors.New("native route attachment resolver not configured")
	}
	return r.resolveAttachment(ctx, b.Attachment())
}

type routeRow struct {
	// ip -j -d -N supplies numeric type, protocol and scope as strings.
	Type             string   `json:"type"`
	Dst              string   `json:"dst"`
	Dev              string   `json:"dev"`
	Protocol         string   `json:"protocol"`
	Scope            string   `json:"scope"`
	Source           string   `json:"prefsrc"`
	Metric           uint32   `json:"metric"`
	Flags            []string `json:"flags"`
	metricUnverified bool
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
// Advisory selection needs metric availability before comparing slot identity.
// Effect inspection retains its existing native decoder/admission semantics.
func (r RouteBinding) slot(ctx context.Context, b *protocol.RouteBinding, observeSelection bool) (*routeRow, bool, error) {
	rows, err := r.routeInventory(ctx, b)
	if err != nil {
		return nil, false, err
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
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			return nil, false, err
		}
		// iproute2 omits the default priority (zero). An explicit null
		// is not an observed zero and could occupy any requested slot.
		// Even a numeric match elsewhere cannot establish unique identity.
		if observeSelection && string(fields["metric"]) == "null" {
			row.metricUnverified = true
			return &row, false, nil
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
		exactShape = directRouteShape(fields, row.Flags, false)
	}
	return found, exactShape, nil
}

func (r RouteBinding) routeInventory(ctx context.Context, b *protocol.RouteBinding) ([]json.RawMessage, error) {
	out, err := r.ip(ctx, "-j", "-d", "-N", "-4", "route", "show", "table", "main", "exact", b.Destination+"/32")
	if err != nil {
		return nil, err
	}
	var rows []json.RawMessage
	if err = json.Unmarshal(out, &rows); err != nil || rows == nil {
		return nil, errors.New("invalid native route inventory")
	}
	return rows, nil
}

// Only the native direct route shape is qualified. FIB match additionally
// reports a table. Keep slot ownership and observation shape checks aligned.
func directRouteShape(fields map[string]json.RawMessage, flags []string, fibmatch bool) bool {
	for field := range fields {
		switch field {
		case "type", "dst", "dev", "protocol", "scope", "prefsrc", "metric", "flags":
		case "table":
			if !fibmatch {
				return false
			}
		default:
			return false
		}
	}
	for _, flag := range flags {
		if flag != "linkdown" {
			return false
		}
	}
	return true
}

// Inspect source and peer in one native address inventory. A local
// destination would take precedence over the qualified main-table peer
// route, even if the main-table entry itself were exact.
func (r RouteBinding) endpoints(ctx context.Context, b *protocol.RouteBinding) (sourceUsable, destinationLocal bool, err error) {
	out, err := r.ip(ctx, "-j", "-4", "address", "show")
	if err != nil {
		return false, false, err
	}
	_, usable, err := addressInventory(out, b.Source)
	if err != nil {
		return false, false, err
	}
	peer, _, err := addressInventory(out, b.Destination)
	return usable, peer.Present, err
}

func (r RouteBinding) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	o, _, err := r.inspectRoute(ctx, v, false)
	return o, err
}

// Keep the exact slot/ownership predicate shared with directional readback.
// A verified row is returned only after the existing inspection succeeds.
func (r RouteBinding) inspectRoute(ctx context.Context, v protocol.Resource, observeSelection bool) (Observation, *routeRow, error) {
	if v.Engine != "route" || v.Validate() != nil {
		return Observation{}, nil, errors.New("invalid native route binding")
	}
	b := v.Route
	row, shape, err := r.slot(ctx, b, observeSelection)
	if err != nil {
		return Observation{}, nil, err
	}
	if row == nil {
		return Observation{Exact: true, Detail: "exact host-route metric slot absent"}, nil, nil
	}
	if row.metricUnverified {
		return Observation{Detail: "native route inventory contains an unverified metric; exact slot identity unknown"}, nil, nil
	}
	// Foreign route metadata is rejected before touching the dependency.
	if !shape || row.Type != "1" || row.Protocol != "4" || row.Scope != "253" || row.Source != b.Source {
		return Observation{Present: true, Detail: "occupied route slot has different or unsupported attributes"}, nil, nil
	}
	dev, err := r.attachment(ctx, b)
	if err != nil {
		return Observation{}, nil, err
	}
	if row.Dev != dev {
		return Observation{Present: true, Detail: "route slot belongs to another interface"}, nil, nil
	}
	source, local, err := r.endpoints(ctx, b)
	if err != nil {
		return Observation{}, nil, err
	}
	if !source {
		return Observation{Present: true, Owned: true, Detail: "exact route identity; logical source address absent"}, nil, nil
	}
	if local {
		return Observation{Present: true, Owned: true, Detail: "exact route identity; peer destination also assigned locally"}, nil, nil
	}
	return Observation{Present: true, Exact: true, Owned: true, Detail: "exact native host route; active path and peer payload not measured"}, row, nil
}

func routeArgs(action, dev string, b *protocol.RouteBinding) []string {
	return []string{"-4", "route", action, b.Destination + "/32", "table", "main",
		"dev", dev, "src", b.Source, "proto", "static", "scope", "link",
		"metric", strconv.FormatUint(uint64(*b.Metric), 10)}
}

func (r RouteBinding) Ensure(ctx context.Context, v protocol.Resource) error {
	o, err := r.Inspect(ctx, v)
	if err != nil {
		return NoEffect(err)
	}
	if o.Present {
		// The journal handles an already owned exact route as a readback.
		// A route that appeared after admission must not be silently adopted.
		return NoEffect(ErrForeign)
	}
	var dev string
	if r.resolveDestination != nil {
		dev, err = r.resolveDestination(ctx, v.Route.Attachment(), v.Route.Destination)
	} else {
		dev, err = r.attachment(ctx, v.Route)
	}
	if err != nil {
		return NoEffect(err)
	}
	ok, local, err := r.endpoints(ctx, v.Route)
	if err != nil {
		return NoEffect(err)
	}
	if !ok {
		return NoEffect(errors.New("provision and verify the logical /32 source address before adding its route"))
	}
	if local {
		return NoEffect(errors.New("peer destination is assigned locally"))
	}
	// add is exclusive; a competing writer cannot be overwritten.
	_, err = r.ip(ctx, routeArgs("add", dev, v.Route)...)
	return err
}

func (r RouteBinding) Remove(ctx context.Context, v protocol.Resource) error {
	o, err := r.Inspect(ctx, v)
	if err != nil || !o.Present {
		return NoEffect(err)
	}
	if !o.Owned {
		return NoEffect(ErrForeign)
	}
	dev, err := r.attachment(ctx, v.Route)
	if err != nil {
		return NoEffect(err)
	}
	// Delete only this exact route, never a prefix-wide flush or replace.
	_, err = r.ip(ctx, routeArgs("del", dev, v.Route)...)
	return err
}

func (r RouteBinding) Claims(v protocol.Resource) []string {
	b := v.Route
	return []string{"route:main:ipv4:" + b.Destination + "/32:" + strconv.FormatUint(uint64(*b.Metric), 10)}
}
