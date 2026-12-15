package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
)

// ConnectionNetwork is a scoped, read-only observation of the Agent's
// network namespace. Each component is independent; a partial or missing
// observation is not an empty inventory. No peer reachability, socket
// ownership, or reservation is asserted.
type ConnectionNetwork struct {
	AddressState string              `json:"address_state"`
	Addresses    []ConnectionAddress `json:"addresses"`
	RouteState   string              `json:"route_state"`
	Routes       []string            `json:"routes"`
	BindState    string              `json:"bind_state"`
	Binds        []string            `json:"binds"`
}

type ConnectionAddress struct {
	Interface string `json:"interface"`
	Prefix    string `json:"prefix"`
	Candidate bool   `json:"candidate"`
}

func (v ConnectionNetwork) Valid() bool {
	state := func(s string) bool { return s == "observed" || s == "partial" || s == "unknown" }
	if !state(v.AddressState) || !state(v.RouteState) || !state(v.BindState) ||
		v.Addresses == nil || v.Routes == nil || v.Binds == nil {
		return false
	}
	if v.AddressState == "unknown" && len(v.Addresses) != 0 || v.RouteState == "unknown" && len(v.Routes) != 0 || v.BindState == "unknown" && len(v.Binds) != 0 {
		return false
	}
	for _, item := range v.Addresses {
		p, err := netip.ParsePrefix(item.Prefix)
		if err != nil || item.Interface == "" || strings.ContainsRune(item.Interface, 0) || p.Addr().Is4In6() ||
			item.Candidate && (!p.Addr().IsGlobalUnicast() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast()) {
			return false
		}
	}
	for _, raw := range v.Routes {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
			return false
		}
	}
	for _, c := range v.Binds {
		if _, _, ok := ParseBindClaim(c); !ok {
			return false
		}
	}
	return true
}

func (v ConnectionNetwork) Clone() *ConnectionNetwork {
	v.Addresses = slices.Clone(v.Addresses)
	v.Routes = slices.Clone(v.Routes)
	v.Binds = slices.Clone(v.Binds)
	return &v
}

// Reuse the configured native clients. Management-only nodes may still
// have ordinary iproute2 clients on PATH; a missing client is unknown.
func (r Registry) ObserveConnectionNetwork(ctx context.Context) ConnectionNetwork {
	ip, ss := "ip", "ss"
	if a, ok := r["address"].(LogicalAddress); ok && a.IP != "" {
		ip = a.IP
	}
	if a, ok := r["route"].(RouteBinding); ok && a.ipPath != "" {
		ip = a.ipPath
	}
	if a, ok := r["stl"].(STL); ok && a.IP != "" {
		ip = a.IP
	}
	if b, ok := r["backhaul"].(Backhaul); ok && b.SS != "" {
		ss = b.SS
	}
	if f, ok := r["frp"].(FRP); ok {
		if f.Server != nil && f.Server.SS != "" {
			ss = f.Server.SS
		} else if f.Client != nil && f.Client.SS != "" {
			ss = f.Client.SS
		}
	}
	out := ConnectionNetwork{AddressState: "unknown", RouteState: "unknown", BindState: "unknown",
		Addresses: []ConnectionAddress{}, Routes: []string{}, Binds: []string{}}
	if raw, err := nativeIP(ctx, ip, "-j", "address", "show"); err == nil {
		out.Addresses, out.AddressState = connectionAddresses(raw)
	}
	if raw, err := nativeIP(ctx, ip, "-j", "-4", "route", "show", "table", "all"); err == nil {
		out.Routes, out.RouteState = connectionRoutes(raw)
	}
	// Only local listening endpoints; deliberately exclude remote peer,
	// process names, PIDs and credentials. Bound-inactive TCP sockets can
	// be missing; normal native bind preflight remains authoritative.
	if raw, err := exec.CommandContext(ctx, ss, "-H", "-lntu").Output(); err == nil {
		out.Binds, out.BindState = connectionListeners(string(raw))
	}
	return out
}

func connectionAddresses(raw []byte) ([]ConnectionAddress, string) {
	out := []ConnectionAddress{}
	rows, err := decodeAddressInventory(raw)
	if err != nil {
		return out, "unknown"
	}
	state := "observed"
	for _, row := range rows {
		if row.Addresses == nil {
			state = "partial"
		}
		for _, v := range row.Addresses {
			if v.Family != "inet" && v.Family != "inet6" {
				continue
			}
			p, err := netip.ParsePrefix(v.Local + "/" + strconv.Itoa(v.Prefix))
			if err != nil || p.Addr().Is4In6() || (v.Family == "inet") != p.Addr().Is4() {
				state = "partial"
				continue
			}
			a := p.Addr()
			candidate := slices.Contains(row.Flags, "UP") && !slices.Contains(row.Flags, "LOOPBACK") && v.Scope == "global" && !v.Tentative && !v.Dadfailed && !v.Deprecated &&
				a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() && !a.IsLoopback()
			out = append(out, ConnectionAddress{row.Name, p.String(), candidate})
		}
	}
	slices.SortFunc(out, func(a, b ConnectionAddress) int {
		if n := strings.Compare(a.Interface, b.Interface); n != 0 {
			return n
		}
		return strings.Compare(a.Prefix, b.Prefix)
	})
	out = slices.Compact(out)
	return out, state
}

func connectionRoutes(raw []byte) ([]string, string) {
	out := []string{}
	var rows []routeRow
	if json.Unmarshal(raw, &rows) != nil || rows == nil {
		return out, "unknown"
	}
	state := "observed"
	for _, row := range rows {
		// The default route is a fallback, not a locally occupied subnet.
		if row.Dst == "default" || row.Dst == "0.0.0.0/0" {
			continue
		}
		p, err := netip.ParsePrefix(row.Dst)
		if err != nil {
			if a, e := netip.ParseAddr(row.Dst); e == nil && a.Is4() {
				p = netip.PrefixFrom(a, 32)
				err = nil
			}
		}
		if err != nil || !p.Addr().Is4() {
			state = "partial"
			continue
		}
		out = append(out, p.Masked().String())
	}
	slices.Sort(out)
	return slices.Compact(out), state
}

func connectionListeners(raw string) ([]string, string) {
	out := []string{}
	state := "observed"
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 6 || f[0] != "tcp" && f[0] != "udp" {
			state = "partial"
			continue
		}
		c, _ := observedBind(f[0], f[4])
		if c == "" {
			state = "partial"
			continue
		}
		out = append(out, c)
	}
	slices.Sort(out)
	return slices.Compact(out), state
}
