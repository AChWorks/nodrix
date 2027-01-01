package engine

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// probeExclusiveBind checks an intended manager-owned exclusive bind
// against current host conflicts before configuration publication. It is
// not provider validation, an allocation or proof of future exclusivity.
// A listening-only inventory misses bound-but-not-listening TCP sockets;
// matching native SO_REUSEPORT would allow unrelated workloads to share
// traffic. Keep the journal claim and post-effect ownership check distinct.
func probeExclusiveBind(ctx context.Context, network, endpoint string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var cfg net.ListenConfig
	switch network {
	case "tcp":
		s, err := cfg.Listen(ctx, network, endpoint)
		if err != nil {
			return err
		}
		return s.Close()
	case "udp":
		s, err := cfg.ListenPacket(ctx, network, endpoint)
		if err != nil {
			return err
		}
		return s.Close()
	default:
		return fmt.Errorf("invalid local bind protocol %q", network)
	}
}

// ListenerEvidence describes the native local socket inventory only.
// OwnedMatch preserves positive evidence even when another overlapping
// socket or malformed inventory prevents an exclusive match.
type ListenerEvidence struct {
	State         string `json:"state"`
	Reason        string `json:"reason,omitempty"`
	OwnedMatch    bool   `json:"owned_match"`
	ExpectedPorts uint32 `json:"expected_ports,omitempty"`
	ObservedPorts uint32 `json:"observed_ports,omitempty"`
}

// Canonical bind claims preserve existing specific-IP keys and unify all
// unspecified bind spellings. A wildcard reserves the whole protocol/port,
// because native Backhaul can use a dual-stack listener.
func bindClaim(network, endpoint string) string {
	a, err := protocol.ParseBindEndpoint(endpoint)
	if err != nil {
		return "" // only used after Resource.Validate
	}
	return network + ":" + a.String()
}

// ParseBindClaim identifies only the canonical TCP/UDP claim family,
// keeping database lookup policy in the journal rather than the adapter.
func ParseBindClaim(claim string) (network string, endpoint netip.AddrPort, ok bool) {
	network, raw, ok := strings.Cut(claim, ":")
	if !ok || network != "tcp" && network != "udp" {
		return "", netip.AddrPort{}, false
	}
	endpoint, err := protocol.ParseBindEndpoint(raw)
	return network, endpoint, err == nil
}

// Range reservations are compact claims in the existing journal, not one
// row per port. The legacy point key remains byte-for-byte unchanged.
func bindRangeClaim(network, endpoint string, end uint16) string {
	point := bindClaim(network, endpoint)
	_, a, ok := ParseBindClaim(point)
	if !ok || end < a.Port() {
		return ""
	}
	if end == a.Port() {
		return point
	}
	return network + "-range:" + a.String() + "-" + strconv.Itoa(int(end))
}

type BindInterval struct {
	Network    string
	Address    netip.Addr
	Start, End uint16
}

func ParseBindInterval(claim string) (BindInterval, bool) {
	if n, a, ok := ParseBindClaim(claim); ok {
		return BindInterval{n, a.Addr(), a.Port(), a.Port()}, true
	}
	n, tail, ok := strings.Cut(claim, ":")
	if !ok || (n != "tcp-range" && n != "udp-range") {
		return BindInterval{}, false
	}
	network := strings.TrimSuffix(n, "-range")
	i := strings.LastIndexByte(tail, '-')
	if i < 0 {
		return BindInterval{}, false
	}
	endpoint, err := protocol.ParseBindEndpoint(tail[:i])
	end, e := strconv.ParseUint(tail[i+1:], 10, 16)
	if err != nil || e != nil || uint16(end) <= endpoint.Port() {
		return BindInterval{}, false
	}
	return BindInterval{network, endpoint.Addr(), endpoint.Port(), uint16(end)}, true
}

func BindClaimsOverlap(a, b string) bool {
	x, ok := ParseBindInterval(a)
	y, valid := ParseBindInterval(b)
	return ok && valid && x.Network == y.Network && x.Start <= y.End && y.Start <= x.End &&
		(x.Address.IsUnspecified() || y.Address.IsUnspecified() || x.Address == y.Address)
}

// ss represents an IPv6 dual-stack wildcard as *:port. Strip a kernel
// interface qualifier for conservative overlap detection of foreign binds;
// the typed adapter does not itself request interface-scoped sockets.
func observedBind(network, endpoint string) (claim string, scoped bool) {
	// iproute2 prints interface scope outside brackets for IPv6, e.g.
	// [::]%eth0:9000, unlike net.SplitHostPort's [::%eth0]:9000 syntax.
	if i := strings.Index(endpoint, "]%"); i >= 0 {
		if j := strings.LastIndexByte(endpoint, ':'); j > i+2 {
			endpoint, scoped = endpoint[:i+1]+endpoint[j:], true
		}
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", false
	}
	if h, _, ok := strings.Cut(host, "%"); ok {
		host, scoped = h, true
	}
	if host == "*" {
		host = "::"
	}
	return bindClaim(network, net.JoinHostPort(host, port)), scoped
}

var listenerPID = regexp.MustCompile(`pid=([0-9]+),`)

func listenerOwner(line string, pid int) string {
	matches := listenerPID.FindAllStringSubmatch(line, -1)
	if len(matches) == 0 {
		return "owner_unverified"
	}
	for _, m := range matches {
		if m[1] != strconv.Itoa(pid) {
			return "foreign_or_shared_owner"
		}
	}
	return "verified"
}

// readOwnedListeners projects expected canonical bind claims from one native
// ss inventory. Callers decide what an absent entry means for their own
// lifecycle; a local listener is not a remote authentication/payload proof.
func readOwnedListeners(raw string, expected map[string]*ListenerEvidence, pid int) (complete bool, firstConflict string) {
	complete = true
	type expectation struct {
		interval  BindInterval
		prefixEnd uint16
		ev        *ListenerEvidence
		seen      map[uint16]struct{}
	}
	groups := map[string][]*expectation{}
	for claim, ev := range expected {
		b, ok := ParseBindInterval(claim)
		if !ok {
			complete = false
			continue
		}
		x := &expectation{interval: b, ev: ev}
		if b.Start != b.End {
			x.seen = map[uint16]struct{}{}
			ev.ExpectedPorts = uint32(b.End) - uint32(b.Start) + 1
		}
		groups[b.Network] = append(groups[b.Network], x)
	}
	// Ranges on different addresses may nest. The furthest inclusive
	// end through each position lets a point lookup skip only a prefix
	// guaranteed not to overlap, without expanding ports or reordering ss.
	for _, group := range groups {
		slices.SortFunc(group, func(a, b *expectation) int { return cmp.Compare(a.interval.Start, b.interval.Start) })
		var end uint16
		for _, x := range group {
			end = max(end, x.interval.End)
			x.prefixEnd = end
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 6 || (f[0] != "tcp" && f[0] != "udp") {
			complete = false
			continue
		}
		k, scoped := observedBind(f[0], f[4])
		b, ok := ParseBindInterval(k)
		if !ok {
			complete = false
			continue
		}
		group := groups[b.Network]
		first := sort.Search(len(group), func(i int) bool { return group[i].prefixEnd >= b.Start })
		for _, x := range group[first:] {
			if x.interval.Start > b.Start {
				break
			}
			want, ev := x.interval, x.ev
			if b.Start > want.End ||
				!(want.Address.IsUnspecified() || b.Address.IsUnspecified() || want.Address == b.Address) {
				continue
			}
			var reason, detail string
			state := "conflict"
			switch owner := listenerOwner(line, pid); {
			case owner != "verified":
				reason = owner
				if owner == "owner_unverified" {
					state = "unknown"
				}
				detail = "required endpoint overlaps a foreign or unverified listener"
			case want.Address != b.Address || scoped:
				reason, detail = "bind_scope_mismatch", "listener bind scope differs from configured endpoint"
			default:
				if x.seen == nil {
					ev.OwnedMatch = true
				} else {
					x.seen[b.Start] = struct{}{}
				}
				continue
			}
			if ev.State != "conflict" && (state == "conflict" || ev.Reason == "") {
				ev.State, ev.Reason = state, reason
			}
			if firstConflict == "" {
				firstConflict = detail
			}
		}
	}
	for _, group := range groups {
		for _, x := range group {
			ev := x.ev
			if x.seen != nil {
				ev.ObservedPorts = uint32(len(x.seen))
				ev.OwnedMatch = ev.ObservedPorts == ev.ExpectedPorts
			}
			if ev.State == "conflict" || ev.Reason != "" {
				continue
			}
			if !complete {
				ev.State, ev.Reason = "unknown", "listener_inventory_incomplete"
			} else if ev.OwnedMatch {
				ev.State = "verified"
			} else if ev.ObservedPorts > 0 {
				ev.State, ev.Reason = "partial", "range_ports_missing"
			}
		}
	}
	return complete, firstConflict
}
