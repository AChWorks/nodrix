package engine

import (
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// ListenerEvidence describes the native local socket inventory only.
// OwnedMatch preserves positive evidence even when another overlapping
// socket or malformed inventory prevents an exclusive match.
type ListenerEvidence struct {
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	OwnedMatch bool   `json:"owned_match"`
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

func BindClaimsOverlap(a, b string) bool {
	an, x, aok := ParseBindClaim(a)
	bn, y, bok := ParseBindClaim(b)
	return aok && bok && an == bn && protocol.BindEndpointsOverlap(x, y)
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
		if k == "" {
			complete = false
			continue
		}
		for want, ev := range expected {
			if !BindClaimsOverlap(want, k) {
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
			case want != k || scoped:
				reason, detail = "bind_scope_mismatch", "listener bind scope differs from configured endpoint"
			default:
				ev.OwnedMatch = true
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
	for _, ev := range expected {
		if ev.State == "conflict" || ev.Reason != "" {
			continue
		}
		if !complete {
			ev.State, ev.Reason = "unknown", "listener_inventory_incomplete"
		} else if ev.OwnedMatch {
			ev.State = "verified"
		}
	}
	return complete, firstConflict
}
