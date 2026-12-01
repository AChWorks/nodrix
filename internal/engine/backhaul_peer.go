package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

const BackhaulPeerSocketSource = "linux_ss_established_tcp"

// PeerSocket describes only an owned established TCP socket observed in
// the configured control endpoint scope. No engine handshake, payload,
// session continuity or simultaneous remote observation is implied.
type PeerSocket struct {
	Local  netip.AddrPort `json:"local"`
	Remote netip.AddrPort `json:"remote"`
}

type BackhaulPeerReading struct {
	Source   string       `json:"source"`
	Complete bool         `json:"complete"`
	Reason   string       `json:"reason,omitempty"`
	Sockets  []PeerSocket `json:"sockets"`
}

// Optional additive evidence must not turn a newer/unknown representation
// into an ingestion failure for otherwise usable local runtime evidence.
func (r *BackhaulPeerReading) UnmarshalJSON(raw []byte) error {
	type wire BackhaulPeerReading
	var v wire
	if err := json.Unmarshal(raw, &v); err != nil || v.Source != BackhaulPeerSocketSource || v.Sockets == nil {
		*r = BackhaulPeerReading{Reason: "peer_representation_unqualified"}
	} else {
		*r = BackhaulPeerReading(v)
	}
	return nil
}

func normalizedSocketEndpoint(v string) (netip.AddrPort, bool) {
	a, err := netip.ParseAddrPort(v)
	if err != nil || !a.IsValid() || a.Port() == 0 || a.Addr().Zone() != "" || a.Addr().IsUnspecified() || a.Addr().IsMulticast() {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()), true
}

// The reference adapter can bind a wildcard server; a numeric dial target
// is needed for exact matching. Hostnames remain valid managed intents;
// this passive reader does not resolve them or invent a peer identity.
func peerScope(v protocol.Resource) (netip.AddrPort, bool) {
	if v.Backhaul.Role == protocol.BackhaulServer {
		a, err := protocol.ParseBindEndpoint(v.Backhaul.Tunnel)
		return a, err == nil
	}
	return normalizedSocketEndpoint(v.Backhaul.Tunnel)
}

func readBackhaulPeers(raw string, v protocol.Resource, pid int) BackhaulPeerReading {
	out := BackhaulPeerReading{Source: BackhaulPeerSocketSource, Sockets: []PeerSocket{}}
	target, ok := peerScope(v)
	if !ok {
		out.Reason = "numeric_control_endpoint_unavailable"
		return out
	}
	out.Complete = true
	seen := map[PeerSocket]struct{}{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		// ss -H -ntp state established omits the TCP state column.
		if len(f) < 4 {
			out.Complete = false
			continue
		}
		local, lok := normalizedSocketEndpoint(f[2])
		remote, rok := normalizedSocketEndpoint(f[3])
		if !lok || !rok {
			out.Complete = false
			continue
		}
		end := remote
		if v.Backhaul.Role == protocol.BackhaulServer {
			end = local
		}
		if end.Port() != target.Port() || !target.Addr().IsUnspecified() && end.Addr() != target.Addr().Unmap() {
			continue
		}
		if listenerOwner(line, pid) != "verified" {
			// Unobservable/shared ownership cannot establish absence.
			out.Complete = false
			continue
		}
		s := PeerSocket{local, remote}
		if _, dup := seen[s]; !dup {
			out.Sockets = append(out.Sockets, s)
			seen[s] = struct{}{}
		}
	}
	if !out.Complete {
		out.Reason = "peer_socket_inventory_incomplete"
	}
	slices.SortFunc(out.Sockets, func(a, b PeerSocket) int {
		if n := a.Local.Compare(b.Local); n != 0 {
			return n
		}
		return a.Remote.Compare(b.Remote)
	})
	return out
}

// The kernel start time brackets the passive socket inventory against PID
// reuse. This is an observation boundary, not remote attestation.
func peerProcessStart(pid int) (string, error) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", err
	}
	// comm can contain spaces and parentheses; the remaining fields cannot.
	i := strings.LastIndexByte(string(raw), ')')
	if i < 0 {
		return "", nil
	}
	f := strings.Fields(string(raw[i+1:]))
	if len(f) <= 19 {
		return "", nil
	}
	if _, err = strconv.ParseUint(f[19], 10, 64); err != nil {
		return "", err
	}
	return f[19], nil
}

func (b Backhaul) observePeers(ctx context.Context, v protocol.Resource, pid int) BackhaulPeerReading {
	unknown := func(reason string) BackhaulPeerReading {
		return BackhaulPeerReading{Source: BackhaulPeerSocketSource, Reason: reason, Sockets: []PeerSocket{}}
	}
	target, ok := peerScope(v)
	if !ok {
		return unknown("numeric_control_endpoint_unavailable")
	}
	dir, unit := b.instance(v)
	start, err := peerProcessStart(pid)
	if err != nil || start == "" || b.pidOwns(pid, dir) != nil {
		return unknown("peer_process_identity_unverified")
	}
	side := "dport"
	if v.Backhaul.Role == protocol.BackhaulServer {
		side = "sport"
	}
	raw, err := exec.CommandContext(ctx, b.SS, "-H", "-ntp", "state", "established", side, "=", ":"+strconv.Itoa(int(target.Port()))).Output()
	if err != nil {
		return unknown("peer_socket_inventory_unavailable")
	}
	props, err := b.unit(ctx, unit, dir)
	end, endErr := peerProcessStart(pid)
	if err != nil || endErr != nil || start != end || props["MainPID"] != strconv.Itoa(pid) || b.pidOwns(pid, dir) != nil {
		return unknown("peer_process_identity_changed_or_unverified")
	}
	return readBackhaulPeers(string(raw), v, pid)
}
