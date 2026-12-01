package engine

import (
	"context"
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

type BackhaulListenerEvidence struct {
	Complete bool             `json:"complete"`
	Control  ListenerEvidence `json:"control"`
	EntryTCP ListenerEvidence `json:"entry_tcp"`
	EntryUDP ListenerEvidence `json:"entry_udp"`
}

// BackhaulRuntimeReading does not expose config, credential, or raw command
// output. MainPID is a systemd observation; only verified ProcessState
// establishes the owned executable/config/user identity. Neither a running
// process nor verified listeners certify a peer session or payload path.
type BackhaulRuntimeReading struct {
	Role               string                    `json:"role"`
	UnitActiveState    string                    `json:"unit_active_state,omitempty"`
	UnitFileState      string                    `json:"unit_file_state,omitempty"`
	ConfigurationState string                    `json:"configuration_state"`
	MainPID            *int                      `json:"main_pid,omitempty"`
	ProcessState       string                    `json:"process_state"`
	Listeners          *BackhaulListenerEvidence `json:"listeners,omitempty"`
	Peers              *BackhaulPeerReading      `json:"peers,omitempty"`
	Reason             string                    `json:"reason,omitempty"`
}

// BackhaulRuntimeObserver is a capability of the actual adapter, not an
// assumption about any installed service or another engine.
type BackhaulRuntimeObserver interface {
	ObserveBackhaulRuntime(context.Context, protocol.Resource) (BackhaulRuntimeReading, error)
}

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

// readBackhaulListeners is the sole native listener parser. The legacy
// boolean/detail deliberately preserve effect semantics: a verified control
// listener with missing entry listeners can be a successfully started server.
// Runtime evidence separately identifies each required listener and does not
// interpret missing entries as a peer-handshake or service failure cause.
func readBackhaulListeners(raw string, v protocol.Resource, pid int) (BackhaulListenerEvidence, bool, string) {
	r := BackhaulListenerEvidence{
		Complete: true,
		Control:  ListenerEvidence{State: "absent"},
		EntryTCP: ListenerEvidence{State: "absent"},
		EntryUDP: ListenerEvidence{State: "not_applicable"},
	}
	control := bindClaim("tcp", v.Backhaul.Tunnel)
	expected := map[string]*ListenerEvidence{control: &r.Control, bindClaim("tcp", v.Backhaul.Entry): &r.EntryTCP}
	if v.Backhaul.UDP {
		r.EntryUDP.State = "absent"
		expected[bindClaim("udp", v.Backhaul.Entry)] = &r.EntryUDP
	}
	var firstConflict string
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 6 || (f[0] != "tcp" && f[0] != "udp") {
			r.Complete = false
			continue
		}
		k, scoped := observedBind(f[0], f[4])
		if k == "" {
			r.Complete = false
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
		if !r.Complete {
			ev.State, ev.Reason = "unknown", "listener_inventory_incomplete"
		} else if ev.OwnedMatch {
			ev.State = "verified"
		}
	}
	if firstConflict != "" {
		return r, false, firstConflict
	}
	if !r.Control.OwnedMatch {
		return r, false, "control listener absent"
	}
	if !r.EntryTCP.OwnedMatch || v.Backhaul.UDP && !r.EntryUDP.OwnedMatch {
		return r, true, "control listener verified; required entry listener absent, peer handshake and service reachability not measured"
	}
	return r, true, "control and entry listeners verified; peer payload and address-family reachability not measured"
}
