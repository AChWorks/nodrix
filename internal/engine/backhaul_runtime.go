package engine

import (
	"context"

	"github.com/AChWorks/nodrix/internal/protocol"
)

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
	r.Complete, firstConflict = readOwnedListeners(raw, expected, pid)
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
