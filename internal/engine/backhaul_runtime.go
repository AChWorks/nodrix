package engine

import (
	"context"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type BackhaulListenerEvidence struct {
	Complete    bool                         `json:"complete"`
	Control     ListenerEvidence             `json:"control"`
	TunnelUDP   *ListenerEvidence            `json:"tunnel_udp,omitempty"`
	EntryTCP    ListenerEvidence             `json:"entry_tcp"`
	EntryUDP    ListenerEvidence             `json:"entry_udp"`
	Entries     []BackhaulMappedListener     `json:"entries,omitempty"`
	Diagnostics []BackhaulDiagnosticListener `json:"diagnostics,omitempty"`
}

// Each native mapping interval is compact evidence, not one record per
// port. Legacy single-entry evidence remains unchanged.
type BackhaulMappedListener struct {
	Claim    string           `json:"claim"`
	Listener ListenerEvidence `json:"listener"`
}

// Diagnostic listeners are independent observations. Missing Web/pprof
// must not relabel an otherwise active payload process as stopped.
type BackhaulDiagnosticListener struct {
	Kind     string           `json:"kind"`
	Claim    string           `json:"claim"`
	Listener ListenerEvidence `json:"listener"`
}

// BackhaulRuntimeReading does not expose config, credential, or raw command
// output. MainPID is a systemd observation; only verified ProcessState
// establishes the owned executable/config/user identity. Neither a running
// process nor verified listeners certify a peer session or payload path.
type BackhaulRuntimeReading struct {
	ServiceTraffic     *ServiceTraffic           `json:"service_traffic,omitempty"`
	Role               string                    `json:"role"`
	Transport          string                    `json:"transport,omitempty"`
	UnitActiveState    string                    `json:"unit_active_state,omitempty"`
	UnitFileState      string                    `json:"unit_file_state,omitempty"`
	ConfigurationState string                    `json:"configuration_state"`
	MainPID            *int                      `json:"main_pid,omitempty"`
	ProcessState       string                    `json:"process_state"`
	Listeners          *BackhaulListenerEvidence `json:"listeners,omitempty"`
	Peers              *BackhaulPeerReading      `json:"peers,omitempty"`
	Usage              *BackhaulUsageReading     `json:"usage,omitempty"`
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
		EntryTCP: ListenerEvidence{State: "not_applicable"},
		EntryUDP: ListenerEvidence{State: "not_applicable"},
	}
	if v.Backhaul.Role == protocol.BackhaulClient {
		r.Control.State = "not_applicable"
	}
	expected := map[string]*ListenerEvidence{}
	bindings := v.Backhaul.Bindings()
	// Preallocate so pointers into the evidence slice remain stable.
	if v.Backhaul.Native != nil {
		r.Entries = make([]BackhaulMappedListener, 0, len(bindings))
	}
	for _, bind := range bindings {
		claim := backhaulBindClaim(bind)
		var ev *ListenerEvidence
		switch bind.Kind {
		case protocol.BackhaulControlBind:
			ev = &r.Control
		case protocol.BackhaulTunnelUDPBind:
			r.TunnelUDP = &ListenerEvidence{}
			ev = r.TunnelUDP
		case protocol.BackhaulEntryTCPBind, protocol.BackhaulEntryUDPBind:
			if v.Backhaul.Native != nil {
				r.Entries = append(r.Entries, BackhaulMappedListener{Claim: claim})
				ev = &r.Entries[len(r.Entries)-1].Listener
			} else if bind.Network == "tcp" {
				ev = &r.EntryTCP
			} else {
				ev = &r.EntryUDP
			}
		}
		if ev != nil {
			ev.State = "absent"
			expected[claim] = ev
		}
	}
	var firstConflict string
	r.Complete, firstConflict = readOwnedListeners(raw, expected, pid)
	diagnostics := v.Backhaul.DiagnosticBindings()
	if len(diagnostics) > 0 {
		r.Diagnostics = make([]BackhaulDiagnosticListener, 0, len(diagnostics))
		diagExpected := map[string]*ListenerEvidence{}
		for _, bind := range diagnostics {
			claim := backhaulBindClaim(bind)
			r.Diagnostics = append(r.Diagnostics, BackhaulDiagnosticListener{Kind: bind.Kind, Claim: claim, Listener: ListenerEvidence{State: "absent"}})
			diagExpected[claim] = &r.Diagnostics[len(r.Diagnostics)-1].Listener
		}
		complete, _ := readOwnedListeners(raw, diagExpected, pid)
		r.Complete = r.Complete && complete
	}
	if v.Backhaul.Role == protocol.BackhaulClient {
		return r, true, "client process running; peer connection not measured"
	}
	if v.Backhaul.Native != nil {
		r.EntryTCP = aggregateBackhaulEntries(r.Entries, "tcp")
		r.EntryUDP = aggregateBackhaulEntries(r.Entries, "udp")
	}
	if firstConflict != "" {
		return r, false, firstConflict
	}
	if !r.Complete {
		// Keep activation tied to the positive owner match, without
		// asserting exclusive verification (or absence) from partial data.
		return r, r.Control.OwnedMatch, "listener inventory incomplete; peer handshake and service reachability not measured"
	}
	if !r.Control.OwnedMatch {
		return r, false, "control listener absent"
	}
	// Native UDP creates its UDP tunnel socket after TCP control
	// authentication, just as native entry sockets can wait for the peer.
	// Preserve the established start/readback contract; do not require
	// a remote peer for local service activation.
	if r.TunnelUDP != nil && !r.TunnelUDP.OwnedMatch {
		return r, true, "control listener verified; UDP tunnel listener absent, peer handshake and service reachability not measured"
	}
	for _, ev := range []*ListenerEvidence{&r.EntryTCP, &r.EntryUDP} {
		if ev.State == "partial" {
			return r, true, "control listener verified; entry listener coverage partial, peer handshake and service reachability not measured"
		}
		if ev.State != "not_applicable" && !ev.OwnedMatch {
			return r, true, "control listener verified; required entry listener absent, peer handshake and service reachability not measured"
		}
	}
	if r.EntryTCP.State == "not_applicable" && r.EntryUDP.State == "not_applicable" {
		verified := "control listener verified"
		if r.TunnelUDP != nil {
			verified = "control and UDP tunnel listeners verified"
		}
		return r, true, verified + "; no entry mappings configured, peer handshake and service reachability not measured"
	}
	return r, true, "control and entry listeners verified; peer payload and address-family reachability not measured"
}

func aggregateBackhaulEntries(entries []BackhaulMappedListener, network string) ListenerEvidence {
	out := ListenerEvidence{State: "not_applicable"}
	rank := func(state string) int {
		switch state {
		case "conflict":
			return 4
		case "absent", "partial":
			return 3
		case "unknown":
			return 2
		case "verified":
			return 1
		}
		return 0
	}
	for _, entry := range entries {
		b, ok := ParseBindInterval(entry.Claim)
		if !ok || b.Network != network {
			continue
		}
		ev := entry.Listener
		if out.State == "not_applicable" {
			out = ListenerEvidence{State: "verified", OwnedMatch: true}
		}
		out.OwnedMatch = out.OwnedMatch && ev.OwnedMatch
		if rank(ev.State) > rank(out.State) {
			out.State, out.Reason = ev.State, ev.Reason
		}
	}
	return out
}
