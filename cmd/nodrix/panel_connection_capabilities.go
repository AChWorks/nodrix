package main

import (
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// These are profile matches, not a readiness or admission decision. In
// particular an absent profile is not proof that an engine cannot be used.
func qualifiedConnectionDiscovery(r *controller.NodeDiscovery, node string) bool {
	return r != nil && r.Node == node && r.Selection.State == "unique_retained" &&
		r.Selection.NodeEnrolled && !r.Selection.NodeRevoked &&
		r.Source != nil && r.Source.State == "recent" &&
		r.Receipt != nil && r.Receipt.State == "recent" &&
		r.Report != nil && r.Report.State == "complete"
}

func connectionHasProfile(r *controller.NodeDiscovery, adapter, mode, role string) bool {
	for _, a := range r.Report.Adapters {
		if a.Adapter != adapter {
			continue
		}
		for _, p := range a.Profiles {
			if p.Mode == mode && p.Role == role {
				return true
			}
		}
	}
	return false
}

// A and B in the forwarding labels identify the reported server role, so
// the labels remain accurate if the editable server-side control changes.
func qualifyConnectionChoices(d *panelConnectionDraft) {
	d.ModeEvidence, d.TransferEvidence = nil, nil
	if len(d.Capabilities) != 2 {
		return
	}
	a, b := d.Capabilities[0].Discovery, d.Capabilities[1].Discovery
	if !qualifiedConnectionDiscovery(a, d.Values.Get("node_a")) ||
		!qualifiedConnectionDiscovery(b, d.Values.Get("node_b")) {
		return
	}
	d.ModeEvidence = make(map[string]string)
	var matchingModes []string
	for _, mode := range connectionSTLModes() {
		state := "not_reported"
		if connectionHasProfile(a, "stl", mode, "peer") && connectionHasProfile(b, "stl", mode, "peer") {
			state = "reported"
			matchingModes = append(matchingModes, mode)
		}
		d.ModeEvidence[mode] = state
	}
	d.TransferEvidence = make(map[string]string)
	transfers := append([]string{"frp"}, protocol.NativeBackhaulTransports()...)
	for _, transfer := range transfers {
		adapter, mode, key := "backhaul", transfer, "backhaul:"+transfer
		if transfer == "frp" {
			adapter, key = "frp", "frp"
			client := protocol.FRPClient{Options: protocol.FRPClientOptions{Protocol: d.Values.Get("frp_client_protocol")}}
			mode = client.EffectiveProtocol()
		}
		serverMode := mode
		if adapter == "frp" && mode == "wss" {
			serverMode = "websocket"
		} // TLS terminates before frps.
		serverA := connectionHasProfile(a, adapter, serverMode, "server") && connectionHasProfile(b, adapter, mode, "client")
		serverB := connectionHasProfile(b, adapter, serverMode, "server") && connectionHasProfile(a, adapter, mode, "client")
		state := "not_reported"
		switch {
		case serverA && serverB:
			state = "reported"
		case serverA:
			state = "server_a"
		case serverB:
			state = "server_b"
		}
		d.TransferEvidence[key] = state
	}
	// An optional transfer must never be added implicitly. Only an entirely
	// unspecified new-link mode may receive a unique reported-profile default.
	if d.ModeUnspecified && d.Values.Get("connectivity") == "new" && len(matchingModes) == 1 {
		d.Values.Set("mode", matchingModes[0])
		d.Values.Set("configured_mode", matchingModes[0])
	}
	d.ModeUnspecified = false
}
