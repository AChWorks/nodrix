package main

import (
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// These markers belong to the editable presentation draft only. They
// are never a reservation, reviewed effect, authorization or persisted
// Connection property. Comparing a suggestion with the actual submitted
// field preserves an explicit override, including "0".
var connectionSuggestionFields = []string{
	"underlay_a", "underlay_b", "prefix_a", "prefix_b", "udp_port_a", "udp_port_b",
	"carrier_port", "carrier_forward_udp_port", "control_port",
}
var connectionSelectionFields = []string{"node_a", "node_b", "connectivity", "mode", "transfer"}

// Row actions are presentation-only POSTs. Keep positional columns together,
// including empty values, and never interpret an invalid action as a review.
func editConnectionRows(v url.Values, action string) error {
	parts := strings.Split(action, ":")
	if len(parts) < 2 {
		return connectionFormError("Invalid row action.")
	}
	var fields []string
	switch parts[0] {
	case "mapping":
		if !strings.HasPrefix(v.Get("transfer"), "backhaul:") {
			return connectionFormError("Invalid row action.")
		}
		fields = backhaulMappingFields
	case "proxy":
		if v.Get("transfer") != "frp" {
			return connectionFormError("Invalid row action.")
		}
		fields = frpProxyColumns(v, connectionProxyBase)
	case "range":
		if v.Get("transfer") != "frp" {
			return connectionFormError("Invalid row action.")
		}
		fields = frpPortFields
	default:
		return connectionFormError("Invalid row action.")
	}
	rows, complete := nativeFormRows(v, fields)
	if !complete {
		return connectionFormError("Incomplete row.")
	}
	switch {
	case len(parts) == 2 && parts[1] == "add":
		row := map[string]string{}
		if parts[0] == "proxy" {
			row["proxy_protocol"] = "tcp"
		}
		rows = append(rows, row)
	case len(parts) == 3 && parts[1] == "remove":
		i, err := strconv.Atoi(parts[2])
		if err != nil || i < 0 || i >= len(rows) {
			return connectionFormError("Invalid row action.")
		}
		rows = slices.Delete(rows, i, i+1)
	default:
		return connectionFormError("Invalid row action.")
	}
	for _, field := range fields {
		v.Del(field)
		for _, row := range rows {
			v.Add(field, row[field])
		}
	}
	return nil
}

// Existing connectivity has no automatically derived host. Keep the
// shared Web and TUI prompts truthful without constraining manual overrides.
func connectionFieldLabelKey(v url.Values, key string) string {
	if key == "server_host" && v.Get("connectivity") == "existing" {
		return "server_host_existing"
	}
	return key
}

func connectionEndpointHelpKey(v url.Values) string {
	if v.Get("connectivity") == "existing" {
		return "connection_endpoint_help_existing"
	}
	return "connection_endpoint_help"
}

func connectionSuggestionField(key string) bool {
	return slices.Contains(connectionSuggestionFields, key)
}
func connectionOrigin(v url.Values, key string) string {
	if v.Get(key) == "" {
		return "empty"
	}
	if v.Get("suggested_"+key) == v.Get(key) {
		return "automatic"
	}
	return "custom"
}

// Only invalidate generated values whose selection context has changed.
// A selected manual override is retained for the ordinary typed review,
// even if the operator must now correct it. Mode-specific controls that
// no longer apply are omitted by the new form; no hidden engine effects
// are carried into a different connectivity or transfer selection.
func transitionConnectionDraft(v url.Values) bool {
	changed := func(k string) bool { return v.Has("configured_"+k) && v.Get("configured_"+k) != v.Get(k) }
	a, b := changed("node_a"), changed("node_b")
	path := changed("connectivity")
	mode := changed("mode") && (v.Get("connectivity") == "new" || v.Get("configured_connectivity") == "new")
	transfer := changed("transfer")
	any := a || b || path || mode || transfer
	for _, k := range connectionSuggestionFields {
		marker := "suggested_" + k
		if connectionOrigin(v, k) != "automatic" {
			v.Del(marker)
			continue
		}
		reset := false
		switch k {
		case "underlay_a":
			reset = a || path || mode
		case "underlay_b":
			reset = b || path || mode
		case "prefix_a", "prefix_b":
			reset = a || b || path || mode
		case "udp_port_a", "udp_port_b", "carrier_port", "carrier_forward_udp_port":
			reset = a || b || path || mode
		case "control_port":
			reset = a || b || path || mode || transfer
		}
		if reset {
			v.Del(k)
			v.Del(marker)
		}
	}
	if (a || b || path) && len(v["reuse"]) != 0 {
		v["reuse"] = slices.DeleteFunc(slices.Clone(v["reuse"]), func(raw string) bool {
			selection, err := parseServiceAttach(raw)
			return v.Get("connectivity") != "existing" || err != nil || selection == nil ||
				selection.Node != v.Get("node_a") && selection.Node != v.Get("node_b")
		})
	}
	for _, k := range connectionSelectionFields {
		v.Set("configured_"+k, v.Get(k))
	}
	return any
}

func applyPanelConnectionSuggestions(v url.Values, proposals map[string]string) {
	for _, key := range connectionSuggestionFields {
		if value := proposals[key]; value != "" && v.Get(key) == "" {
			v.Set(key, value)
			v.Set("suggested_"+key, value)
		}
	}
}

// Both the compiler and the read-only composition view use the same
// resolution. A blank host selects automatic derivation; independently
// selected bind/dial overrides always win. The preview still validates
// the exact native types; this function is not network qualification.
type connectionTransferSelection struct {
	ServerSide, ClientSide, ServerNode, ClientNode string
	Host, Bind, Dial                               string
	ValidSide                                      bool
}

func connectionTransferEndpoints(v url.Values) connectionTransferSelection {
	e := connectionTransferSelection{ServerSide: "a", ClientSide: "b", ValidSide: true}
	switch v.Get("server_side") {
	case "", "a":
	case "b":
		e.ServerSide, e.ClientSide = "b", "a"
	default:
		e.ValidSide = false
		return e
	}
	e.ServerNode, e.ClientNode = v.Get("node_"+e.ServerSide), v.Get("node_"+e.ClientSide)
	e.Host = v.Get("server_host")
	if e.Host == "" {
		switch v.Get("connectivity") {
		case "new":
			e.Host = pairPrefixAddress(v.Get("prefix_" + e.ServerSide))
		case "direct":
			e.Host = v.Get("underlay_" + e.ServerSide)
		}
	}
	e.Bind, e.Dial = v.Get("control_bind"), v.Get("control_dial")
	if e.Host != "" {
		port := v.Get("control_port")
		if e.Bind == "" && port != "" {
			e.Bind = net.JoinHostPort(e.Host, port)
		}
		if v.Get("transfer") == "frp" {
			if udp := frpPairUDPPort(v, e.Bind); udp != "" {
				port = udp
			}
		}
		if e.Dial == "" && port != "" {
			e.Dial = net.JoinHostPort(e.Host, port)
		}
	}
	return e
}

// FRP keeps the TCP listener for all transports. On paired creation
// the selected UDP listener defaults to the actual TCP bind port.
func frpPairUDPPort(v url.Values, bind string) string {
	transport := v.Get("frp_client_protocol")
	if transport != "kcp" && transport != "quic" {
		return ""
	}
	if port := v.Get("frp_server_" + transport + "_bind_port"); port != "" {
		return port
	}
	_, port, _ := net.SplitHostPort(bind)
	return port
}

func connectionHasTransfer(v url.Values) bool {
	return strings.TrimSpace(v.Get("transfer")) != "" && v.Get("transfer") != "none"
}
