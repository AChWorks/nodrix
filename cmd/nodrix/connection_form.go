package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A task-oriented input for the ordinary typed creation workflow. This
// is not an adapter or another engine validation/authority boundary.
func connectionFormError(detail string) error {
	return diagnostic.Known("connection.form", "validation", errors.New(detail))
}

func pairPrefixAddress(raw string) string {
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Addr().String()
	}
	return ""
}

func pairFormPort(raw string) (uint16, error) {
	if raw == "" {
		return 0, nil
	}
	p, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0, connectionFormError("Invalid selected port.")
	}
	return uint16(p), nil
}

func connectionFormDraft(v url.Values) (controller.PairCreationDraft, error) {
	d := controller.PairCreationDraft{WorkflowID: v.Get("workflow_id"), Pair: controller.CreationPair{NodeA: v.Get("node_a"), NodeB: v.Get("node_b")}}
	if !protocol.ValidID(d.WorkflowID) || !protocol.ValidID(d.Pair.NodeA) || !protocol.ValidID(d.Pair.NodeB) || d.Pair.NodeA == d.Pair.NodeB {
		return d, connectionFormError("Select two distinct nodes.")
	}
	switch v.Get("connectivity") {
	case "direct":
	case "existing":
		for _, raw := range v["reuse"] {
			s, err := parseServiceAttach(raw)
			if err != nil || s == nil {
				return d, connectionFormError("Select exact existing resources.")
			}
			if s.Node != d.Pair.NodeA && s.Node != d.Pair.NodeB {
				return d, connectionFormError("Select existing resources belonging to the selected nodes.")
			}
			d.Reuse = append(d.Reuse, *s)
		}
		if len(d.Reuse) == 0 {
			return d, connectionFormError("Select existing resources, or use direct connectivity.")
		}
	case "new":
		mode := v.Get("mode")
		id := v.Get("link_id")
		if id == "" {
			id = "lnk_" + protocol.Digest([]byte(d.WorkflowID + "\x00connectivity"))[:32]
		}
		if connectionQuickMode(mode) {
			pairing, err := connectionQuickPairing(v, d.Pair, id, mode)
			if err != nil {
				return d, err
			}
			d.QuickPairings = append(d.QuickPairings, pairing)
			break
		}
		if !slices.Contains(protocol.STLPlainModes(), mode) {
			return d, connectionFormError("Select an implemented STL mode.")
		}
		// Both sides use the same selected identity; all native validation
		// and local resource effects remain the provider's responsibility.
		for _, side := range []struct{ node, local, peer string }{{d.Pair.NodeA, "a", "b"}, {d.Pair.NodeB, "b", "a"}} {
			l := &protocol.Link{Backend: mode, UnderlayLocal: v.Get("underlay_" + side.local), UnderlayPeer: v.Get("underlay_" + side.peer), Local: v.Get("prefix_" + side.local), Peer: v.Get("prefix_" + side.peer)}
			backend, encapsulation := l.STLNativeMode()
			if backend == "gre" && v.Get("gre_key") != "" {
				n, err := strconv.ParseUint(v.Get("gre_key"), 10, 32)
				if err != nil {
					return d, connectionFormError("Invalid GRE key.")
				}
				key := uint32(n)
				l.Key = &key
			}
			if encapsulation == "fou" || encapsulation == "gue" {
				p, err := pairFormPort(v.Get("udp_port_" + side.local))
				if err != nil {
					return d, err
				}
				l.UDPPort = p
			}
			native, err := connectionPlainOptions(v, side.local, backend)
			if err != nil {
				return d, err
			}
			l.Native = native
			resource := protocol.Resource{Engine: "stl", Instance: id, Link: l}
			if err := resource.Validate(); err != nil {
				return d, connectionFormError(err.Error())
			}
			d.Connectivity = append(d.Connectivity, controller.PairEndpoint{Node: side.node, Resource: resource})
		}
	default:
		return d, connectionFormError("Select a connectivity method.")
	}
	transfer := v.Get("transfer")
	if transfer == "" || transfer == "none" {
		return d, nil
	}
	serverSide, clientSide := "a", "b"
	serverNode, clientNode := d.Pair.NodeA, d.Pair.NodeB
	if v.Get("server_side") == "b" {
		serverSide, clientSide, serverNode, clientNode = "b", "a", clientNode, serverNode
	} else if v.Get("server_side") != "" && v.Get("server_side") != "a" {
		return d, connectionFormError("Select the server endpoint.")
	}
	host := v.Get("server_host")
	if host == "" && v.Get("connectivity") == "new" {
		host = pairPrefixAddress(v.Get("prefix_" + serverSide))
	}
	if host == "" && v.Get("connectivity") == "direct" {
		host = v.Get("underlay_" + serverSide)
	}
	bind, dial := v.Get("control_bind"), v.Get("control_dial")
	if host != "" && v.Get("control_port") != "" {
		if bind == "" {
			bind = net.JoinHostPort(host, v.Get("control_port"))
		}
		if dial == "" {
			dial = net.JoinHostPort(host, v.Get("control_port"))
		}
	}
	serverCredential, clientCredential := v.Get("credential_"+serverSide), v.Get("credential_"+clientSide)
	if serverCredential == "" {
		serverCredential = clientCredential
	}
	if clientCredential == "" {
		clientCredential = serverCredential
	}
	instance := v.Get("transfer_id")
	if instance == "" {
		instance = "transfer-" + protocol.Digest([]byte(d.WorkflowID + "\x00transfer"))[:32]
	}
	var server, client protocol.Resource
	if mode, ok := strings.CutPrefix(transfer, "backhaul:"); ok {
		profile, known := protocol.BackhaulProfile(mode)
		if !known {
			return d, connectionFormError("Select a supported Backhaul transport.")
		}
		b := &protocol.Backhaul{Role: protocol.BackhaulServer, Transport: mode, Tunnel: bind, Credential: serverCredential, UDP: v.Get("accept_udp") == "yes", Native: &protocol.BackhaulNativeConfig{}}
		mappings, complete := frpFormRows(v, []string{"entry", "end_port", "backend"})
		if !complete {
			return d, connectionFormError("Incomplete port mapping row.")
		}
		for _, m := range mappings {
			if m["entry"] == "" && m["end_port"] == "" && m["backend"] == "" {
				continue
			}
			end, err := pairFormPort(m["end_port"])
			if err != nil {
				return d, err
			}
			b.Native.Mappings = append(b.Native.Mappings, protocol.BackhaulMapping{Bind: m["entry"], EndPort: end, Backend: m["backend"]})
		}
		if profile.TLS {
			b.TLS = &protocol.BackhaulTLS{Certificate: v.Get("certificate"), Key: v.Get("private_key")}
		}
		serverOptions, err := parseConnectionBackhaulOptions(v, mode, protocol.BackhaulServer)
		if err != nil {
			return d, err
		}
		clientOptions, err := parseConnectionBackhaulOptions(v, mode, protocol.BackhaulClient)
		if err != nil {
			return d, err
		}
		b.Native.Options = serverOptions
		cli := &protocol.Backhaul{Role: protocol.BackhaulClient, Transport: mode, Tunnel: dial, Credential: clientCredential}
		if clientOptions != (protocol.BackhaulOptions{}) {
			cli.Native = &protocol.BackhaulNativeConfig{Options: clientOptions}
		}
		server = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: b}
		client = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: cli}
	} else if transfer == "frp" {
		serverFRP, clientFRP, err := connectionFRPSpecs(v, bind, dial, serverCredential, clientCredential)
		if err != nil {
			return d, err
		}
		server = protocol.Resource{Engine: "frp", Instance: instance, FRP: &serverFRP}
		client = protocol.Resource{Engine: "frp", Instance: instance, FRP: &clientFRP}
	} else {
		return d, connectionFormError("Select an implemented transfer configuration.")
	}
	for _, ep := range []controller.PairEndpoint{{Node: serverNode, Resource: server}, {Node: clientNode, Resource: client}} {
		if err := ep.Resource.Validate(); err != nil {
			return d, connectionFormError(err.Error())
		}
		d.Transfer = append(d.Transfer, ep)
	}
	return d, nil
}

// Protected Quick Link inputs use the same selected connection and native
// creation contract. Keys, original custody and receiver import are not
// operator-supplied configuration or separate confirmation steps.
func connectionQuickMode(mode string) bool {
	return mode == protocol.STLModeWireGuard || mode == protocol.STLModeIPsecESP || mode == protocol.STLModeIPsecNATT || connectionCarrierMode(mode)
}

func connectionSTLModes() []string {
	return append(protocol.STLPlainModes(), protocol.STLModeWireGuard, protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT, protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE)
}

func connectionQuickPairing(v url.Values, pair controller.CreationPair, id, mode string) (protocol.STLQuickPairing, error) {
	local, peer := "a", "b"
	sender, recipient := pair.NodeA, pair.NodeB
	switch v.Get("creator_side") {
	case "", "a":
	case "b":
		local, peer = peer, local
		sender, recipient = recipient, sender
	default:
		return protocol.STLQuickPairing{}, connectionFormError("Select the creator endpoint.")
	}
	// The compiler supplies the stable transfer ID for API callers too;
	// the form uses the same deterministic domain as the reviewed workflow.
	h := protocol.HandoffSelection{ID: controller.PairCreationHandoffID(v.Get("workflow_id"), sender, id), Sender: sender, Recipient: recipient, LinkID: id}
	p := protocol.STLQuickPairing{Handoff: h}
	if connectionCarrierMode(mode) {
		c, err := connectionCarrierCreate(v, id, mode, local, peer)
		if err != nil {
			return p, err
		}
		p.Carrier, p.Handoff.Mode = c, c.Mode()
		return p, p.Validate()
	}
	if mode == protocol.STLModeWireGuard {
		p.Handoff.Mode = "wireguard"
		port, err := pairFormPort(v.Get("udp_port_" + local))
		if err != nil {
			return p, err
		}
		remotePort, err := pairFormPort(v.Get("udp_port_" + peer))
		if err != nil {
			return p, err
		}
		keepalive, err := pairFormPort(v.Get("keepalive_" + local))
		if err != nil {
			return p, err
		}
		peerKeepalive, err := pairFormPort(v.Get("keepalive_" + peer))
		if err != nil {
			return p, err
		}
		p.WireGuard = &protocol.STLWireGuardCreate{LinkID: id, UnderlayLocal: v.Get("underlay_" + local), UnderlayPeer: v.Get("underlay_" + peer),
			Local: v.Get("prefix_" + local), Peer: v.Get("prefix_" + peer), ListenPort: port, PeerPort: remotePort,
			LocalKeepalive: keepalive, PeerKeepalive: peerKeepalive,
			LocalRoutedPrefixes: strings.Fields(strings.ReplaceAll(v.Get("routed_prefixes_"+local), ",", " ")),
			PeerRoutedPrefixes:  strings.Fields(strings.ReplaceAll(v.Get("routed_prefixes_"+peer), ",", " "))}
	} else {
		p.Handoff.Mode = "ipsec"
		_, encapsulation := (protocol.Link{Backend: mode}).STLNativeMode()
		mtu, err := connectionMTU(v, local)
		if err != nil {
			return p, err
		}
		p.IPsec = &protocol.STLIPsecCreate{STLIPsecEndpoint: protocol.STLIPsecEndpoint{LinkID: id, Encapsulation: encapsulation,
			UnderlayLocal: v.Get("underlay_" + local), UnderlayPeer: v.Get("underlay_" + peer), Local: v.Get("prefix_" + local), Peer: v.Get("prefix_" + peer)}, MTU: mtu}
	}
	return p, p.Validate()
}

// Metadata-only pair selection has no side effects. Both human interfaces
// build the same catalog change from the explicit pair and current writer.
func connectionGroupDraft(d controller.PairCreationDraft, name, writer string) controller.ConnectionChange {
	if strings.TrimSpace(name) == "" {
		name = d.Pair.NodeA + " / " + d.Pair.NodeB
	}
	return controller.ConnectionChange{
		ID: d.WorkflowID, CatalogEdit: controller.CatalogEdit{WriterGeneration: writer},
		ConnectionDocument: controller.ConnectionDocument{Name: name, Pair: &d.Pair, Members: append([]controller.InspectSelection{}, d.Reuse...)},
	}
}

func connectionHasEffects(d controller.PairCreationDraft) bool {
	return len(d.Connectivity)+len(d.QuickPairings)+len(d.Transfer) > 0
}

// Native omission is represented by a blank field. Explicit zero and false
// are retained; provider-specific applicability is owned by protocol.
type connectionNativeField struct{ Key, Name, Type string }

func connectionBackhaulFields(transfer, role string) []connectionNativeField {
	mode, ok := strings.CutPrefix(transfer, "backhaul:")
	if !ok {
		return nil
	}
	var fields []connectionNativeField
	for _, o := range (protocol.BackhaulOptions{}).Entries(protocol.Backhaul{Role: role, Transport: mode}) {
		if o.Applicable {
			fields = append(fields, connectionNativeField{Key: "bh_" + role + "_" + o.Name, Name: o.Name, Type: o.Type})
		}
	}
	return fields
}
func parseConnectionBackhaulOptions(v url.Values, mode, role string) (protocol.BackhaulOptions, error) {
	var out protocol.BackhaulOptions
	prefix := "bh_" + role + "_"
	values := map[string]any{}
	// Parse every known field so invalid role/transport selections fail
	// explicitly instead of silently dropping the operator's intent.
	known := map[string]bool{}
	b := protocol.Backhaul{Role: role, Transport: mode}
	for _, o := range out.Entries(b) {
		key := prefix + o.Name
		known[key] = true
		raw := v.Get(key)
		if raw == "" {
			continue
		}
		if !o.Applicable {
			return out, connectionFormError("Backhaul option not applicable: " + o.Name)
		}
		switch o.Type {
		case "boolean":
			if raw != "true" && raw != "false" {
				return out, connectionFormError("Invalid Backhaul boolean: " + o.Name)
			}
			values[o.Name] = raw == "true"
		case "integer":
			n, e := strconv.Atoi(raw)
			if e != nil {
				return out, connectionFormError("Invalid Backhaul integer: " + o.Name)
			}
			values[o.Name] = n
		case "uint16":
			n, e := pairFormPort(raw)
			if e != nil {
				return out, e
			}
			values[o.Name] = n
		case "string":
			values[o.Name] = raw
		default:
			return out, connectionFormError("Unknown Backhaul option type: " + o.Type)
		}
	}
	for key := range v {
		if strings.HasPrefix(key, prefix) && !known[key] && v.Get(key) != "" {
			return out, connectionFormError("Unknown Backhaul option: " + key)
		}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return out, err
	}
	if err = json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, out.Validate(b)
}

func connectionMTU(v url.Values, side string) (*protocol.STLMTUPolicy, error) {
	mode, raw := v.Get("mtu_mode_"+side), v.Get("mtu_bytes_"+side)
	if mode == "" {
		mode, raw = v.Get("mtu_mode"), v.Get("mtu_bytes")
	}
	if mode == "" && raw != "" {
		mode = "manual"
	}
	if mode != "" {
		mtu := 0
		if mode == "manual" && raw != "" {
			var err error
			mtu, err = strconv.Atoi(raw)
			if err != nil {
				return nil, connectionFormError("Invalid MTU.")
			}
		}
		return &protocol.STLMTUPolicy{Mode: mode, Bytes: mtu}, nil
	}
	return nil, nil
}

func connectionPlainOptions(v url.Values, side, backend string) (*protocol.STLPlainConfig, error) {
	var n protocol.STLPlainConfig
	var err error
	n.MTU, err = connectionMTU(v, side)
	if err != nil {
		return nil, err
	}
	mode := v.Get("tx_queue_mode_" + side)
	if mode == "" && v.Get("tx_queue_packets_"+side) != "" {
		mode = "managed"
	}
	if mode != "" {
		q := protocol.STLTXQueuePolicy{Managed: mode == "managed"}
		if mode != "managed" && mode != "unmanaged" {
			return nil, connectionFormError("Invalid TX queue policy.")
		}
		if raw := v.Get("tx_queue_packets_" + side); raw != "" {
			x, err := strconv.ParseUint(raw, 10, 32)
			if err != nil {
				return nil, connectionFormError("Invalid TX queue count.")
			}
			q.Packets = uint32(x)
		}
		n.TXQueue = &q
	}
	if backend == "gre" {
		g := protocol.STLGREOptions{}
		selected := false
		for _, o := range []struct {
			key string
			dst *uint8
		}{{"ttl", &g.TTL}, {"tos", &g.TOS}} {
			if raw := v.Get("gre_" + o.key + "_" + side); raw != "" {
				x, err := strconv.ParseUint(raw, 10, 8)
				if err != nil {
					return nil, connectionFormError("Invalid GRE " + o.key)
				}
				*o.dst = uint8(x)
				selected = true
			}
		}
		for _, o := range []struct {
			key string
			dst *bool
		}{{"disable_pmtud", &g.DisablePMTUD}, {"checksum", &g.Checksum}, {"sequence", &g.Sequence}} {
			if raw := v.Get("gre_" + o.key + "_" + side); raw != "" {
				if raw != "yes" && raw != "no" {
					return nil, connectionFormError("Invalid GRE " + o.key)
				}
				*o.dst = raw == "yes"
				selected = true
			}
		}
		if selected {
			n.GRE = &g
		}
	}
	if n.MTU == nil && n.TXQueue == nil && n.GRE == nil {
		return nil, nil
	}
	return &n, nil
}

// Use the same native role parser as the standalone FRP workflow; only
// the pair-specific endpoint and complementary role mapping belongs here.
func connectionFRPSpecs(v url.Values, bind, dial, serverCredential, clientCredential string) (protocol.FRP, protocol.FRP, error) {
	var empty protocol.FRP
	server := url.Values{"role": {"server"}, "credential": {serverCredential}, "frp_control": {bind}}
	client := url.Values{"role": {"client"}, "credential": {clientCredential}, "frp_server": {dial}, "frp_proxies_empty": {"yes"}}
	for key, field := range map[string]string{"proxy_bind": "frp_proxy_bind", "force_tls": "frp_force_tls", "certificate": "frp_certificate", "private_key": "frp_key", "server_trusted_ca": "frp_trusted_ca", "registration_bind": "frp_registration_bind", "registration_credential": "frp_registration_credential"} {
		server.Set(field, v.Get(key))
	}
	for key, field := range map[string]string{"client_source": "frp_source", "enable_tls": "frp_enable_tls", "server_name": "frp_server_name", "system_ca": "frp_system_ca", "trusted_ca": "frp_trusted_ca", "client_certificate": "frp_certificate", "client_private_key": "frp_key", "login_fail_exit": "frp_login_fail_exit", "client_id": "frp_client_id", "client_user": "frp_user"} {
		client.Set(field, v.Get(key))
	}
	server["frp_port_start"], server["frp_port_end"] = v["frp_port_start"], v["frp_port_end"]
	client["frp_proxy_name"], client["frp_proxy_protocol"], client["frp_proxy_backend"], client["frp_proxy_port"] = v["proxy_name"], v["proxy_protocol"], v["proxy_backend"], v["proxy_port"]
	a, err := parseFRPOperationForm(&panelOperations{Form: map[string]string{"role": "server", "credential": serverCredential}}, server)
	if err != nil {
		return empty, empty, err
	}
	b, err := parseFRPOperationForm(&panelOperations{Form: map[string]string{"role": "client", "credential": clientCredential}}, client)
	return a, b, err
}
