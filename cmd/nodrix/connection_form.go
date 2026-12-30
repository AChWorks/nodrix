package main

import (
	"errors"
	"net/netip"
	"net/url"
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

const connectionExistingEndpointStage = "connection.form.existing_endpoint"

func connectionExistingEndpointMissing(stage, class string) bool {
	return class == "validation" && strings.HasSuffix(stage, connectionExistingEndpointStage)
}

func pairPrefixAddress(raw string) string {
	if p, err := netip.ParsePrefix(raw); err == nil {
		return p.Addr().String()
	}
	return ""
}

func connectionFormDraft(v url.Values) (controller.PairCreationDraft, error) {
	d := controller.PairCreationDraft{WorkflowID: v.Get("workflow_id"), Pair: controller.CreationPair{NodeA: v.Get("node_a"), NodeB: v.Get("node_b")}}
	if !protocol.ValidID(d.WorkflowID) || !protocol.ValidID(d.Pair.NodeA) || !protocol.ValidID(d.Pair.NodeB) || d.Pair.NodeA == d.Pair.NodeB {
		return d, connectionFormError("Select two distinct nodes.")
	}
	d.Name = v.Get("name")
	if strings.TrimSpace(d.Name) == "" {
		d.Name = d.Pair.NodeA + " / " + d.Pair.NodeB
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
		// Both sides use the same selected identity; all native validation
		// and local resource effects remain the provider's responsibility.
		for _, side := range []struct{ node, local, peer string }{{d.Pair.NodeA, "a", "b"}, {d.Pair.NodeB, "b", "a"}} {
			l, err := parsePlainSTLForm(v, side.local, side.peer)
			if err != nil {
				return d, err
			}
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
	endpoints := connectionTransferEndpoints(v)
	if !endpoints.ValidSide {
		return d, connectionFormError("Select the server endpoint.")
	}
	serverSide, clientSide := endpoints.ServerSide, endpoints.ClientSide
	serverNode, clientNode := endpoints.ServerNode, endpoints.ClientNode
	bind, dial := endpoints.Bind, endpoints.Dial
	// This is an actionable explanation of an already invalid missing
	// endpoint, not a new constraint on explicitly selected bind/dial values.
	if v.Get("connectivity") == "existing" && (bind == "" || dial == "") {
		return d, diagnostic.Known(connectionExistingEndpointStage, "validation", errors.New("Select a reachable server host and control port for the existing path, or provide both bind and dial endpoints."))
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
		serverSpec, err := parseBackhaulForm(v, mode, protocol.BackhaulServer, bind, serverCredential)
		if err != nil {
			return d, err
		}
		clientSpec, err := parseBackhaulForm(v, mode, protocol.BackhaulClient, dial, clientCredential)
		if err != nil {
			return d, err
		}
		server = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: serverSpec}
		client = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: clientSpec}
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
		d.Transfer = append(d.Transfer, ep)
	}
	if err := d.Validate(); err != nil {
		return d, connectionFormError(err.Error())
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
	return append(protocol.STLPlainModes(), protocol.STLModeWireGuard, protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT, protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE, protocol.STLModeSpoof)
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
		port, err := nativeFormPort(v.Get("udp_port_" + local))
		if err != nil {
			return p, err
		}
		remotePort, err := nativeFormPort(v.Get("udp_port_" + peer))
		if err != nil {
			return p, err
		}
		keepalive, err := nativeFormPort(v.Get("keepalive_" + local))
		if err != nil {
			return p, err
		}
		peerKeepalive, err := nativeFormPort(v.Get("keepalive_" + peer))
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
		mtu, err := stlFormMTU(v, local)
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
func connectionGroupDraft(d controller.PairCreationDraft, writer string) controller.ConnectionChange {
	name := d.Name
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
	// Only the selected transport opens a UDP listener for a new pair.
	// Standalone servers accept both listener fields independently.
	for _, field := range frpOptionFields("server") {
		switch field.ListenerTransport() {
		case "":
			server.Set(field.Key, v.Get(field.Key))
		case v.Get("frp_client_protocol"):
			server.Set(field.Key, frpPairUDPPort(v, bind))
		}
	}
	for _, key := range frpClientOptionKeys {
		client.Set(key, v.Get(key))
	}
	for _, key := range frpProxyOptionKeys {
		if v.Has(key) {
			client[key] = v[key]
		}
	}
	server["frp_port_start"], server["frp_port_end"] = v["frp_port_start"], v["frp_port_end"]
	for i, k := range connectionProxyBase {
		client[frpProxyBase[i]] = v[k]
	}
	a, err := parseFRPOperationForm(&panelOperations{Form: map[string]string{"role": "server", "credential": serverCredential}}, server)
	if err != nil {
		return empty, empty, err
	}
	b, err := parseFRPOperationForm(&panelOperations{Form: map[string]string{"role": "client", "credential": clientCredential}}, client)
	return a, b, err
}
