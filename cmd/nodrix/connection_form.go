package main

import (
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
			d.Reuse = append(d.Reuse, *s)
		}
		if len(d.Reuse) == 0 {
			return d, connectionFormError("Select existing resources, or use direct connectivity.")
		}
	case "new":
		mode := v.Get("mode")
		if !slices.Contains(protocol.STLPlainModes(), mode) {
			return d, connectionFormError("Select a supported plain STL mode.")
		}
		id := v.Get("link_id")
		if id == "" {
			id = "lnk_" + protocol.Digest([]byte(d.WorkflowID + "\x00connectivity"))[:32]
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
			if mtu := v.Get("mtu_mode"); mtu != "" {
				n := 0
				if raw := v.Get("mtu_bytes"); mtu == "manual" && raw != "" {
					var err error
					n, err = strconv.Atoi(raw)
					if err != nil {
						return d, connectionFormError("Invalid MTU.")
					}
				}
				l.Native = &protocol.STLPlainConfig{MTU: &protocol.STLMTUPolicy{Mode: mtu, Bytes: n}}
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
		server = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: b}
		client = protocol.Resource{Engine: "backhaul", Instance: instance, Backhaul: &protocol.Backhaul{Role: protocol.BackhaulClient, Transport: mode, Tunnel: dial, Credential: clientCredential}}
	} else if transfer == "frp" {
		serverSpec := &protocol.FRPServer{Control: bind, ProxyBind: v.Get("proxy_bind"), ForceTLS: v.Get("force_tls") == "yes", TLS: protocol.FRPMaterial{Certificate: v.Get("certificate"), Key: v.Get("private_key")}}
		clientSpec := &protocol.FRPClient{Server: dial, Source: v.Get("client_source"), EnableTLS: v.Get("enable_tls") == "yes", ServerName: v.Get("server_name"), UseSystemCA: v.Get("system_ca") == "yes", TLS: protocol.FRPMaterial{TrustedCA: v.Get("trusted_ca")}, Proxies: []protocol.FRPProxy{}}
		switch v.Get("login_fail_exit") {
		case "yes", "no":
			x := v.Get("login_fail_exit") == "yes"
			clientSpec.LoginFailExit = &x
		case "":
		default:
			return d, connectionFormError("Invalid FRP login failure choice.")
		}
		proxies, complete := frpFormRows(v, []string{"proxy_name", "proxy_protocol", "proxy_backend", "proxy_port"})
		if !complete {
			return d, connectionFormError("Incomplete proxy row.")
		}
		for _, m := range proxies {
			if m["proxy_name"] == "" && m["proxy_backend"] == "" && m["proxy_port"] == "" {
				continue
			}
			port, err := pairFormPort(m["proxy_port"])
			if err != nil {
				return d, err
			}
			clientSpec.Proxies = append(clientSpec.Proxies, protocol.FRPProxy{Name: m["proxy_name"], Protocol: m["proxy_protocol"], Backend: m["proxy_backend"], RemotePort: port})
		}
		server = protocol.Resource{Engine: "frp", Instance: instance, FRP: &protocol.FRP{Credential: serverCredential, Server: serverSpec}}
		client = protocol.Resource{Engine: "frp", Instance: instance, FRP: &protocol.FRP{Credential: clientCredential, Client: clientSpec}}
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
