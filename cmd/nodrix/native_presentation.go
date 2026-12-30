package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Presentation only: never use these labels as native mode discriminants,
// configuration defaults, or evidence that a provider is ready.
func nativeEngineLabel(engine string) string {
	switch engine {
	case "stl":
		return "STL"
	case "backhaul":
		return "Backhaul"
	case "frp":
		return "FRP"
	default:
		return engine
	}
}

func nativeModeLabel(engine, mode string) string {
	switch engine {
	case "stl":
		switch mode {
		case protocol.STLModeWireGuard:
			return "WireGuard"
		case protocol.STLModeWSS:
			return "WireGuard WSS"
		case protocol.STLModeQUIC:
			return "WireGuard QUIC"
		case protocol.STLModeIPsecESP:
			return "IPsec ESP"
		case protocol.STLModeIPsecNATT:
			return "IPsec NAT-T"
		case protocol.STLModeSpoof:
			return "Spoof Direct TUN"
		case protocol.STLModeMASQUE:
			return "MASQUE"
		case protocol.STLModeL2TPv3:
			return "L2TPv3"
		}
		if slices.Contains(protocol.STLPlainModes(), mode) {
			return strings.ToUpper(mode)
		}
	case "backhaul":
		if _, ok := protocol.BackhaulProfile(mode); ok {
			return strings.ToUpper(mode)
		}
	}
	return mode
}

func nativeEngineModeLabel(engine, mode string) string {
	if mode == "" {
		return nativeEngineLabel(engine)
	}
	return nativeEngineLabel(engine) + ": " + nativeModeLabel(engine, mode)
}

func nativeTransferLabel(transfer string) string {
	engine, mode, _ := strings.Cut(transfer, ":")
	return nativeEngineModeLabel(engine, mode)
}

type connectionReviewField struct {
	Label string
	Value string
	Dir   string
}
type connectionReviewMemberView struct {
	Title              string
	Node               string
	Action             string
	Fields             []connectionReviewField
	Routes             []connectionReviewField
	Entry, Destination bool
}

// Distinguish an already admitted exact operation from a proposed new one.
func connectionReviewDisposition(lang, state string) string {
	switch state {
	case "":
		return ""
	case "verified":
		return panelText(lang, "connection_review_retained_verified")
	default:
		return panelText(lang, "connection_review_retained") + " · " + panelStatus(lang, state)
	}
}

func frpProxyTypeLabel(kind string) string {
	if kind == "tcpmux" {
		return "TCPMux (HTTP CONNECT)"
	}
	return strings.ToUpper(kind)
}

// Project the exact reviewed command into operator-readable inputs. The
// original signed selection remains the only source of admission. In a
// native pairing, Reservation exposes planned public inputs, not committed
// identity, generated private material, or observed runtime state.
func connectionReviewMember(lang string, c protocol.Command) connectionReviewMemberView {
	r := c.Resource
	v := connectionReviewMemberView{Title: nativeEngineLabel(r.Engine), Node: c.Node, Action: panelText(lang, c.Action)}
	add := func(key, value string) {
		if value != "" {
			v.Fields = append(v.Fields, connectionReviewField{panelText(lang, key), value, "ltr"})
		}
	}
	localized := func(key, value string) {
		if value != "" {
			v.Fields = append(v.Fields, connectionReviewField{panelText(lang, key), value, "auto"})
		}
	}
	boolean := func(key string, value bool) {
		s := "no"
		if value {
			s = "yes"
		}
		localized(key, panelText(lang, s))
	}
	port := func(key string, p uint16) {
		if p != 0 {
			add(key, fmt.Sprint(p))
		}
	}
	if q := c.QuickPairing; q != nil {
		if planned, err := q.Selection.Reservation(c.Node); err == nil {
			r = planned
		}
		if c.Node == q.Selection.Handoff.Sender {
			localized("role", panelText(lang, "connection_review_creator"))
		} else if c.Node == q.Selection.Handoff.Recipient {
			localized("role", panelText(lang, "connection_review_recipient"))
		}
	}
	switch {
	case r.Link != nil:
		l := r.Link
		v.Title = nativeEngineModeLabel(r.Engine, l.Backend)
		add("underlay_local", l.UnderlayLocal)
		add("underlay_peer", l.UnderlayPeer)
		add("local", l.Local)
		add("peer", l.Peer)
		port("udp_port", l.UDPPort)
		if l.UDPPort == 0 && (l.Backend == protocol.STLModeIPIPFou || l.Backend == protocol.STLModeIPIPGue) {
			localized("udp_port", panelText(lang, "connection_native_default"))
		}
		if l.Key != nil {
			add("gre_key", fmt.Sprint(*l.Key))
		}
		if w := l.WireGuard; w != nil {
			port("connection_review_listen_port", w.ListenPort)
			port("connection_review_peer_port", w.PeerPort)
		}
		if l.Native != nil && l.Native.MTU != nil {
			mtu := l.Native.MTU
			value := mtu.Mode
			if mtu.Mode == "manual" {
				value = fmt.Sprint(mtu.Bytes)
			}
			add("connection_review_mtu", value)
		}
		if k := l.Carrier; k != nil {
			switch {
			case k.WSS != nil:
				add("connection_review_carrier_role", k.WSS.Role)
				port("carrier_port", k.WSS.TCPPort)
				port("carrier_forward_udp_port", k.WSS.ForwardUDPPort)
				add("carrier_tls_server_name", k.WSS.TLSServerName)
			case k.QUIC != nil:
				add("connection_review_carrier_role", k.QUIC.Role)
				port("carrier_port", k.QUIC.UDPPort)
				port("carrier_forward_udp_port", k.QUIC.ForwardUDPPort)
				add("carrier_tls_server_name", k.QUIC.TLSServerName)
			case k.Spoof != nil:
				add("connection_review_carrier_role", k.Spoof.Role)
				port("spoof_advertised_port", k.Spoof.ListenPort)
				if binds, err := k.Spoof.ReceiveBindings(l.UnderlayLocal); err == nil {
					for _, ep := range binds {
						add("spoof_receiver", ep.String())
					}
				}
				add("spoof_outer_protocol", k.Spoof.OuterProtocol)
				port("spoof_peer_port", k.Spoof.PeerPort)
				add("spoof_local_alternates", k.Spoof.LocalAlternates)
				add("spoof_peer_alternates", k.Spoof.PeerAlternates)
			case k.MASQUE != nil:
				add("connection_review_carrier_role", k.MASQUE.Role)
				port("connection_review_tcp_port", k.MASQUE.TCPPort)
				port("udp_port", k.MASQUE.UDPPort)
				add("carrier_transport", k.MASQUE.Transport)
				add("carrier_tls_server_name", k.MASQUE.TLSServerName)
			}
		}
	case r.Backhaul != nil:
		b := r.Backhaul
		v.Title = nativeEngineModeLabel(r.Engine, b.Transport)
		localized("role", panelText(lang, "backhaul_"+b.Role))
		add("tunnel", b.Tunnel)
		v.Entry = b.Role == protocol.BackhaulServer
		v.Destination = b.Role == protocol.BackhaulClient
		if v.Entry {
			if p, ok := protocol.BackhaulProfile(b.Transport); ok && p.AcceptUDP {
				boolean("connection_enable_udp_forwarding", b.UDP)
			}
			mappings := b.PortMappings()
			if len(mappings) == 0 {
				localized("connection_mappings", panelText(lang, "connection_review_control_only"))
			}
			first := len(v.Fields)

			for i, m := range mappings {
				bind := m.Bind
				if m.EndPort != 0 {
					bind += fmt.Sprintf(" – %d", m.EndPort)
				}
				backend := m.Backend
				if backend == "" {
					backend = panelText(lang, "connection_review_matching_port")
				}
				v.Fields = append(v.Fields, connectionReviewField{
					fmt.Sprintf("%s %d", panelText(lang, "connection_review_mapping"), i+1),
					bind + " → " + backend, "ltr",
				})
			}
			v.Routes = v.Fields[first:]
		}
	case r.FRP != nil:
		f := r.FRP
		reviewOptions := func(opts frpOptions) {
			for _, o := range opts {
				add(o.Key, o.value())
			}
		}
		if s := f.Server; s != nil {
			v.Entry = true
			localized("role", panelText(lang, "backhaul_server"))
			add("frp_control", s.Control)
			reviewOptions(frpServerOptions(&s.Options))
			add("frp_proxy_bind", s.ProxyBind)
			boolean("frp_force_tls", s.ForceTLS)
			for _, pr := range s.AllowPorts {
				add("frp_port_range", fmt.Sprintf("%d–%d", pr.Start, pr.End))
			}
		}
		if cl := f.Client; cl != nil {
			localized("role", panelText(lang, "backhaul_client"))
			add("frp_server", cl.Server)
			reviewOptions(frpClientOptions(&cl.Options))
			if cl.EffectiveProtocol() == "wss" {
				localized("frp_client_protocol", panelText(lang, "frp_wss_hint"))
			}
			if cl.EffectiveProtocol() == "quic" && cl.Source != "" {
				localized("frp_source", panelText(lang, "frp_quic_source_hint"))
			}
			add("frp_source", cl.Source)
			boolean("frp_enable_tls", cl.EnableTLS)
			v.Destination = true
			for _, p := range cl.Proxies {
				remote := fmt.Sprint(p.RemotePort)
				if route := p.Route; route != nil {
					hosts := slices.Clone(route.CustomDomains)
					if route.Subdomain != "" {
						hosts = append(hosts, panelText(lang, "frp_proxy_subdomain")+" "+route.Subdomain)
					}
					remote = strings.Join(hosts, ", ")
					if len(route.Locations) > 0 {
						remote += " [" + frpRouteList(route.Locations) + "]"
					}
				} else if p.RemotePort == 0 {
					remote = panelText(lang, "connection_review_dynamic_port")
				}
				add("frp_proxy", fmt.Sprintf("%s (%s): %s → %s", p.Name, frpProxyTypeLabel(p.Protocol), remote, p.Backend))
				if p.IsEnabled() {
					v.Routes = append(v.Routes, v.Fields[len(v.Fields)-1])
				}
				if p.Route != nil {
					add("frp_proxy_host_header_rewrite", p.Route.HostHeaderRewrite)
				}
				reviewOptions(frpProxyOptions(&p.Options))
			}
		}
	}
	return v
}
