package protocol

import (
	"errors"
	"net/netip"
)

const (
	BackhaulTCPMux                    = "tcpmux"
	BackhaulWS                        = "ws"
	BackhaulWSMux                     = "wsmux"
	BackhaulUDP                       = "udp"
	ResourceFeatureBackhaulTransports = "backhaul_transports"
)

// BackhaulTransportProfile describes implemented basic endpoint semantics,
// not installed provider readiness. Native v0.7.2 dispatch and listener
// implementations are the reference. TLS modes need the separate protected
// material path before they can be offered as executable configurations.
type BackhaulTransportProfile struct {
	Name      string
	Control   string
	Security  string
	AcceptUDP bool
	TunnelUDP bool
	EntryTCP  bool
	EntryUDP  bool
}

func backhaulTransportProfiles() []BackhaulTransportProfile {
	return []BackhaulTransportProfile{
		{Name: BackhaulTCP, Control: "tcp_session", Security: "configured_token_plain_tcp", AcceptUDP: true, EntryTCP: true},
		{Name: BackhaulTCPMux, Control: "tcp_session", Security: "configured_token_plain_tcp", EntryTCP: true},
		{Name: BackhaulWS, Control: "websocket", Security: "configured_token_plain_websocket", EntryTCP: true},
		{Name: BackhaulWSMux, Control: "websocket", Security: "configured_token_plain_websocket", EntryTCP: true},
		{Name: BackhaulUDP, Control: "tcp_control_udp_tunnel", Security: "configured_token_plain_tcp_udp", TunnelUDP: true, EntryUDP: true},
	}
}

func NativeBackhaulTransports() []string {
	out := make([]string, 0, len(backhaulTransportProfiles()))
	for _, p := range backhaulTransportProfiles() {
		out = append(out, p.Name)
	}
	return out
}

func BackhaulProfile(name string) (BackhaulTransportProfile, bool) {
	for _, p := range backhaulTransportProfiles() {
		if p.Name == name {
			return p, true
		}
	}
	return BackhaulTransportProfile{}, false
}

// TCP is the historical wire shape. New modes keep the same explicit
// transport discriminant, so a predecessor cannot silently execute TCP.
func BackhaulTransportFeature(name string) string {
	if name == "" || name == BackhaulTCP {
		return ""
	}
	return ResourceFeatureBackhaulTransports
}

const (
	BackhaulControlBind   = "control"
	BackhaulTunnelUDPBind = "tunnel_udp"
	BackhaulEntryTCPBind  = "entry_tcp"
	BackhaulEntryUDPBind  = "entry_udp"
)

type BackhaulBinding struct {
	Kind, Network, Endpoint string
}

// Bindings is the shared server socket projection for validation, claims,
// preflight and native readback. The UDP tunnel listener and entry sockets
// can legitimately be absent before native peer establishment.
func (b Backhaul) Bindings() []BackhaulBinding {
	p, ok := BackhaulProfile(b.Transport)
	if b.Role != BackhaulServer || !ok {
		return nil
	}
	out := []BackhaulBinding{{BackhaulControlBind, "tcp", b.Tunnel}}
	if p.TunnelUDP {
		out = append(out, BackhaulBinding{BackhaulTunnelUDPBind, "udp", b.Tunnel})
	}
	if p.EntryTCP {
		out = append(out, BackhaulBinding{BackhaulEntryTCPBind, "tcp", b.Entry})
	}
	if p.EntryUDP || p.AcceptUDP && b.UDP {
		out = append(out, BackhaulBinding{BackhaulEntryUDPBind, "udp", b.Entry})
	}
	return out
}

func (b Backhaul) Validate() error {
	p, ok := BackhaulProfile(b.Transport)
	if !ok {
		return errors.New("Backhaul adapter does not implement selected transport configuration")
	}
	if !ValidID(b.Credential) {
		return errors.New("invalid local credential reference")
	}
	switch b.Role {
	case BackhaulClient:
		if !dialEndpoint(b.Tunnel) {
			return errors.New("client tunnel requires a valid remote host:port")
		}
		if b.Entry != "" || b.Backend != "" || b.UDP {
			return errors.New("server-only fields on client")
		}
	case BackhaulServer:
		if b.UDP && !p.AcceptUDP {
			return errors.New("accept_udp applies only to native TCP transport; UDP transport already forwards UDP")
		}
		if !dialEndpoint(b.Backend) {
			return errors.New("server requires a valid backend host:port")
		}
		bindings := b.Bindings()
		var parsed []netip.AddrPort
		for _, bind := range bindings {
			endpoint, err := ParseBindEndpoint(bind.Endpoint)
			if err != nil {
				return errors.New("server requires numeric local binds")
			}
			for j, other := range parsed {
				if bind.Network == bindings[j].Network && BindEndpointsOverlap(endpoint, other) {
					return errors.New("Backhaul native listener binds overlap")
				}
			}
			parsed = append(parsed, endpoint)
		}
	default:
		return errors.New("invalid Backhaul role")
	}
	return nil
}
