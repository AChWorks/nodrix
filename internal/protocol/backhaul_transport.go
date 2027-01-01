package protocol

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
)

const (
	BackhaulTCPMux                    = "tcpmux"
	BackhaulWS                        = "ws"
	BackhaulWSMux                     = "wsmux"
	BackhaulWSS                       = "wss"
	BackhaulWSSMux                    = "wssmux"
	BackhaulUDP                       = "udp"
	ResourceFeatureBackhaulTransports = "backhaul_transports"
)

// BackhaulTransportProfile describes implemented basic endpoint semantics,
// not installed provider readiness. Native v0.7.2 dispatch and listener
// implementations are the reference. TLS server inputs are protected
// local material references; native client TLS behavior is unchanged.
type BackhaulTransportProfile struct {
	Name      string
	Control   string
	Security  string
	AcceptUDP bool
	TunnelUDP bool
	EntryTCP  bool
	EntryUDP  bool
	TLS       bool
}

func backhaulTransportProfiles() []BackhaulTransportProfile {
	return []BackhaulTransportProfile{
		{Name: BackhaulTCP, Control: "tcp_session", Security: "configured_token_plain_tcp", AcceptUDP: true, EntryTCP: true},
		{Name: BackhaulTCPMux, Control: "tcp_session", Security: "configured_token_plain_tcp", EntryTCP: true},
		{Name: BackhaulWS, Control: "websocket", Security: "configured_token_plain_websocket", EntryTCP: true},
		{Name: BackhaulWSS, Control: "tls_websocket", Security: "native_tls_token", EntryTCP: true, TLS: true},
		{Name: BackhaulWSSMux, Control: "tls_websocket", Security: "native_tls_token", EntryTCP: true, TLS: true},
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
func (b Backhaul) UsesNativeConfig() bool {
	return b.Transport != BackhaulTCP || b.TLS != nil || b.Native != nil
}

// EvidenceTransport preserves historical TCP observations and marks even
// an advanced TCP resource with its explicit native transport.
func (b Backhaul) EvidenceTransport() string {
	if !b.UsesNativeConfig() {
		return ""
	}
	return b.Transport
}

func BackhaulTelemetryFeature(transport string) string {
	if transport != "" {
		return ResourceFeatureBackhaulTransports
	}
	return ""
}

const (
	BackhaulControlBind   = "control"
	BackhaulTunnelUDPBind = "tunnel_udp"
	BackhaulEntryTCPBind  = "entry_tcp"
	BackhaulEntryUDPBind  = "entry_udp"
	BackhaulWebBind       = "web_stats"
	BackhaulPPROFBind     = "pprof"
)

type BackhaulBinding struct {
	Kind, Network, Endpoint string
	EndPort                 uint16
}

// Bindings is the shared server socket projection for validation, claims,
// preflight and native readback. The UDP tunnel listener and entry sockets
// can legitimately be absent before native peer establishment.
func (b Backhaul) Bindings() []BackhaulBinding {
	p, ok := BackhaulProfile(b.Transport)
	if !ok {
		return nil
	}
	if b.Role != BackhaulServer {
		return b.DiagnosticBindings()
	}
	out := []BackhaulBinding{{Kind: BackhaulControlBind, Network: "tcp", Endpoint: b.Tunnel}}
	if p.TunnelUDP {
		out = append(out, BackhaulBinding{Kind: BackhaulTunnelUDPBind, Network: "udp", Endpoint: b.Tunnel})
	}
	for _, m := range b.PortMappings() {
		bind, end, err := m.Interval()
		if err != nil {
			continue // validation reports the invalid mapping
		}
		if p.EntryTCP {
			out = append(out, BackhaulBinding{BackhaulEntryTCPBind, "tcp", m.NativeBindAt(bind.Port()), end})
		}
		if p.EntryUDP || p.AcceptUDP && b.UDP {
			out = append(out, BackhaulBinding{BackhaulEntryUDPBind, "udp", m.NativeBindAt(bind.Port()), end})
		}
	}
	return append(out, b.DiagnosticBindings()...)
}

// BackhaulTLS references node-local certificate and private key material.
// Neither the public command nor telemetry contains certificate/key bytes
// or a user-supplied filesystem path.
type BackhaulTLS struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// ValidTunnelEndpoint checks only the selected role's control endpoint.
// Listener overlap and other settings still require full validation.
func (b Backhaul) ValidTunnelEndpoint() bool {
	if b.Role == BackhaulServer {
		_, err := ParseBindEndpoint(b.Tunnel)
		return err == nil
	}
	return b.Role == BackhaulClient && dialEndpoint(b.Tunnel)
}

func (b Backhaul) Validate() error {
	p, ok := BackhaulProfile(b.Transport)
	if !ok {
		return errors.New("Backhaul adapter does not implement selected transport configuration")
	}
	if p.TLS && b.Role == BackhaulServer {
		if b.TLS == nil || !ValidID(b.TLS.Certificate) || !ValidID(b.TLS.Key) {
			return errors.New("Backhaul TLS server requires local certificate and key references")
		}
	} else if b.TLS != nil {
		return errors.New("Backhaul TLS material belongs to the TLS server role")
	}
	if !ValidID(b.Credential) {
		return errors.New("invalid local credential reference")
	}
	if b.Native != nil {
		if b.Entry != "" || b.Backend != "" {
			return errors.New("select either native mapping configuration or legacy entry/backend")
		}
		if err := b.Native.Options.Validate(b); err != nil {
			return err
		}
	}
	switch b.Role {
	case BackhaulClient:
		if !b.ValidTunnelEndpoint() {
			return errors.New("client tunnel requires a valid remote host:port")
		}
		if b.Entry != "" || b.Backend != "" || b.UDP || b.Native != nil && len(b.Native.Mappings) != 0 {
			return errors.New("server-only fields on client")
		}
	case BackhaulServer:
		if b.UDP && !p.AcceptUDP {
			return errors.New("accept_udp applies only to native TCP transport; UDP transport already forwards UDP")
		}
		if b.Native == nil && !dialEndpoint(b.Backend) {
			return errors.New("server requires a valid backend host:port")
		}
		for _, m := range b.PortMappings() {
			if err := m.Validate(); err != nil {
				return err
			}
		}

	default:
		return errors.New("invalid Backhaul role")
	}
	bindings := b.Bindings()
	type interval struct {
		network string
		addr    netip.AddrPort
		end     uint16
	}
	parsed := make([]interval, 0, len(bindings))
	for _, bind := range bindings {
		endpoint, err := ParseBindEndpoint(bind.Endpoint)
		if err != nil {
			return errors.New("Backhaul requires numeric local binds")
		}
		end := bind.EndPort
		if end == 0 {
			end = endpoint.Port()
		}
		parsed = append(parsed, interval{bind.Network, endpoint, end})
	}
	// Sweep an independent projection so rendering and evidence retain
	// mapping order. At each start, a wildcard intersects any active bind;
	// a specific address intersects only itself or an active wildcard.
	slices.SortFunc(parsed, func(a, b interval) int {
		return cmp.Or(cmp.Compare(a.network, b.network), cmp.Compare(a.addr.Port(), b.addr.Port()))
	})
	var network string
	var anyEnd, wildcardEnd uint16
	specific := make(map[netip.Addr]uint16)
	for _, x := range parsed {
		if network != x.network {
			network, anyEnd, wildcardEnd = x.network, 0, 0
			clear(specific)
		}
		addr, start := x.addr.Addr(), x.addr.Port()
		if start <= wildcardEnd || start <= specific[addr] || addr.IsUnspecified() && start <= anyEnd {
			return errors.New("Backhaul native listener binds overlap")
		}
		anyEnd = max(anyEnd, x.end)
		if addr.IsUnspecified() {
			wildcardEnd = x.end
		} else {
			specific[addr] = x.end
		}
	}
	return nil
}
