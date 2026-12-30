package protocol

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"unicode/utf8"
)

const ResourceFeatureFRP = "frp_native_v1"
const ResourceFeatureFRPRegistration = "frp_registration_v1"

// FRP is an independent native forwarding endpoint. A server owns its
// control bind and any explicitly selected numeric reservation. A client
// defines proxy registrations; it does not acquire local server claims.
type FRP struct {
	Credential string     `json:"credential"`
	Server     *FRPServer `json:"server,omitempty"`
	Client     *FRPClient `json:"client,omitempty"`
}

type FRPMaterial struct {
	Certificate string `json:"certificate,omitempty"`
	Key         string `json:"key,omitempty"`
	TrustedCA   string `json:"trusted_ca,omitempty"`
}

type FRPPortRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

type FRPServer struct {
	Options      FRPServerOptions       `json:"options,omitzero"`
	Control      string                 `json:"control"`
	ProxyBind    string                 `json:"proxy_bind,omitempty"`
	AllowPorts   []FRPPortRange         `json:"allow_ports,omitempty"`
	ForceTLS     bool                   `json:"force_tls"`
	TLS          FRPMaterial            `json:"tls"`
	Registration *FRPRegistrationConfig `json:"registration,omitempty"`
}

// Explicitly selected instance-local native admin listener. The credential
// is a protected local material reference, never a password or remote URL.
type FRPRegistrationConfig struct {
	Bind       string `json:"bind"`
	Credential string `json:"credential"`
}

func (r FRPRegistrationConfig) Validate(control string) error {
	bind, err := ParseBindEndpoint(r.Bind)
	if err != nil || !bind.Addr().IsLoopback() || !ValidID(r.Credential) {
		return errors.New("FRP registration observation requires an explicit loopback bind and local credential reference")
	}
	c, err := ParseBindEndpoint(control)
	if err != nil || BindEndpointsOverlap(c, bind) {
		return errors.New("FRP registration and control listener overlap")
	}
	return nil
}

func (f FRP) UsesRegistrationOptions() bool {
	return f.Server != nil && f.Server.Registration != nil || f.Client != nil && (f.Client.ClientID != "" || f.Client.User != "")
}

type FRPClient struct {
	Options       FRPClientOptions `json:"options,omitzero"`
	Server        string           `json:"server"`
	Source        string           `json:"source,omitempty"`
	TLS           FRPMaterial      `json:"tls"`
	EnableTLS     bool             `json:"enable_tls"`
	ServerName    string           `json:"server_name,omitempty"`
	UseSystemCA   bool             `json:"use_system_ca,omitempty"`
	LoginFailExit *bool            `json:"login_fail_exit,omitempty"`
	Proxies       []FRPProxy       `json:"proxies"`
	ClientID      string           `json:"client_id,omitempty"`
	User          string           `json:"user,omitempty"`
}

type FRPProxy struct {
	Route    *FRPRoute       `json:"route,omitempty"`
	Options  FRPProxyOptions `json:"options,omitzero"`
	Name     string          `json:"name"`
	Protocol string          `json:"protocol"`
	Backend  string          `json:"backend"`
	// Zero requests native dynamic remote port assignment.
	RemotePort uint16 `json:"remote_port"`
}

func (m FRPMaterial) validate() error {
	if (m.Certificate == "") != (m.Key == "") {
		return errors.New("FRP certificate and key references must be paired")
	}
	for _, ref := range []string{m.Certificate, m.Key, m.TrustedCA} {
		if ref != "" && !ValidID(ref) {
			return errors.New("invalid local FRP material reference")
		}
	}
	return nil
}

func (f FRP) Validate() error {
	if !ValidID(f.Credential) {
		return errors.New("invalid local FRP credential reference")
	}
	if (f.Server == nil) == (f.Client == nil) {
		return errors.New("exactly one FRP endpoint role required")
	}
	if s := f.Server; s != nil {
		if s.Options.KCPBindPort != 0 && s.Options.KCPBindPort == s.Options.QUICBindPort {
			return errors.New("FRP KCP and QUIC require distinct UDP listener ports")
		}
		if _, err := ParseBindEndpoint(s.Control); err != nil {
			return errors.New("FRP server requires numeric local control bind")
		}
		if _, err := ParseBindEndpoint(net.JoinHostPort(s.EffectiveProxyBind(), "1")); err != nil {
			return errors.New("FRP proxy bind requires numeric address or wildcard")
		}
		for _, r := range s.AllowPorts {
			if r.Start == 0 || r.End < r.Start {
				return errors.New("invalid FRP numeric port range")
			}
		}
		if s.Registration != nil {
			if err := s.Registration.Validate(s.Control); err != nil {
				return err
			}
		}
		if err := s.validateRouteListeners(); err != nil {
			return err
		}
		return s.TLS.validate()
	}
	c := f.Client
	if !slices.Contains(NativeFRPTransports(), c.EffectiveProtocol()) || !slices.Contains([]string{"", "v1", "v2"}, c.Options.WireProtocol) {
		return errors.New("invalid FRP control transport or wire protocol")
	}
	if !dialEndpoint(c.Server) {
		return errors.New("FRP client requires a valid remote control endpoint")
	}
	if c.Source != "" {
		a, err := netip.ParseAddr(c.Source)
		if err != nil || a.Zone() != "" || a.IsMulticast() {
			return errors.New("FRP client source requires a numeric unscoped unicast or wildcard address")
		}
	}
	if err := c.TLS.validate(); err != nil {
		return err
	}
	if !utf8.ValidString(c.User) || !utf8.ValidString(c.ClientID) {
		return errors.New("invalid FRP native client identity")
	}
	if !utf8.ValidString(c.ServerName) {
		return errors.New("invalid FRP TLS server name")
	}
	names := map[string]bool{}
	for _, p := range c.Proxies {
		if p.Name == "" || !utf8.ValidString(p.Name) || names[p.Name] {
			return errors.New("invalid or duplicate FRP proxy name")
		}
		names[p.Name] = true
		if err := p.validateRoute(); err != nil {
			return err
		}
		o := p.Options
		if !slices.Contains([]string{"", "client", "server"}, o.BandwidthLimitMode) || !slices.Contains([]string{"", "v1", "v2"}, o.ProxyProtocolVersion) ||
			!slices.Contains([]string{"", "tcp", "http"}, o.HealthCheckType) || !utf8.ValidString(o.HealthCheckPath) || !utf8.ValidString(o.BandwidthLimit) {
			return errors.New("invalid FRP proxy transport or health check options")
		}
		if !dialEndpoint(p.Backend) {
			return errors.New("invalid FRP proxy backend endpoint")
		}
	}
	return nil
}

// An omitted proxy bind inherits the configured control address, matching
// the native FRP server default. Preserve its original family and spelling
// in native configuration; canonicalize only claims.
func (s FRPServer) EffectiveProxyBind() string {
	if s.ProxyBind != "" {
		return s.ProxyBind
	}
	host, _, _ := net.SplitHostPort(s.Control)
	return host
}

// Endpoint splitting follows validation and does not resolve DNS or rewrite
// stored specs. A blank local host represents the native wildcard.
func SplitFRPEndpoint(endpoint string) (string, uint16) {
	host, port, _ := net.SplitHostPort(endpoint)
	n, _ := strconv.ParseUint(port, 10, 16)
	return host, uint16(n)
}
