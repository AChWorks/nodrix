package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Roles can be installed, qualified and selected independently. An omitted
// role is unconfigured, not a reason to disable the other role.
type FRPRoleRuntime struct {
	Binary, Digest, Root, Credentials, Certificates, Systemctl, Busctl, SS, Template, TemplateDigest string
	EngineUID, EngineGID                                                                             int
	ObserveInterval                                                                                  time.Duration
	Instances                                                                                        map[string]NativeArtifactSelection
	MigrationTargets                                                                                 []NativeArtifactSelection
}

type FRP struct {
	Server, Client *FRPRoleRuntime
}

func (b FRPRoleRuntime) unit() nativeUnit {
	return nativeUnit{Binary: b.Binary, Digest: b.Digest, Systemctl: b.Systemctl, Busctl: b.Busctl, Template: b.Template, TemplateDigest: b.TemplateDigest, ConfigName: "config.json", EngineUID: b.EngineUID, EngineGID: b.EngineGID}
}

func frpDefinition(v protocol.Resource) (frpNativeDefinition, error) {
	if v.Engine != "frp" {
		return frpNativeDefinition{}, errors.New("FRP resource required")
	}
	if err := v.Validate(); err != nil {
		return frpNativeDefinition{}, err
	}
	f := v.FRP
	d := frpNativeDefinition{Materials: frpMaterialRefs{Token: f.Credential}}
	material := func(m protocol.FRPMaterial) {
		d.Materials.Certificate, d.Materials.Key, d.Materials.TrustedCA = m.Certificate, m.Key, m.TrustedCA
	}
	if s := f.Server; s != nil {
		material(s.TLS)
		host, port := protocol.SplitFRPEndpoint(s.Control)
		o := s.Options
		c := frpServerConfig{
			BindAddr: host, BindPort: port, ProxyBindAddr: s.EffectiveProxyBind(),
			KCPBindPort: o.KCPBindPort, QUICBindPort: o.QUICBindPort, UDPPacketSize: o.UDPPacketSize,
			MaxPortsPerClient: o.MaxPortsPerClient, UserConnTimeout: o.UserConnTimeout, DetailedErrorsToClient: o.DetailedErrorsToClient,
			VhostHTTPPort: o.VhostHTTPPort, VhostHTTPSPort: o.VhostHTTPSPort, VhostHTTPTimeout: o.VhostHTTPTimeout,
			TCPMuxHTTPConnectPort: o.TCPMuxHTTPConnectPort, TCPMuxPassthrough: o.TCPMuxPassthrough, SubDomainHost: o.SubDomainHost,
			Transport: frpServerTransport{
				TLS:    frpServerTLS{Force: s.ForceTLS},
				TCPMux: o.TCPMux, TCPMuxKeepaliveInterval: o.TCPMuxKeepaliveInterval, TCPKeepalive: o.TCPKeepalive,
				MaxPoolCount: o.MaxPoolCount, HeartbeatTimeout: o.HeartbeatTimeout,
				QUIC: frpQUICOptions{KeepalivePeriod: o.QUICKeepalivePeriod, MaxIdleTimeout: o.QUICMaxIdleTimeout, MaxIncomingStreams: o.QUICMaxIncomingStreams},
			},
		}
		if s.Registration != nil {
			h, p := protocol.SplitFRPEndpoint(s.Registration.Bind)
			c.WebServer = &frpWebServerConfig{Addr: h, Port: p}
			d.RegistrationCredential = s.Registration.Credential
		}
		for _, r := range s.AllowPorts {
			if r.Start == r.End {
				c.AllowPorts = append(c.AllowPorts, frpPortRange{Single: r.Start})
			} else {
				c.AllowPorts = append(c.AllowPorts, frpPortRange{Start: r.Start, End: r.End})
			}
		}
		d.Server = &c
	} else {
		c := f.Client
		material(c.TLS)
		host, port := protocol.SplitFRPEndpoint(c.Server)
		// Preserve omission and explicit true/false. The selected native
		// release owns its default; retained older snapshots are verified
		// by their exact original rendering in inspectFRPFiles.
		o := c.Options
		native := frpClientConfig{
			ServerAddr: host, ServerPort: port, LoginFailExit: c.LoginFailExit, ClientID: c.ClientID, User: c.User,
			UDPPacketSize: o.UDPPacketSize,
			Transport: frpClientTransport{
				Protocol: c.EffectiveProtocol(), WireProtocol: o.WireProtocol, ConnectServerLocalIP: c.Source,
				DialServerTimeout: o.DialServerTimeout, DialServerKeepalive: o.DialServerKeepalive, PoolCount: o.PoolCount,
				TCPMux: o.TCPMux, TCPMuxKeepaliveInterval: o.TCPMuxKeepaliveInterval,
				HeartbeatInterval: o.HeartbeatInterval, HeartbeatTimeout: o.HeartbeatTimeout,
				QUIC: frpQUICOptions{KeepalivePeriod: o.QUICKeepalivePeriod, MaxIdleTimeout: o.QUICMaxIdleTimeout, MaxIncomingStreams: o.QUICMaxIncomingStreams},
				TLS:  frpClientTLS{Enable: c.EnableTLS, ServerName: c.ServerName, UseSystemCA: c.UseSystemCA, DisableCustomTLSFirstByte: o.DisableCustomTLSFirstByte},
			},
			Proxies: make([]frpProxyConfig, 0, len(c.Proxies)),
		}
		for _, p := range c.Proxies {
			h, n := protocol.SplitFRPEndpoint(p.Backend)
			o := p.Options
			proxy := frpProxyConfig{
				Name: p.Name, Type: p.Protocol, LocalIP: h, LocalPort: n, Enabled: o.Enabled,
				Transport: frpProxyTransport{
					UseEncryption: o.UseEncryption, UseCompression: o.UseCompression,
					BandwidthLimit: o.BandwidthLimit, BandwidthLimitMode: o.BandwidthLimitMode, ProxyProtocolVersion: o.ProxyProtocolVersion,
				},
				HealthCheck: frpHealthCheck{
					Type: o.HealthCheckType, TimeoutSeconds: o.HealthCheckTimeout, MaxFailed: o.HealthCheckMaxFailed,
					IntervalSeconds: o.HealthCheckInterval, Path: o.HealthCheckPath,
				},
			}
			if route := p.Route; route != nil {
				proxy.CustomDomains, proxy.Subdomain = route.CustomDomains, route.Subdomain
				proxy.Locations, proxy.HostHeaderRewrite = route.Locations, route.HostHeaderRewrite
				if p.Protocol == "tcpmux" {
					proxy.Multiplexer = "httpconnect"
				}
			} else {
				proxy.RemotePort = &p.RemotePort
			}
			native.Proxies = append(native.Proxies, proxy)
		}
		d.Client = &native
	}
	return d, nil
}

func (b FRP) instance(v protocol.Resource) (frpNativeInstance, error) {
	d, err := frpDefinition(v)
	if err != nil {
		return frpNativeInstance{}, err
	}
	runtime := b.Client
	if d.Server != nil {
		runtime = b.Server
	}
	if runtime == nil {
		return frpNativeInstance{}, errors.New("selected FRP role is not configured")
	}
	selected := runtime.unit()
	if s, ok := runtime.Instances[v.Instance]; ok {
		if err := s.validate(); err != nil {
			return frpNativeInstance{}, err
		}
		selected = s.apply(selected)
	}
	for _, p := range []string{selected.Binary, runtime.Root, runtime.Credentials, runtime.Systemctl, selected.Template} {
		if !filepath.IsAbs(p) {
			return frpNativeInstance{}, errors.New("FRP role requires absolute configured local paths")
		}
	}
	if d.Server != nil && !filepath.IsAbs(runtime.SS) {
		return frpNativeInstance{}, errors.New("FRP server requires an absolute socket inventory executable")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return frpNativeInstance{}, err
	}
	return newFRPNativeInstance(v.Key(), protocol.Digest(raw), runtime.Root, runtime.Credentials, runtime.Certificates, runtime.SS, selected, runtime.ObserveInterval, d)
}

func (b FRP) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	i, err := b.instance(v)
	if err != nil {
		return Observation{}, err
	}
	o, _, err := i.inspect(ctx)
	return o, err
}
func (b FRP) Ensure(ctx context.Context, v protocol.Resource) error {
	i, err := b.instance(v)
	if err != nil {
		return NoEffect(err)
	}
	return i.ensure(ctx)
}
func (b FRP) EnsureCreated(ctx context.Context, v protocol.Resource) (proof InstanceObservation, err error) {
	i, err := b.instance(v)
	if err != nil {
		return proof, NoEffect(err)
	}
	err = i.ensureWithProof(ctx, &proof)
	return
}
func (b FRP) RemoveCreated(ctx context.Context, v protocol.Resource, selected InstanceObservation) error {
	if selected.State != protocol.InstanceActive {
		return NoEffect(ErrForeign)
	}
	return b.RemoveInstance(ctx, v, selected)
}
func (b FRP) RemoveInstance(ctx context.Context, v protocol.Resource, selected InstanceObservation) error {
	i, err := b.instance(v)
	if err != nil {
		return NoEffect(err)
	}
	return i.removeWithSelection(ctx, &selected)
}
func (b FRP) Repair(ctx context.Context, v protocol.Resource) error {
	i, err := b.instance(v)
	if err != nil {
		return NoEffect(err)
	}
	return i.repair(ctx)
}
func (b FRP) Remove(ctx context.Context, v protocol.Resource) error {
	i, err := b.instance(v)
	if err != nil {
		return NoEffect(err)
	}
	return i.remove(ctx)
}

// Native allowPorts applies to numeric TCP and UDP ports independently.
// Only explicitly configured server ranges are reserved; client dynamic or
// fixed registrations are not pre-claimed as managed local server sockets.
func (b FRP) Claims(v protocol.Resource) []string {
	d, err := frpDefinition(v)
	if err != nil || d.Server == nil {
		return nil
	}
	s := d.Server
	var claims []string
	for _, control := range s.controlBinds() {
		claims = append(claims, control.claim())
	}
	if s.WebServer != nil {
		claims = append(claims, bindClaim("tcp", net.JoinHostPort(s.WebServer.Addr, strconv.Itoa(int(s.WebServer.Port)))))
	}
	return append(claims, frpReservationClaims(*s)...)
}

// The TCP listener accepts WebSocket after any external WSS termination.
// KCP and QUIC each require a UDP socket on the same bind address.
// Include independently configured server route sockets in the same
// inventory. Client registration never owns or releases those sockets.
type frpControlBind struct {
	transport, network, endpoint string
}

func (b frpControlBind) claim() string {
	return bindClaim(b.network, b.endpoint)
}

func (s frpServerConfig) controlBinds() []frpControlBind {
	endpoint := func(port uint16) string {
		return net.JoinHostPort(s.BindAddr, strconv.Itoa(int(port)))
	}
	out := []frpControlBind{{"tcp", "tcp", endpoint(s.BindPort)}}
	if s.KCPBindPort != 0 {
		out = append(out, frpControlBind{"kcp", "udp", endpoint(s.KCPBindPort)})
	}
	if s.QUICBindPort != 0 {
		out = append(out, frpControlBind{"quic", "udp", endpoint(s.QUICBindPort)})
	}
	ports := protocol.FRPServerOptions{
		VhostHTTPPort: s.VhostHTTPPort, VhostHTTPSPort: s.VhostHTTPSPort, TCPMuxHTTPConnectPort: s.TCPMuxHTTPConnectPort,
	}
	for _, r := range ports.RouteListeners(s.BindAddr, s.ProxyBindAddr, s.BindPort) {
		addr := net.JoinHostPort(s.ProxyBindAddr, strconv.Itoa(int(r.Port)))
		out = append(out, frpControlBind{r.Kind, "tcp", addr})
	}
	return out
}

func frpReservationClaims(s frpServerConfig) []string {
	var out []string
	for _, r := range s.AllowPorts {
		start, end := r.Start, r.End
		if r.Single != 0 {
			start, end = r.Single, r.Single
		}
		endpoint := net.JoinHostPort(s.ProxyBindAddr, strconv.Itoa(int(start)))
		for _, network := range []string{"tcp", "udp"} {
			out = append(out, bindRangeClaim(network, endpoint, end))
		}
	}
	return out
}
