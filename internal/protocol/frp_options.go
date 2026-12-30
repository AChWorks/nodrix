package protocol

// FRPServerOptions keeps control transport independent of forwarded service type.
// Absent options preserve the selected provider's own defaults.
type FRPServerOptions struct {
	VhostHTTPPort           uint16 `json:"vhost_http_port,omitempty"`
	VhostHTTPSPort          uint16 `json:"vhost_https_port,omitempty"`
	TCPMuxHTTPConnectPort   uint16 `json:"tcp_mux_http_connect_port,omitempty"`
	VhostHTTPTimeout        *int64 `json:"vhost_http_timeout,omitempty"`
	TCPMuxPassthrough       *bool  `json:"tcp_mux_passthrough,omitempty"`
	SubDomainHost           string `json:"subdomain_host,omitempty"`
	KCPBindPort             uint16 `json:"kcp_bind_port,omitempty"`
	QUICBindPort            uint16 `json:"quic_bind_port,omitempty"`
	TCPMux                  *bool  `json:"tcp_mux,omitempty"`
	TCPMuxKeepaliveInterval *int64 `json:"tcp_mux_keepalive_interval,omitempty"`
	TCPKeepalive            *int64 `json:"tcp_keepalive,omitempty"`
	MaxPoolCount            *int64 `json:"max_pool_count,omitempty"`
	HeartbeatTimeout        *int64 `json:"heartbeat_timeout,omitempty"`
	QUICKeepalivePeriod     *int   `json:"quic_keepalive_period,omitempty"`
	QUICMaxIdleTimeout      *int   `json:"quic_max_idle_timeout,omitempty"`
	QUICMaxIncomingStreams  *int   `json:"quic_max_incoming_streams,omitempty"`
	UDPPacketSize           *int64 `json:"udp_packet_size,omitempty"`
	MaxPortsPerClient       *int64 `json:"max_ports_per_client,omitempty"`
	UserConnTimeout         *int64 `json:"user_conn_timeout,omitempty"`
	DetailedErrorsToClient  *bool  `json:"detailed_errors_to_client,omitempty"`
}

type FRPClientOptions struct {
	Protocol                  string `json:"protocol,omitempty"`
	WireProtocol              string `json:"wire_protocol,omitempty"`
	DialServerTimeout         *int64 `json:"dial_server_timeout,omitempty"`
	DialServerKeepalive       *int64 `json:"dial_server_keepalive,omitempty"`
	PoolCount                 *int   `json:"pool_count,omitempty"`
	TCPMux                    *bool  `json:"tcp_mux,omitempty"`
	TCPMuxKeepaliveInterval   *int64 `json:"tcp_mux_keepalive_interval,omitempty"`
	HeartbeatInterval         *int64 `json:"heartbeat_interval,omitempty"`
	HeartbeatTimeout          *int64 `json:"heartbeat_timeout,omitempty"`
	QUICKeepalivePeriod       *int   `json:"quic_keepalive_period,omitempty"`
	QUICMaxIdleTimeout        *int   `json:"quic_max_idle_timeout,omitempty"`
	QUICMaxIncomingStreams    *int   `json:"quic_max_incoming_streams,omitempty"`
	DisableCustomTLSFirstByte *bool  `json:"disable_custom_tls_first_byte,omitempty"`
	UDPPacketSize             *int64 `json:"udp_packet_size,omitempty"`
}

type FRPProxyOptions struct {
	Enabled              *bool  `json:"enabled,omitempty"`
	UseEncryption        *bool  `json:"use_encryption,omitempty"`
	UseCompression       *bool  `json:"use_compression,omitempty"`
	BandwidthLimit       string `json:"bandwidth_limit,omitempty"`
	BandwidthLimitMode   string `json:"bandwidth_limit_mode,omitempty"`
	ProxyProtocolVersion string `json:"proxy_protocol_version,omitempty"`
	HealthCheckType      string `json:"health_check_type,omitempty"`
	HealthCheckTimeout   *int   `json:"health_check_timeout,omitempty"`
	HealthCheckMaxFailed *int   `json:"health_check_max_failed,omitempty"`
	HealthCheckInterval  *int   `json:"health_check_interval,omitempty"`
	HealthCheckPath      string `json:"health_check_path,omitempty"`
}

func NativeFRPTransports() []string { return []string{"tcp", "kcp", "quic", "websocket", "wss"} }

func (c FRPClient) EffectiveProtocol() string {
	if c.Options.Protocol == "" {
		return "tcp"
	}
	return c.Options.Protocol
}

func (p FRPProxy) IsEnabled() bool { return p.Options.Enabled == nil || *p.Options.Enabled }

func (s FRPServer) ControlPort(transport string) uint16 {
	switch transport {
	case "kcp":
		return s.Options.KCPBindPort
	case "quic":
		return s.Options.QUICBindPort
	}
	_, port := SplitFRPEndpoint(s.Control)
	return port
}

func (f FRP) UsesTransportOptions() bool {
	if f.Server != nil && f.Server.Options != (FRPServerOptions{}) {
		return true
	}
	if c := f.Client; c != nil {
		if c.Options != (FRPClientOptions{}) {
			return true
		}
		for _, p := range c.Proxies {
			if p.Options != (FRPProxyOptions{}) {
				return true
			}
		}
	}
	return false
}
