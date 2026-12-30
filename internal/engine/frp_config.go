package engine

import (
	"bytes"
	"encoding/json"
)

// These role-specific projections are the native FRP configuration codec,
// not a new wire Resource or an authorization policy. Keep the public
// management model separate from installed engine/version-specific fields.
// FRP resolves protected token/TLS references locally. The native admin
// credential is materialized only into the protected instance snapshot.
type frpTokenFile struct {
	Path string `json:"path"`
}

type frpTokenSource struct {
	Type string       `json:"type"`
	File frpTokenFile `json:"file"`
}

type frpAuth struct {
	Method      string         `json:"method"`
	TokenSource frpTokenSource `json:"tokenSource"`
}

func frpFileAuth(path string) frpAuth {
	return frpAuth{Method: "token", TokenSource: frpTokenSource{Type: "file", File: frpTokenFile{Path: path}}}
}

// TLS encryption and authenticated peer identity are distinct. In the
// native FRP client, neither trust source means no server verification.
// Preserve explicit choices rather than silently substituting a trust mode.
type frpTLSFiles struct {
	CertFile      string `json:"certFile,omitempty"`
	KeyFile       string `json:"keyFile,omitempty"`
	TrustedCAFile string `json:"trustedCaFile,omitempty"`
}

type frpServerTLS struct {
	frpTLSFiles
	Force bool `json:"force"`
}

type frpClientTLS struct {
	frpTLSFiles
	Enable                    bool   `json:"enable"`
	ServerName                string `json:"serverName,omitempty"`
	UseSystemCA               bool   `json:"useSystemCa,omitempty"`
	DisableCustomTLSFirstByte *bool  `json:"disableCustomTLSFirstByte,omitempty"`
}

type frpQUICOptions struct {
	KeepalivePeriod    *int `json:"keepalivePeriod,omitempty"`
	MaxIdleTimeout     *int `json:"maxIdleTimeout,omitempty"`
	MaxIncomingStreams *int `json:"maxIncomingStreams,omitempty"`
}

type frpServerTransport struct {
	TLS                     frpServerTLS   `json:"tls"`
	TCPMux                  *bool          `json:"tcpMux,omitempty"`
	TCPMuxKeepaliveInterval *int64         `json:"tcpMuxKeepaliveInterval,omitempty"`
	TCPKeepalive            *int64         `json:"tcpKeepalive,omitempty"`
	MaxPoolCount            *int64         `json:"maxPoolCount,omitempty"`
	HeartbeatTimeout        *int64         `json:"heartbeatTimeout,omitempty"`
	QUIC                    frpQUICOptions `json:"quic,omitzero"`
}

type frpClientTransport struct {
	Protocol                string         `json:"protocol,omitempty"`
	ConnectServerLocalIP    string         `json:"connectServerLocalIP,omitempty"`
	TLS                     frpClientTLS   `json:"tls"`
	WireProtocol            string         `json:"wireProtocol,omitempty"`
	DialServerTimeout       *int64         `json:"dialServerTimeout,omitempty"`
	DialServerKeepalive     *int64         `json:"dialServerKeepalive,omitempty"`
	PoolCount               *int           `json:"poolCount,omitempty"`
	TCPMux                  *bool          `json:"tcpMux,omitempty"`
	TCPMuxKeepaliveInterval *int64         `json:"tcpMuxKeepaliveInterval,omitempty"`
	HeartbeatInterval       *int64         `json:"heartbeatInterval,omitempty"`
	HeartbeatTimeout        *int64         `json:"heartbeatTimeout,omitempty"`
	QUIC                    frpQUICOptions `json:"quic,omitzero"`
}

type frpPortRange struct {
	Start  uint16 `json:"start,omitempty"`
	End    uint16 `json:"end,omitempty"`
	Single uint16 `json:"single,omitempty"`
}

// Native FRP allows the configured port numbers (not a protocol-specific
// remote registration authorization). This is a native option, not a
// substitute for NODRIX's ownership, admission or observed listener claims.
type frpServerConfig struct {
	BindAddr               string              `json:"bindAddr"`
	BindPort               uint16              `json:"bindPort"`
	ProxyBindAddr          string              `json:"proxyBindAddr"`
	Auth                   frpAuth             `json:"auth"`
	Transport              frpServerTransport  `json:"transport"`
	AllowPorts             []frpPortRange      `json:"allowPorts,omitempty"`
	WebServer              *frpWebServerConfig `json:"webServer,omitempty"`
	KCPBindPort            uint16              `json:"kcpBindPort,omitempty"`
	QUICBindPort           uint16              `json:"quicBindPort,omitempty"`
	UDPPacketSize          *int64              `json:"udpPacketSize,omitempty"`
	MaxPortsPerClient      *int64              `json:"maxPortsPerClient,omitempty"`
	UserConnTimeout        *int64              `json:"userConnTimeout,omitempty"`
	DetailedErrorsToClient *bool               `json:"detailedErrorsToClient,omitempty"`
	VhostHTTPPort          uint16              `json:"vhostHTTPPort,omitempty"`
	VhostHTTPSPort         uint16              `json:"vhostHTTPSPort,omitempty"`
	VhostHTTPTimeout       *int64              `json:"vhostHTTPTimeout,omitempty"`
	TCPMuxHTTPConnectPort  uint16              `json:"tcpmuxHTTPConnectPort,omitempty"`
	TCPMuxPassthrough      *bool               `json:"tcpmuxPassthrough,omitempty"`
	SubDomainHost          string              `json:"subDomainHost,omitempty"`
}

// Native FRP accepts literal admin credentials in its protected config,
// not a password-file option. Only the private materialization path fills
// these fields; public resource JSON and rendered intent remain nonsecret.
type frpWebServerConfig struct {
	Addr     string `json:"addr"`
	Port     uint16 `json:"port"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

type frpProxyConfig struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	LocalIP   string `json:"localIP"`
	LocalPort uint16 `json:"localPort"`
	// Only TCP/UDP have remotePort. Preserve their explicit zero in retained snapshots.
	RemotePort        *uint16           `json:"remotePort,omitempty"`
	CustomDomains     []string          `json:"customDomains,omitempty"`
	Subdomain         string            `json:"subdomain,omitempty"`
	Locations         []string          `json:"locations,omitempty"`
	HostHeaderRewrite string            `json:"hostHeaderRewrite,omitempty"`
	Multiplexer       string            `json:"multiplexer,omitempty"`
	Enabled           *bool             `json:"enabled,omitempty"`
	Transport         frpProxyTransport `json:"transport,omitzero"`
	HealthCheck       frpHealthCheck    `json:"healthCheck,omitzero"`
}

type frpProxyTransport struct {
	UseEncryption        *bool  `json:"useEncryption,omitempty"`
	UseCompression       *bool  `json:"useCompression,omitempty"`
	BandwidthLimit       string `json:"bandwidthLimit,omitempty"`
	BandwidthLimitMode   string `json:"bandwidthLimitMode,omitempty"`
	ProxyProtocolVersion string `json:"proxyProtocolVersion,omitempty"`
}

type frpHealthCheck struct {
	Type            string `json:"type,omitempty"`
	TimeoutSeconds  *int   `json:"timeoutSeconds,omitempty"`
	MaxFailed       *int   `json:"maxFailed,omitempty"`
	IntervalSeconds *int   `json:"intervalSeconds,omitempty"`
	Path            string `json:"path,omitempty"`
}

type frpClientConfig struct {
	ServerAddr    string             `json:"serverAddr"`
	ServerPort    uint16             `json:"serverPort"`
	Auth          frpAuth            `json:"auth"`
	Transport     frpClientTransport `json:"transport"`
	LoginFailExit *bool              `json:"loginFailExit,omitempty"`
	Proxies       []frpProxyConfig   `json:"proxies"`
	ClientID      string             `json:"clientID,omitempty"`
	User          string             `json:"user,omitempty"`
	UDPPacketSize *int64             `json:"udpPacketSize,omitempty"`
}

func renderFRPServer(c frpServerConfig) ([]byte, error) {
	return marshalFRPLiteral(c)
}

func renderFRPClient(c frpClientConfig) ([]byte, error) {
	return marshalFRPLiteral(c)
}

// FRP applies Go text/template to raw JSON before JSON decoding. Managed
// values are data, never template source. A consecutive opening brace can
// only occur inside a string in valid compact JSON; unicode escapes preserve
// the exact value after native decoding without exposing a template opener.
// See fatedier/frp v0.72.0 pkg/config/load.go LoadFileContentWithTemplate.
func marshalFRPLiteral(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return bytes.ReplaceAll(raw, []byte("{{"), []byte("\\u007b\\u007b")), nil
}
