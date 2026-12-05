package engine

import "encoding/json"

// These role-specific projections are the native FRP configuration codec,
// not a new wire Resource or an authorization policy. Keep the public
// management model separate from installed engine/version-specific fields.
// FRP resolves the protected file references locally; the codec never reads
// or serializes their contents.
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
	Enable      bool   `json:"enable"`
	ServerName  string `json:"serverName,omitempty"`
	UseSystemCA bool   `json:"useSystemCa,omitempty"`
}

type frpServerTransport struct {
	TLS frpServerTLS `json:"tls"`
}

type frpClientTransport struct {
	Protocol             string       `json:"protocol,omitempty"`
	ConnectServerLocalIP string       `json:"connectServerLocalIP,omitempty"`
	TLS                  frpClientTLS `json:"tls"`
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
	BindAddr      string             `json:"bindAddr"`
	BindPort      uint16             `json:"bindPort"`
	ProxyBindAddr string             `json:"proxyBindAddr"`
	Auth          frpAuth            `json:"auth"`
	Transport     frpServerTransport `json:"transport"`
	AllowPorts    []frpPortRange     `json:"allowPorts,omitempty"`
}

type frpProxyConfig struct {
	Name       string `json:"name"`
	Type       string `json:"type"`
	LocalIP    string `json:"localIP"`
	LocalPort  uint16 `json:"localPort"`
	RemotePort uint16 `json:"remotePort"`
}

type frpClientConfig struct {
	ServerAddr    string             `json:"serverAddr"`
	ServerPort    uint16             `json:"serverPort"`
	Auth          frpAuth            `json:"auth"`
	Transport     frpClientTransport `json:"transport"`
	LoginFailExit *bool              `json:"loginFailExit,omitempty"`
	Proxies       []frpProxyConfig   `json:"proxies"`
}

func renderFRPServer(c frpServerConfig) ([]byte, error) {
	return json.Marshal(c)
}

func renderFRPClient(c frpClientConfig) ([]byte, error) {
	return json.Marshal(c)
}
