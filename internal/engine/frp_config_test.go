package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestFRPNativeRoleConfig(t *testing.T) {
	auth := frpFileAuth("/private/frp/token")
	// Exact field choices are qualified through the installed native verifier;
	// this test protects separation of roles, reference-only credentials and
	// the explicit TLS choices (including false, rather than defaulting).
	server := frpServerConfig{
		BindAddr: "127.0.0.1", BindPort: 7000, ProxyBindAddr: "127.0.0.2",
		Auth: auth, Transport: frpServerTransport{TLS: frpServerTLS{Force: true,
			frpTLSFiles: frpTLSFiles{CertFile: "/private/frp/server.crt", KeyFile: "/private/frp/server.key"}}},
		AllowPorts: []frpPortRange{{Single: 9000}},
	}
	client := frpClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: 7000, Auth: auth,
		Transport: frpClientTransport{Protocol: "tcp", ConnectServerLocalIP: "127.0.0.3",
			TLS: frpClientTLS{Enable: false, ServerName: "frp.example", UseSystemCA: true}},
		Proxies: []frpProxyConfig{{Name: "echo", Type: "udp", LocalIP: "localhost", LocalPort: 8000, RemotePort: new(uint16(9000))}},
	}
	for _, tc := range []struct {
		name                string
		render              func() ([]byte, error)
		required, forbidden []string
	}{
		{"server", func() ([]byte, error) { return renderFRPServer(server) },
			[]string{`"proxyBindAddr":"127.0.0.2"`, `"force":true`, `"certFile":"/private/frp/server.crt"`, `"allowPorts":[{"single":9000}]`},
			[]string{`"serverAddr"`, `"proxies"`, `"useSystemCa"`}},
		{"client", func() ([]byte, error) { return renderFRPClient(client) },
			[]string{`"connectServerLocalIP":"127.0.0.3"`, `"enable":false`, `"serverName":"frp.example"`, `"useSystemCa":true`, `"type":"udp"`},
			[]string{`"bindAddr"`, `"allowPorts"`, `"force"`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.render()
			if err != nil || !json.Valid(raw) {
				t.Fatal("invalid native JSON projection", err)
			}
			s := string(raw)
			for _, x := range append(tc.required, `"method":"token"`, `"tokenSource":{"type":"file","file":{"path":"/private/frp/token"}}`) {
				if !strings.Contains(s, x) {
					t.Errorf("native field missing: %s", x)
				}
			}
			for _, x := range append(tc.forbidden, `"token":`) {
				if strings.Contains(s, x) {
					t.Errorf("unexpected native field: %s", x)
				}
			}
		})
	}
}

func TestFRPNativeLiteralData(t *testing.T) {
	c := frpClientConfig{ServerAddr: "example.invalid", ServerPort: 9000, Proxies: []frpProxyConfig{{Name: "literal-{{.Envs.FIXTURE}}-{{{", Type: "tcp", LocalIP: "127.0.0.1", LocalPort: 8000, RemotePort: new(uint16(9001))}}}
	raw, err := renderFRPClient(c)
	if err != nil || strings.Contains(string(raw), "{{") {
		t.Fatal("native template opener retained", err)
	}
	var decoded frpClientConfig
	if err = json.Unmarshal(raw, &decoded); err != nil || decoded.Proxies[0].Name != c.Proxies[0].Name {
		t.Fatal("literal value changed", err)
	}
}
