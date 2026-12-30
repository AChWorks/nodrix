package engine

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPProjectionClaims(t *testing.T) {
	server := protocol.Resource{Engine: "frp", Instance: "srv", FRP: &protocol.FRP{Credential: "token", Server: &protocol.FRPServer{Control: "127.0.0.1:7000", ProxyBind: "127.0.0.2", AllowPorts: []protocol.FRPPortRange{{Start: 9000, End: 9100}, {Start: 65535, End: 65535}}, ForceTLS: true}}}
	d, err := frpDefinition(server)
	if err != nil || d.Server.BindPort != 7000 || d.Server.ProxyBindAddr != "127.0.0.2" || d.Server.AllowPorts[0] != (frpPortRange{Start: 9000, End: 9100}) || d.Server.AllowPorts[1].Single != 65535 {
		t.Fatal("native mapping", d, err)
	}
	want := []string{"tcp:127.0.0.1:7000", "tcp-range:127.0.0.2:9000-9100", "udp-range:127.0.0.2:9000-9100", "tcp:127.0.0.2:65535", "udp:127.0.0.2:65535"}
	if got := (FRP{}).Claims(server); !reflect.DeepEqual(got, want) {
		t.Fatal("compact claims", got)
	}
	server.FRP.Server.AllowPorts = nil
	if got := (FRP{}).Claims(server); !reflect.DeepEqual(got, want[:1]) {
		t.Fatal("unreserved server acquired proxy claims", got)
	}
	client := protocol.Resource{Engine: "frp", Instance: "cli", FRP: &protocol.FRP{Credential: "token", Client: &protocol.FRPClient{Server: "[2001:db8::1]:7000", Source: "10.8.1.1", EnableTLS: true, ServerName: "fixture.invalid", Proxies: []protocol.FRPProxy{{Name: "literal-{{name}}", Protocol: "udp", Backend: "127.0.0.1:53", RemotePort: 0}}}}}
	d, err = frpDefinition(client)
	if err != nil || d.Client.ServerAddr != "2001:db8::1" || d.Client.LoginFailExit != nil || d.Client.Proxies[0].RemotePort == nil || *d.Client.Proxies[0].RemotePort != 0 || d.Client.Transport.ConnectServerLocalIP != "10.8.1.1" {
		t.Fatal("native client projection", err)
	}
	raw, _, err := d.render(t.TempDir())
	if err != nil || strings.Contains(string(raw), "{{") || strings.Contains(string(raw), "loginFailExit") {
		t.Fatal("literal native projection failed", err)
	}
	var native frpClientConfig
	if err = json.Unmarshal(raw, &native); err != nil || native.Proxies[0].Name != client.FRP.Client.Proxies[0].Name {
		t.Fatal("native intent lost", err)
	}
	if got := (FRP{}).Claims(client); len(got) != 0 {
		t.Fatal("client acquired server claims", got)
	}
	if err = (FRP{}).Ensure(context.Background(), client); err == nil || !IsNoEffect(err) {
		t.Fatal("unconfigured role admitted effect", err)
	}
}
func TestFRPBindIntervalOverlap(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"tcp-range:127.0.0.1:1-65535", "tcp:127.0.0.1:65535", true},
		{"tcp-range:127.0.0.1:9000-9100", "tcp-range:127.0.0.1:9100-9200", true},
		{"tcp-range:127.0.0.1:9000-9100", "tcp-range:127.0.0.1:9101-9200", false},
		{"tcp-range:127.0.0.1:9000-9100", "tcp:127.0.0.2:9000", false},
		{"tcp-range:[::]:9000-9100", "tcp:127.0.0.2:9100", true},
		{"tcp-range:[::]:9000-9100", "udp:127.0.0.2:9100", false},
		{"udp-range:[2001:db8::1]:9000-9100", "udp:[::]:9099", true},
		{"udp-range:[::ffff:127.0.0.1]:9000-9100", "udp:127.0.0.1:9099", true},
		{"udp-range:[::]:0-9100", "udp:127.0.0.1:9099", false},
	} {
		if got := BindClaimsOverlap(tc.a, tc.b); got != tc.want || BindClaimsOverlap(tc.b, tc.a) != tc.want {
			t.Fatal(tc, got)
		}
	}
}

func TestFRPObservedListenersNotClaims(t *testing.T) {
	raw := "tcp LISTEN 0 128 127.0.0.1:7000 0.0.0.0:* users:((\"frps\",pid=123,fd=3))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8000 0.0.0.0:* users:((\"frps\",pid=123,fd=4))\n" +
		"udp UNCONN 0 0 127.0.0.2:8001 0.0.0.0:* users:((\"frps\",pid=123,fd=5))\n" +
		"tcp LISTEN 0 128 127.0.0.2:9000 0.0.0.0:* users:((\"frps\",pid=123,fd=6))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8002 0.0.0.0:* users:((\"other\",pid=456,fd=7))\n" +
		"udp UNCONN 0 0 127.0.0.2:8003 0.0.0.0:* users:((\"frps\",pid=123,fd=8),(\"other\",pid=456,fd=9))\n" +
		"tcp LISTEN 0 128 127.0.0.2:8004 0.0.0.0:*\n"
	controls := (frpServerConfig{BindAddr: "127.0.0.1", BindPort: 7000}).controlBinds()
	r := readFRPSockets(raw, controls, 123, []string{"tcp-range:127.0.0.2:8000-8005", "udp-range:127.0.0.2:8000-8005"}, true)
	if !r.Complete || r.Control.State != "verified" || len(r.Observed) != 3 {
		t.Fatal(r)
	}
	for _, s := range r.Observed {
		if s.Reserved != (s.Bind != "tcp:127.0.0.2:9000") {
			t.Fatal(s)
		}
	}
	unreserved := readFRPSockets(raw, controls, 123, nil, true)
	for _, s := range unreserved.Observed {
		if s.Reserved {
			t.Fatal("native socket became a reservation", s)
		}
	}
	partial := readFRPSockets(raw+"broken\n", controls, 123, nil, true)
	if ok, _ := frpSocketReadiness(partial); ok {
		t.Fatal("partial inventory qualified")
	}
}

func TestFRPNativeTransportOptions(t *testing.T) {
	server := &protocol.FRPServer{Control: "127.0.0.1:7000"}
	client := &protocol.FRPClient{Server: "127.0.0.1:7000", EnableTLS: true, Proxies: []protocol.FRPProxy{
		{Name: "echo", Protocol: "tcp", Backend: "localhost:9000"},
	}}
	render := func(s *protocol.FRPServer, c *protocol.FRPClient) string {
		t.Helper()
		d, err := frpDefinition(protocol.Resource{Engine: "frp", Instance: "test", FRP: &protocol.FRP{Credential: "token", Server: s, Client: c}})
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := d.render("/private")
		if err != nil || strings.Contains(string(raw), "{{") {
			t.Fatal("literal render failed", err)
		}
		return string(raw)
	}
	// Published snapshots are digest-bound. Empty nested objects, changes to
	// field order and omission of the old explicit TCP default all matter.
	const auth = `"auth":{"method":"token","tokenSource":{"type":"file","file":{"path":"/private/token"}}}`
	const serverPrefix = `{"bindAddr":"127.0.0.1","bindPort":7000,"proxyBindAddr":"127.0.0.1",` + auth
	const clientPrefix = `{"serverAddr":"127.0.0.1","serverPort":7000,` + auth
	const proxy = `{"name":"echo","type":"tcp","localIP":"localhost","localPort":9000,"remotePort":0`
	if got := render(server, nil); got != serverPrefix+`,"transport":{"tls":{"force":false}}}` {
		t.Fatal("legacy server snapshot changed", got)
	}
	if got := render(nil, client); got != clientPrefix+`,"transport":{"protocol":"tcp","tls":{"enable":true}},"proxies":[`+proxy+`}]}` {
		t.Fatal("legacy client snapshot changed", got)
	}

	server.Options = protocol.FRPServerOptions{
		KCPBindPort: 7000, QUICBindPort: 7001, TCPMux: new(false), TCPMuxKeepaliveInterval: new(int64(25)),
		TCPKeepalive: new(int64(-1)), MaxPoolCount: new(int64(6)), HeartbeatTimeout: new(int64(35)),
		QUICKeepalivePeriod: new(3), QUICMaxIdleTimeout: new(21), QUICMaxIncomingStreams: new(128),
		UDPPacketSize: new(int64(2048)), MaxPortsPerClient: new(int64(0)), UserConnTimeout: new(int64(12)), DetailedErrorsToClient: new(false),
	}
	client.Options = protocol.FRPClientOptions{
		Protocol: "kcp", WireProtocol: "v2", DialServerTimeout: new(int64(9)), DialServerKeepalive: new(int64(-1)),
		PoolCount: new(2), TCPMux: new(false), TCPMuxKeepaliveInterval: new(int64(25)),
		HeartbeatInterval: new(int64(5)), HeartbeatTimeout: new(int64(31)),
		QUICKeepalivePeriod: new(4), QUICMaxIdleTimeout: new(22), QUICMaxIncomingStreams: new(129),
		DisableCustomTLSFirstByte: new(false), UDPPacketSize: new(int64(2048)),
	}
	client.Proxies[0].Options = protocol.FRPProxyOptions{
		Enabled: new(false), UseEncryption: new(true), UseCompression: new(false),
		BandwidthLimit: "2MB", BandwidthLimitMode: "client", ProxyProtocolVersion: "v1",
		HealthCheckType: "http", HealthCheckTimeout: new(2), HealthCheckMaxFailed: new(3), HealthCheckInterval: new(4),
		HealthCheckPath: "/status/{{literal}}",
	}
	client.Proxies = append(client.Proxies, protocol.FRPProxy{Name: "other", Protocol: "udp", Backend: "localhost:9001"})
	check := func(got, want string) {
		t.Helper()
		var a, b any
		if json.Unmarshal([]byte(got), &a) != nil || json.Unmarshal([]byte(want), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("unexpected FRP native options\ngot %s\nwant %s", got, want)
		}
	}
	check(render(server, nil), serverPrefix+`,
        "kcpBindPort":7000,"quicBindPort":7001,"udpPacketSize":2048,"maxPortsPerClient":0,
        "userConnTimeout":12,"detailedErrorsToClient":false,
        "transport":{"tls":{"force":false},"tcpMux":false,"tcpMuxKeepaliveInterval":25,"tcpKeepalive":-1,
        "maxPoolCount":6,"heartbeatTimeout":35,"quic":{"keepalivePeriod":3,"maxIdleTimeout":21,"maxIncomingStreams":128}}}`)
	check(render(nil, client), clientPrefix+`,
        "udpPacketSize":2048,"transport":{"protocol":"kcp","wireProtocol":"v2","dialServerTimeout":9,
        "dialServerKeepalive":-1,"poolCount":2,"tcpMux":false,"tcpMuxKeepaliveInterval":25,
        "heartbeatInterval":5,"heartbeatTimeout":31,"tls":{"enable":true,"disableCustomTLSFirstByte":false},
        "quic":{"keepalivePeriod":4,"maxIdleTimeout":22,"maxIncomingStreams":129}},
        "proxies":[`+proxy+`,"enabled":false,
        "transport":{"useEncryption":true,"useCompression":false,"bandwidthLimit":"2MB","bandwidthLimitMode":"client","proxyProtocolVersion":"v1"},
        "healthCheck":{"type":"http","timeoutSeconds":2,"maxFailed":3,"intervalSeconds":4,"path":"/status/{{literal}}"}},
        {"name":"other","type":"udp","localIP":"localhost","localPort":9001,"remotePort":0}]}`)
}

func TestFRPUDPControlListeners(t *testing.T) {
	server := protocol.Resource{Engine: "frp", Instance: "test", FRP: &protocol.FRP{Credential: "token", Server: &protocol.FRPServer{
		Control: "127.0.0.1:7000", Options: protocol.FRPServerOptions{KCPBindPort: 7000, QUICBindPort: 7001},
		Registration: &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:7002", Credential: "admin"},
		AllowPorts:   []protocol.FRPPortRange{{Start: 8000, End: 8100}},
	}}}
	claims := (FRP{}).Claims(server)
	want := []string{"tcp:127.0.0.1:7000", "udp:127.0.0.1:7000", "udp:127.0.0.1:7001", "tcp:127.0.0.1:7002", "tcp-range:127.0.0.1:8000-8100", "udp-range:127.0.0.1:8000-8100"}
	if !reflect.DeepEqual(claims, want) {
		t.Fatal("control, registration or reservation claims", claims)
	}
	d, err := frpDefinition(server)
	if err != nil {
		t.Fatal(err)
	}
	const tcp = "tcp LISTEN 0 128 127.0.0.1:7000 0.0.0.0:* users:((\"frps\",pid=123,fd=3))\n"
	const kcp = "udp UNCONN 0 0 127.0.0.1:7000 0.0.0.0:* users:((\"frps\",pid=123,fd=4))\n"
	const quic = "udp UNCONN 0 0 127.0.0.1:7001 0.0.0.0:* users:((\"frps\",pid=123,fd=5))\n"
	const admin = "tcp LISTEN 0 128 127.0.0.1:7002 0.0.0.0:* users:((\"frps\",pid=123,fd=6))\n"
	const proxy = "udp UNCONN 0 0 127.0.0.1:8000 0.0.0.0:* users:((\"frps\",pid=123,fd=7))\n"
	for _, tc := range []struct {
		raw, state, reason string
		count              uint32
	}{
		{tcp + kcp + quic, "verified", "", 3},
		{tcp + kcp, "partial", "quic_control_absent", 2},
		{tcp + quic, "partial", "kcp_control_absent", 2},
		{kcp + quic, "partial", "tcp_control_absent", 2},
		{tcp + quic + strings.Replace(kcp, "pid=123", "pid=456", 1), "conflict", "kcp_foreign_or_shared_owner", 2},
		{tcp + kcp + strings.Split(quic, " users:")[0] + "\n", "unknown", "quic_owner_unverified", 2},
	} {
		r := readFRPSockets(tc.raw+admin+proxy, d.Server.controlBinds(), 123, frpReservationClaims(*d.Server), true, claims[3])
		ready, _ := frpSocketReadiness(r)
		if !r.Complete || ready != (tc.state == "verified") || r.Control.State != tc.state || r.Control.Reason != tc.reason || r.Control.ExpectedPorts != 3 || r.Control.ObservedPorts != tc.count {
			t.Fatal("control ownership", tc, r)
		}
		if len(r.Observed) != 1 || !r.Observed[0].Reserved || r.Observed[0].Bind != "udp:127.0.0.1:8000" {
			t.Fatal("control or registration counted as proxy", r)
		}
	}
}

func TestFRPNativeRoutingProjection(t *testing.T) {
	render := func(f protocol.FRP) string {
		t.Helper()
		f.Credential = "token"
		d, err := frpDefinition(protocol.Resource{Engine: "frp", Instance: "routes", FRP: &f})
		if err != nil {
			t.Fatal(err)
		}
		raw, _, err := d.render("/private")
		if err != nil || strings.Contains(string(raw), "{{") {
			t.Fatal("route projection", err)
		}
		return string(raw)
	}
	server := render(protocol.FRP{Server: &protocol.FRPServer{Control: "127.0.0.1:7000", Options: protocol.FRPServerOptions{
		VhostHTTPPort: 8000, VhostHTTPSPort: 8001, VhostHTTPTimeout: new(int64(15)),
		TCPMuxHTTPConnectPort: 8002, TCPMuxPassthrough: new(false), SubDomainHost: "apps.invalid",
	}}})
	for _, want := range []string{`"vhostHTTPPort":8000`, `"vhostHTTPSPort":8001`, `"vhostHTTPTimeout":15`,
		`"tcpmuxHTTPConnectPort":8002`, `"tcpmuxPassthrough":false`, `"subDomainHost":"apps.invalid"`} {
		if !strings.Contains(server, want) {
			t.Error("missing native server field", want)
		}
	}
	client := render(protocol.FRP{Client: &protocol.FRPClient{Server: "127.0.0.1:7000", Proxies: []protocol.FRPProxy{
		{Name: "web", Protocol: "http", Backend: "localhost:8000", Route: &protocol.FRPRoute{CustomDomains: []string{"a.invalid", "b.invalid"}, Subdomain: "app", Locations: []string{"/api", "/{{literal}}"}, HostHeaderRewrite: "backend.invalid"}},
		{Name: "tls", Protocol: "https", Backend: "localhost:8001", Route: &protocol.FRPRoute{Subdomain: "tls"}},
		{Name: "connect", Protocol: "tcpmux", Backend: "localhost:8002", Route: &protocol.FRPRoute{CustomDomains: []string{"tunnel.invalid"}}},
		{Name: "dynamic", Protocol: "tcp", Backend: "localhost:8003"},
	}}})
	var got struct{ Proxies []any }
	var want []any
	if err := json.Unmarshal([]byte(client), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`[
		{"name":"web","type":"http","localIP":"localhost","localPort":8000,"customDomains":["a.invalid","b.invalid"],"subdomain":"app","locations":["/api","/{{literal}}"],"hostHeaderRewrite":"backend.invalid"},
		{"name":"tls","type":"https","localIP":"localhost","localPort":8001,"subdomain":"tls"},
		{"name":"connect","type":"tcpmux","localIP":"localhost","localPort":8002,"customDomains":["tunnel.invalid"],"multiplexer":"httpconnect"},
		{"name":"dynamic","type":"tcp","localIP":"localhost","localPort":8003,"remotePort":0}
	]`), &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Proxies, want) {
		t.Fatal("native route fields", got.Proxies)
	}
}

func TestFRPRouteListeners(t *testing.T) {
	s := &protocol.FRPServer{Control: "127.0.0.1:7000", ProxyBind: "127.0.0.2", Options: protocol.FRPServerOptions{
		VhostHTTPPort: 7000, VhostHTTPSPort: 7001, TCPMuxHTTPConnectPort: 7002,
	}}
	v := protocol.Resource{Engine: "frp", Instance: "routes", FRP: &protocol.FRP{Credential: "token", Server: s}}
	want := []string{"tcp:127.0.0.1:7000", "tcp:127.0.0.2:7000", "tcp:127.0.0.2:7001", "tcp:127.0.0.2:7002"}
	if got := (FRP{}).Claims(v); !reflect.DeepEqual(got, want) {
		t.Fatal("server route claims", got)
	}
	d, err := frpDefinition(v)
	if err != nil {
		t.Fatal(err)
	}
	const owned = " 0.0.0.0:* users:((\"frps\",pid=123,fd=3))\n"
	const control = "tcp LISTEN 0 128 127.0.0.1:7000" + owned
	const web = "tcp LISTEN 0 128 127.0.0.2:7000" + owned
	const tls = "tcp LISTEN 0 128 127.0.0.2:7001" + owned
	const mux = "tcp LISTEN 0 128 127.0.0.2:7002" + owned
	for _, tc := range []struct{ raw, state string }{
		{control + web + tls + mux, "verified"},
		{control + tls + mux, "partial"},
		{control + web + mux, "partial"},
		{control + web + tls, "partial"},
		{control + web + tls + strings.Replace(mux, "pid=123", "pid=456", 1), "conflict"},
		{control + web + mux + strings.Split(tls, " users:")[0] + "\n", "unknown"},
	} {
		r := readFRPSockets(tc.raw, d.Server.controlBinds(), 123, nil, true)
		ready, _ := frpSocketReadiness(r)
		if ready != (tc.state == "verified") || r.Control.State != tc.state || r.Control.ExpectedPorts != 4 || len(r.Observed) != 0 {
			t.Fatal("route listener ownership", tc.state, r)
		}
	}
	s.ProxyBind = ""
	s.Options.VhostHTTPSPort = 7000
	if got := (FRP{}).Claims(v); !reflect.DeepEqual(got, []string{"tcp:127.0.0.1:7000", "tcp:127.0.0.1:7002"}) {
		t.Fatal("shared route claims", got)
	}
	d, err = frpDefinition(v)
	if err != nil {
		t.Fatal(err)
	}
	r := readFRPSockets(control+strings.Replace(mux, "127.0.0.2", "127.0.0.1", 1), d.Server.controlBinds(), 123, nil, true)
	if ready, _ := frpSocketReadiness(r); !ready || r.Control.ExpectedPorts != 2 || len(r.Observed) != 0 {
		t.Fatal("shared socket ownership", r)
	}

	// FRP defaults a blank control address to 0.0.0.0 before comparing
	// literal addresses. Other wildcard spellings overlap but do not mux.
	s.Control, s.ProxyBind = ":7000", "0.0.0.0"
	if got := (FRP{}).Claims(v); !reflect.DeepEqual(got, []string{"tcp:[::]:7000", "tcp:[::]:7002"}) {
		t.Fatal("shared default bind", got)
	}
	s.ProxyBind = "::"
	if _, err := frpDefinition(v); err == nil {
		t.Fatal("different native wildcard addresses shared a socket")
	}
}
