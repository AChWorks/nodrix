package engine

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exercise the managed projections on loopback. The shared case puts both
// virtual hosts on the control socket and delivers CONNECT to the backend.
func TestFRPReleaseRouting(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "dedicated", true: "shared_control_and_passthrough"}[shared], func(t *testing.T) {
			testFRPReleaseRouting(t, shared)
		})
	}
}

func testFRPReleaseRouting(t *testing.T, shared bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	serverBin, clientBin := frpReleaseBinaries(t, ctx)
	root := t.TempDir()
	sr, cr := frpFixtureMaterial(t, root, "routing")
	ep := frpFixtureNetwork(t)
	server, client := ep.resources("routing", sr, cr, false, false)
	s, c := server.FRP.Server, client.FRP.Client
	var held []net.Listener
	reserve := func() netip.AddrPort {
		t.Helper()
		ln, err := net.Listen("tcp4", s.ProxyBind+":0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		held = append(held, ln)
		return ln.Addr().(*net.TCPAddr).AddrPort()
	}
	web, tlsEntry := ep.control, ep.control
	if shared {
		s.ProxyBind = ep.control.Addr().String()
		// Ordinary TLS ClientHello now selects the HTTPS route. Mark the
		// encrypted FRP control connection with the native custom first byte.
		c.Options.DisableCustomTLSFirstByte = new(false)
	} else {
		web, tlsEntry = ep.entry, reserve()
	}
	mux := reserve()
	admin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held = append(held, admin)
	endpoint := admin.Addr().String()
	auth := frpWebCredentials{"observer", rand.Text()}
	credential, _ := json.Marshal(auth)
	if err = os.WriteFile(filepath.Join(root, "route-admin"), credential, 0600); err != nil {
		t.Fatal(err)
	}
	s.Registration = &protocol.FRPRegistrationConfig{Bind: endpoint, Credential: "route-admin"}
	c.ClientID = "route-client"
	s.Options = protocol.FRPServerOptions{
		VhostHTTPPort: web.Port(), VhostHTTPSPort: tlsEntry.Port(), VhostHTTPTimeout: new(int64(5)),
		TCPMuxHTTPConnectPort: mux.Port(), TCPMuxPassthrough: &shared, SubDomainHost: "apps.invalid",
	}
	receiver := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s %s %s", name, r.Host, r.URL.Path)
		}
	}
	api := httptest.NewServer(receiver("api"))
	defer api.Close()
	assets := httptest.NewServer(receiver("assets"))
	defer assets.Close()
	secure := httptest.NewTLSServer(receiver("tls"))
	defer secure.Close()
	// Send SNI from a real trusted test certificate, dialing only the
	// explicit loopback socket. No DNS, proxy environment or public CA.
	cert := secure.Certificate()
	if len(cert.DNSNames) == 0 {
		t.Fatal("test backend requires a DNS SAN")
	}
	sni := cert.DNSNames[0]
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	const host = "web.invalid"
	const tunnel = "tunnel.invalid"
	c.Proxies = []protocol.FRPProxy{
		{Name: "api", Protocol: "http", Backend: api.Listener.Addr().String(), Route: &protocol.FRPRoute{CustomDomains: []string{host}, Subdomain: "app", Locations: []string{"/api"}, HostHeaderRewrite: "private.invalid"}},
		{Name: "assets", Protocol: "http", Backend: assets.Listener.Addr().String(), Route: &protocol.FRPRoute{CustomDomains: []string{host}, Locations: []string{"/assets"}}},
		{Name: "secure", Protocol: "https", Backend: secure.Listener.Addr().String(), Route: &protocol.FRPRoute{CustomDomains: []string{sni}}},
		{Name: "tunnel", Protocol: "tcpmux", Backend: ep.backend.String(), Route: &protocol.FRPRoute{CustomDomains: []string{tunnel}}},
	}
	def, err := frpDefinition(server)
	if err != nil {
		t.Fatal(err)
	}
	controls := def.Server.controlBinds()
	serverFiles := publishFRPRelease(t, ctx, root, root, "", "server", serverBin, os.Getenv("NODRIX_TEST_FRPS_SHA256"), server)
	clientFiles := publishFRPRelease(t, ctx, root, root, "", "client", clientBin, os.Getenv("NODRIX_TEST_FRPC_SHA256"), client)
	ep.release()
	for _, ln := range held {
		_ = ln.Close()
	}
	proc, stopServer := startFRPRelease(t, ctx, root, "frps", serverBin, filepath.Join(serverFiles.dir, "config.json"))
	defer stopServer()
	checkListeners := func() {
		t.Helper()
		composedWait(ctx, t, func() bool {
			raw, err := exec.CommandContext(ctx, "ss", "-H", "-lntup").Output()
			if err != nil {
				t.Fatal(err)
			}
			inventory := readFRPSockets(string(raw), controls, proc.Process.Pid, nil, true, bindClaim("tcp", endpoint))
			ready, _ := frpSocketReadiness(inventory)
			return ready && len(inventory.Observed) == 0
		}, "shared listeners not exclusively owned by frps")
	}
	checkListeners()
	hc := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: sni}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request := func(url, host string, status int, body string) bool {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		resp, err := hc.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		got, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return err == nil && resp.StatusCode == status && (body == "" || string(got) == body)
	}
	base := "http://" + web.String()
	processStart, err := peerProcessStart(proc.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	identity := func() bool {
		start, e := peerProcessStart(proc.Process.Pid)
		return e == nil && start == processStart && verifyNativeProcess(proc.Process.Pid, serverBin, filepath.Join(serverFiles.dir, "config.json"), os.Getuid(), os.Getgid()) == nil
	}
	checkRoutes := func() {
		t.Helper()
		composedWait(ctx, t, func() bool { return request(base+"/api/item", host, 200, "api private.invalid /api/item") }, "HTTP host rewrite or prefix routing failed")
		composedWait(ctx, t, func() bool { return request(base+"/assets/item", host, 200, "assets web.invalid /assets/item") }, "HTTP second backend failed")
		composedWait(ctx, t, func() bool {
			return request(base+"/api/item", "app.apps.invalid", 200, "api private.invalid /api/item")
		}, "HTTP subdomain failed")
		composedWait(ctx, t, func() bool {
			return request("https://"+tlsEntry.String()+"/opaque", "different.invalid", 200, "tls different.invalid /opaque")
		}, "HTTPS SNI pass-through failed")
		composedWait(ctx, t, func() bool { return frpConnectEcho(ctx, mux, tunnel, shared, 200) }, "CONNECT payload failed")
		checkListeners()
		raw, err := exec.CommandContext(ctx, "ss", "-H", "-lntup").Output()
		if err != nil {
			t.Fatal(err)
		}
		listener := ListenerEvidence{State: "absent"}
		readOwnedListeners(string(raw), map[string]*ListenerEvidence{bindClaim("tcp", endpoint): &listener}, proc.Process.Pid)
		observer := frpRegistrationHTTP(ctx, endpoint, "ss", proc.Process.Pid, identity)
		defer observer.CloseIdleConnections()
		registry := captureFRPRegistration(ctx, observer, endpoint, auth, listener)
		if registry.State != "observed" || registry.Validate() != nil || len(registry.Proxies) != len(c.Proxies) {
			t.Fatal("registry unavailable", registry.State, registry.Reason, len(registry.Proxies))
		}
		for _, want := range c.Proxies {
			matched := false
			for _, got := range registry.Proxies {
				if got.Name == want.Name && got.Protocol == want.Protocol && got.ClientID == c.ClientID && got.Phase == "online" && got.RemotePort == nil && got.RouteSHA256 == want.Route.Digest() {
					matched = true
				}
			}
			if !matched {
				t.Fatal("native route did not match", want.Name)
			}
		}
	}
	start := func(label string) func() {
		_, stop := startFRPRelease(t, ctx, root, label, clientBin, filepath.Join(clientFiles.dir, "config.json"))
		return stop
	}
	stopClient := start("frpc")
	defer stopClient()
	checkRoutes()
	if !request(base+"/api/item", "unknown.invalid", 404, "") || !request(base+"/missing", host, 404, "") || !frpConnectEcho(ctx, mux, "unknown.invalid", false, 404) {
		t.Fatal("unknown domain, path or CONNECT destination not rejected")
	}
	stopClient()
	composedWait(ctx, t, func() bool {
		return request(base+"/api/item", host, 404, "") && frpConnectEcho(ctx, mux, tunnel, false, 404)
	}, "client exit did not withdraw routes")
	checkListeners()
	stopRecovered := start("frpc-reconnected")
	defer stopRecovered()
	checkRoutes()
	t.Logf("verified native route registration, HTTP path dispatch, subdomain, Host rewrite, HTTPS SNI, CONNECT echo, route misses, withdrawal and recovery with %d owned server sockets", len(controls))
}

// The echo fixture reflects the CONNECT request itself only in native
// passthrough mode. Require a fresh challenge after the handshake too.
func frpConnectEcho(ctx context.Context, addr netip.AddrPort, host string, passthrough bool, status int) bool {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	header := "CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n"
	if _, err = io.WriteString(conn, header); err != nil {
		return false
	}
	in := bufio.NewReader(conn)
	matches := func(want string) bool {
		buf := make([]byte, len(want))
		_, err := io.ReadFull(in, buf)
		return err == nil && string(buf) == want
	}
	if passthrough {
		if !matches(header) {
			return false
		}
	} else {
		resp, err := http.ReadResponse(in, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			return false
		}
		if status != http.StatusOK {
			return true
		}
	}
	challenge := rand.Text()
	_, err = io.WriteString(conn, challenge)
	return err == nil && matches(challenge)
}
