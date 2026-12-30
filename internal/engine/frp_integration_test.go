package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Qualify exact upstream binaries, native JSON, trust and separate
// TCP/UDP forwarding in an isolated unprivileged environment. This does NOT
// claim Journal/systemd, inter-node or managed ownership acceptance.
func TestFRPReleaseLoopback(t *testing.T) {
	testFRPReleaseLoopback(t, false, "")
}

func TestFRPReleaseSharedCertificate(t *testing.T) {
	testFRPReleaseLoopback(t, true, "")
}

func TestFRPReleaseControlTransports(t *testing.T) {
	for _, transport := range protocol.NativeFRPTransports() {
		t.Run(transport, func(t *testing.T) {
			testFRPReleaseLoopback(t, false, transport)
		})
	}
}

// Exercise both UDP control listeners alongside the primary TCP socket.
// Hold the ports until launch, as for the TCP control and service fixtures.
func configureFRPTransport(t *testing.T, transport string, s *protocol.FRPServer, c *protocol.FRPClient) func() {
	t.Helper()
	var held []net.PacketConn
	reserve := func() uint16 {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		held = append(held, pc)
		return netip.MustParseAddrPort(pc.LocalAddr().String()).Port()
	}
	s.Options = protocol.FRPServerOptions{
		KCPBindPort: reserve(), QUICBindPort: reserve(), UDPPacketSize: new(int64(2048)),
		QUICKeepalivePeriod: new(1), QUICMaxIdleTimeout: new(6), QUICMaxIncomingStreams: new(100),
		HeartbeatTimeout: new(int64(6)), MaxPoolCount: new(int64(2)), DetailedErrorsToClient: new(false),
	}
	c.Options = protocol.FRPClientOptions{
		Protocol: transport, WireProtocol: "v2", UDPPacketSize: new(int64(2048)),
		HeartbeatInterval: new(int64(1)), HeartbeatTimeout: new(int64(6)), PoolCount: new(1),
	}
	if transport == "kcp" || transport == "quic" {
		c.Server = net.JoinHostPort("127.0.0.1", strconv.Itoa(int(s.ControlPort(transport))))
		// The native QUIC dialer binds a wildcard socket. Do not assert TCP
		// local source semantics for the UDP-based transports.
		c.Source = ""
	}
	c.Proxies[0].Options = protocol.FRPProxyOptions{
		Enabled: new(true), UseEncryption: new(true), UseCompression: new(true),
		BandwidthLimit: "10MB", BandwidthLimitMode: "server",
		HealthCheckType: "tcp", HealthCheckInterval: new(2), HealthCheckTimeout: new(1), HealthCheckMaxFailed: new(2),
	}
	c.Proxies[1].Options = protocol.FRPProxyOptions{UseEncryption: new(true), UseCompression: new(false)}
	return func() {
		for _, pc := range held {
			_ = pc.Close()
		}
	}
}

func frpReleaseBinaries(t *testing.T, ctx context.Context) (string, string) {
	t.Helper()
	serverBin, clientBin := os.Getenv("NODRIX_TEST_FRPS_BINARY"), os.Getenv("NODRIX_TEST_FRPC_BINARY")
	if serverBin == "" && clientBin == "" {
		t.Skip("requires independently verified upstream FRP binaries")
	}
	for _, a := range []struct{ path, digest string }{
		{serverBin, os.Getenv("NODRIX_TEST_FRPS_SHA256")},
		{clientBin, os.Getenv("NODRIX_TEST_FRPC_SHA256")},
	} {
		if !filepath.IsAbs(a.path) || a.digest == "" {
			t.Fatal("exact absolute artifact and expected digest required")
		}
		f, err := os.Open(a.path)
		if err != nil {
			t.Fatal(err)
		}
		err = verifyArtifactDigest(ctx, f, a.digest)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		version, err := exec.CommandContext(ctx, a.path, "--version").Output()
		if err != nil {
			t.Fatal("native version read failed", err)
		}
		t.Logf("FRP artifact %s sha256=%s version=%s", filepath.Base(a.path), a.digest, strings.TrimSpace(string(version)))
	}
	return serverBin, clientBin
}

type frpPublishedRole struct {
	identity nativeInstanceIdentity
	layout   nativeFileLayout
	dir      string
	config   []byte
}

func publishFRPRelease(t *testing.T, ctx context.Context, root, credentials, certificateStore, name, bin, digest string, v protocol.Resource) frpPublishedRole {
	t.Helper()
	dir := filepath.Join(root, name)
	d, err := frpDefinition(v)
	if err != nil {
		t.Fatal(err)
	}
	raw, refs, err := d.render(dir)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	identity := nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: digest}
	layout := frpLayout(refs, uint32(os.Getegid()))
	if err := publishFRPFiles(identity, raw, refs, credentials, dir, os.Geteuid(), os.Getegid(), os.Getegid(), certificateStore); err != nil {
		t.Fatal(err)
	}
	if m, err := inspectFRPFiles(identity, raw, dir, uint32(os.Geteuid()), layout); err != nil || m == nil {
		t.Fatal("native protected publication not verified", err)
	}
	if err := exec.CommandContext(ctx, bin, "verify", "-c", filepath.Join(dir, "config.json")).Run(); err != nil {
		t.Fatal("native verify of published snapshot", err)
	}
	return frpPublishedRole{identity, layout, dir, raw}
}

func startFRPRelease(t *testing.T, ctx context.Context, root, name, bin, path string) (*exec.Cmd, func()) {
	t.Helper()
	f, e := os.OpenFile(filepath.Join(root, name+".log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, bin, "-c", path)
	cmd.Stdout, cmd.Stderr = f, f
	if e = cmd.Start(); e != nil {
		f.Close()
		t.Fatal(e)
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = f.Close() }) }
	t.Cleanup(stop)
	return cmd, stop
}

func testFRPReleaseLoopback(t *testing.T, shared bool, transport string) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	serverBin, clientBin := frpReleaseBinaries(t, ctx)
	root := t.TempDir()
	credentials := filepath.Join(root, "credentials")
	if err := os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	serverRefs, clientRefs := frpFixtureMaterial(t, credentials, "fixture")
	endpoints := frpFixtureNetwork(t)
	ctl, ent := endpoints.control, endpoints.entry
	serverSpec, clientSpec := endpoints.resources("fixture", serverRefs, clientRefs, true, false)
	if transport != "" {
		releaseUDP := configureFRPTransport(t, transport, serverSpec.FRP.Server, clientSpec.FRP.Client)
		release := endpoints.release
		endpoints.release = func() { releaseUDP(); release() }
	}
	if transport == "wss" {
		// The existing TLS endpoint unwraps WSS before frps sees WS.
		// No second TLS session exists inside those WebSocket frames.
		serverSpec.FRP.Server.ForceTLS = false
		ctl = frpTestTLSFrontend(t, ctx, ctl, credentials, serverRefs)
		clientSpec.FRP.Client.Server = ctl.String()
	}
	definition, err := frpDefinition(serverSpec)
	if err != nil {
		t.Fatal(err)
	}
	controls := definition.Server.controlBinds()
	certificateStore := ""
	if shared {
		certificateStore = filepath.Join(root, "certificates")
		cert, err := certificates.ReadSelected(filepath.Join(credentials, serverRefs.Certificate), false)
		if err != nil {
			t.Fatal(err)
		}
		key, err := certificates.ReadSelected(filepath.Join(credentials, serverRefs.Key), true)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
		m, err := certificates.Publish(ctx, certificateStore, cert, key, []string{frpFixtureServerName})
		if err != nil {
			t.Fatal(err)
		}
		serverSpec.FRP.Server.TLS.Certificate, serverSpec.FRP.Server.TLS.Key = m.Generation, m.Generation
		t.Log("selected shared TLS generation", m.Generation)
	}
	var cli frpClientConfig
	config := func(name, bin string, raw []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		path := write(name+".json", raw)
		if err := exec.CommandContext(ctx, bin, "verify", "-c", path).Run(); err != nil {
			t.Fatalf("%s native verify failed: %v", name, err)
		}
		return path
	}
	serverFiles := publishFRPRelease(t, ctx, root, credentials, certificateStore, "server", serverBin, os.Getenv("NODRIX_TEST_FRPS_SHA256"), serverSpec)
	clientFiles := publishFRPRelease(t, ctx, root, credentials, certificateStore, "client", clientBin, os.Getenv("NODRIX_TEST_FRPC_SHA256"), clientSpec)
	serverConfig, clientConfig := filepath.Join(serverFiles.dir, "config.json"), filepath.Join(clientFiles.dir, "config.json")
	// Original provisioner references are removed: actual startup, reconnect
	// and retirement must operate on exact independently owned snapshots.
	for _, name := range []string{serverRefs.Token, serverRefs.Certificate, serverRefs.Key} {
		if err := os.Remove(filepath.Join(credentials, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Negative native authentication tests use the exact published client
	// configuration and alter only their selected test value.
	if err := json.Unmarshal(clientFiles.config, &cli); err != nil {
		t.Fatal(err)
	}
	// A valid literal proxy name is deliberately hostile to Go template
	// parsing. Prove the native pre-parser rejects raw JSON while the
	// managed JSON projection already passed actual native verification.
	unescaped, err := json.Marshal(cli)
	if err != nil {
		t.Fatal(err)
	}
	unescapedPath := write("unescaped-fixture.json", unescaped)
	rawTemplateErr, err := exec.CommandContext(ctx, clientBin, "verify", "-c", unescapedPath).CombinedOutput()
	if err == nil || !bytes.Contains(rawTemplateErr, []byte("fixtureLiteral")) || ctx.Err() != nil {
		t.Fatal("expected native template interpretation of unescaped JSON was not demonstrated", err)
	}
	t.Log("native raw-JSON template interpretation reproduced; literal managed encoding verified")
	var raw []byte
	var out []byte
	var e error
	endpoints.release()
	start := func(name, bin, path string) (*exec.Cmd, func()) {
		t.Helper()
		return startFRPRelease(t, ctx, root, name, bin, path)
	}
	server, stopServer := start("frps", serverBin, serverConfig)
	defer stopServer()
	ss, err := exec.LookPath("ss")
	if err != nil {
		t.Fatal(err)
	}
	waitListeners := func(present, absent []string) {
		t.Helper()
		var lastConflict string
		for ctx.Err() == nil {
			raw, e := exec.CommandContext(ctx, ss, "-H", "-lntup").Output()
			if e != nil {
				t.Fatal(e)
			}
			expected := map[string]*ListenerEvidence{}
			for _, claim := range append(append([]string(nil), present...), absent...) {
				expected[claim] = &ListenerEvidence{State: "absent"}
			}
			complete, conflict := readOwnedListeners(string(raw), expected, server.Process.Pid)
			ok := complete && conflict == ""
			for _, claim := range present {
				ok = ok && expected[claim].State == "verified"
			}
			for _, claim := range absent {
				ok = ok && expected[claim].State == "absent"
			}
			if ok {
				sockets := readFRPSockets(string(raw), controls, server.Process.Pid, frpReservationClaims(*definition.Server), true)
				if ready, _ := frpSocketReadiness(sockets); !ready || len(sockets.Observed) != len(present)-len(controls) {
					t.Fatal("native control/proxy inventory mismatch", sockets)
				}
				return
			}
			// A socket can disappear or appear while ss resolves process
			// ownership. Never count an unknown/conflicting snapshot as
			// success, but retry observation during lifecycle transitions.
			lastConflict = conflict
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("native listener identity not verified", lastConflict)
	}
	var controlClaims []string
	for _, control := range controls {
		controlClaims = append(controlClaims, control.claim())
	}
	proxyClaims := []string{bindClaim("tcp", ent.String()), bindClaim("udp", ent.String())}
	allClaims := append(append([]string(nil), controlClaims...), proxyClaims...)
	waitListeners(controlClaims, proxyClaims)
	client, stopClient := start("frpc", clientBin, clientConfig)
	defer stopClient()
	waitListeners(allClaims, nil)
	if clientSpec.FRP.Client.Source != "" {
		// Verify the real client chose the explicitly configured local source.
		connections, err := exec.CommandContext(ctx, ss, "-H", "-ntp").Output()
		if err != nil {
			t.Fatal(err)
		}
		sourceOK := false
		for _, line := range strings.Split(string(connections), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 || !strings.Contains(line, "pid="+strconv.Itoa(client.Process.Pid)+",") {
				continue
			}
			local, e := netip.ParseAddrPort(f[3])
			if e == nil && local.Addr().String() == "127.0.0.3" && f[4] == ctl.String() {
				sourceOK = true
				break
			}
		}
		if !sourceOK {
			t.Fatal("explicit client source not observed")
		}
	}
	payload := make([]byte, 64*1024)
	if _, err = rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	// Reuse the existing exact TCP and UDP echo helper, which checks bytes,
	// not mere connection success, through the independently owned listeners.
	verifyNativeForwardingEcho(t, ctx, "FRP", "4", ent.String(), payload)
	// The same executable/config/UID/GID check used by Backhaul must
	// verify actual FRP processes. A different configuration or role
	// binary is not ownership evidence even with the correct PID.
	for _, proc := range []struct {
		pid                  int
		bin, config, foreign string
	}{
		{server.Process.Pid, serverBin, serverConfig, clientBin},
		{client.Process.Pid, clientBin, clientConfig, serverBin},
	} {
		if e := verifyNativeProcess(proc.pid, proc.bin, proc.config, os.Getuid(), os.Getgid()); e != nil {
			t.Fatal("native FRP process identity", e)
		}
		if e := verifyNativeProcess(proc.pid, proc.foreign, proc.config, os.Getuid(), os.Getgid()); e == nil {
			t.Fatal("foreign native binary accepted")
		}
		if e := verifyNativeProcess(proc.pid, proc.bin, unescapedPath, os.Getuid(), os.Getgid()); e == nil {
			t.Fatal("foreign native configuration accepted")
		}
	}
	t.Log("native FRP executable/configuration/UID/GID, control/proxy bind and TCP/UDP receiver echo verified")
	stopClient()
	waitListeners(controlClaims, proxyClaims)
	t.Log("client exit releases both proxy listeners while control listeners remain owned")
	_, stopReconnected := start("frpc-reconnected", clientBin, clientConfig)
	defer stopReconnected()
	waitListeners(allClaims, nil)
	verifyNativeForwardingEcho(t, ctx, "FRP reconnect", "4", ent.String(), payload)
	stopReconnected()
	waitListeners(controlClaims, proxyClaims)
	if transport != "" {
		// The default and shared certificate fixtures below also test negative
		// authentication, dynamic allocation, and exact snapshot retirement.
		t.Logf("FRP %s wire v2 forwarding recovered with both UDP control listeners retained", transport)
		return
	}
	// Bracket the invalid-name attempt with the exact same native config
	// and correct name, holding the server, token and login behavior fixed.
	// Some FRP releases obscure TLS errors as a mux session shutdown;
	// distinguish that diagnostic from an explicit x509 error and require
	// successful payload controls on either side (never accept exit alone).
	exit := true
	control := cli
	control.LoginFailExit = &exit
	raw, err = renderFRPClient(control)
	controlPath := config("tls-control", clientBin, raw, err)
	checkControl := func(name string) {
		t.Helper()
		_, stop := start(name, clientBin, controlPath)
		defer stop()
		waitListeners(allClaims, nil)
		verifyNativeForwardingEcho(t, ctx, "FRP TLS control", "4", ent.String(), payload)
		stop()
		waitListeners(controlClaims, proxyClaims)
	}
	checkControl("tls-control-before")
	wrong := control
	wrong.Transport.TLS.ServerName = "wrong.test.invalid"
	raw, err = renderFRPClient(wrong)
	wrongPath := config("wrong-name", clientBin, raw, err)
	for attempt := 0; attempt < 2; attempt++ {
		// Native error text is checked locally, never printed.
		wrongCmd := exec.CommandContext(ctx, clientBin, "-c", wrongPath)
		out, e = wrongCmd.CombinedOutput()
		explicit := bytes.Contains(out, []byte("x509:"))
		muxShutdown := bytes.Contains(out, []byte("login to the server failed: session shutdown."))
		if e == nil || (!explicit && !muxShutdown) || ctx.Err() != nil {
			t.Fatalf("wrong TLS identity not rejected with expected native diagnostic: %v; refused=%t reset=%t EOF=%t timeout=%t", e, bytes.Contains(out, []byte("connection refused")), bytes.Contains(out, []byte("connection reset")), bytes.Contains(out, []byte("EOF")), bytes.Contains(out, []byte("timeout")))
		}
		waitListeners(controlClaims, proxyClaims)
		checkControl("tls-control-after-" + strconv.Itoa(attempt))
		if explicit {
			t.Log("wrong TLS identity rejected with explicit x509 diagnostic and successful control")
		} else {
			t.Log("wrong TLS identity rejected in controlled native comparison; mux masks certificate-specific diagnostic")
		}
	}
	wrong = cli
	wrong.Auth = frpFileAuth(write("wrong-token", []byte("not-the-fixture-token")))
	// Native omission and explicit exit both terminate on an invalid token
	// with the selected release. Do not infer this from a JSON field.
	for _, choice := range []struct {
		name  string
		value *bool
	}{{"omitted", nil}, {"exit", &exit}} {
		wrong.LoginFailExit = choice.value
		raw, err = renderFRPClient(wrong)
		wrongTokenPath := config("wrong-token-"+choice.name, clientBin, raw, err)
		out, e = exec.CommandContext(ctx, clientBin, "-c", wrongTokenPath).CombinedOutput()
		if e == nil || !bytes.Contains(out, []byte("token in login doesn't match token from configuration")) || ctx.Err() != nil {
			t.Fatal("incorrect token did not produce a native authentication failure", choice.name, e)
		}
		waitListeners(controlClaims, proxyClaims)
	}
	t.Log("FRP_NATIVE_LOGIN_DEFAULT_PASS omitted and explicit exit reject wrong token without proxy registration")
	// Exercise native allocation (remotePort=0) within the explicit single-port reservation.
	dynamic := cli
	dynamic.Proxies = append([]frpProxyConfig(nil), cli.Proxies...)
	for i := range dynamic.Proxies {
		dynamic.Proxies[i].RemotePort = new(uint16)
	}
	raw, err = renderFRPClient(dynamic)
	dynamicPath := config("dynamic-client", clientBin, raw, err)
	_, stopDynamic := start("frpc-dynamic", clientBin, dynamicPath)
	defer stopDynamic()
	waitListeners(allClaims, nil)
	socketsRaw, err := exec.CommandContext(ctx, ss, "-H", "-lntup").Output()
	if err != nil {
		t.Fatal(err)
	}
	sockets := readFRPSockets(string(socketsRaw), controls, server.Process.Pid, frpReservationClaims(*definition.Server), true)
	for _, key := range proxyClaims {
		found := false
		for _, observed := range sockets.Observed {
			if observed.Bind == key && observed.Reserved {
				found = true
			}
		}
		if !found {
			t.Fatal("allocated proxy socket not independently observed in reservation", key, sockets)
		}
	}
	verifyNativeForwardingEcho(t, ctx, "FRP dynamic allocation", "4", ent.String(), payload)
	stopDynamic()
	waitListeners(controlClaims, proxyClaims)
	stopServer()
	for _, f := range []frpPublishedRole{clientFiles, serverFiles} {
		m, err := inspectFRPFiles(f.identity, f.config, f.dir, uint32(os.Geteuid()), f.layout)
		if err != nil || m == nil {
			t.Fatal("owned stopped snapshot unavailable", err)
		}
		if err = beginFRPRemoval(*m, f.dir, uint32(os.Geteuid()), f.layout); err != nil {
			t.Fatal(err)
		}
		if err = finishFRPRemoval(f.identity, f.dir, uint32(os.Geteuid()), f.layout); err != nil {
			t.Fatal(err)
		}
		if err = confirmNativeAbsence(f.dir, uint32(os.Geteuid()), syncDir); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("published protected material snapshots survived original reference removal and exact retirement")
}

// frps accepts WS, not WSS. Model a separately administered TLS endpoint
// on loopback, with the same CA checks as the other client fixtures.
func frpTestTLSFrontend(t *testing.T, ctx context.Context, dst netip.AddrPort, dir string, refs frpMaterialRefs) netip.AddrPort {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, refs.Certificate), filepath.Join(dir, refs.Key))
	if err != nil {
		t.Fatal(err)
	}
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				out, err := (&net.Dialer{}).DialContext(ctx, "tcp4", dst.String())
				if err != nil {
					return
				}
				defer out.Close()
				go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}
