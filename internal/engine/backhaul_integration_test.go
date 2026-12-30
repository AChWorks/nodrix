package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Deliberately unprivileged, loopback-only qualification of the actual
// upstream release and the same config renderer used by the native adapter.
// It is not a deployed systemd or inter-node credential acceptance test.
func TestBackhaulReleaseLoopback(t *testing.T) {
	t.Run("numeric", func(t *testing.T) { testBackhaulReleaseLoopback(t, "numeric", protocol.BackhaulTCP) })
	t.Run("hostname", func(t *testing.T) { testBackhaulReleaseLoopback(t, "hostname", protocol.BackhaulTCP) })
}

// Each implemented transport uses the production renderer,
// native release process and native listener evidence on loopback.
func TestBackhaulReleaseBasicTransports(t *testing.T) {
	for _, transport := range protocol.NativeBackhaulTransports() {
		if transport == protocol.BackhaulTCP {
			continue // existing TCP fixture covers both numeric and hostname
		}
		t.Run(transport, func(t *testing.T) {
			testBackhaulReleaseLoopback(t, "numeric", transport)
		})
	}
}

func TestBackhaulReleaseBlankClient(t *testing.T) {
	for _, transport := range protocol.NativeBackhaulTransports() {
		t.Run(transport, func(t *testing.T) { testBackhaulReleaseLoopback(t, "blank-client", transport) })
	}
}

// Use real native process pairs, independent loopback mapping binds,
// an address-qualified range and the native bare-port backend shorthand.
// Explicitly skip upstream host-wide tuning in this isolated traffic test.
func TestBackhaulReleaseNativeMappings(t *testing.T) {
	for _, transport := range protocol.NativeBackhaulTransports() {
		t.Run(transport, func(t *testing.T) { testBackhaulReleaseLoopback(t, "native-mappings", transport) })
	}
}

// Qualify actual TLS transports using a generation from the shared
// certificate provisioner rather than fixture-specific flat files.
func TestBackhaulReleaseSharedCertificate(t *testing.T) {
	for _, mode := range []string{protocol.BackhaulWSS, protocol.BackhaulWSSMux} {
		t.Run(mode, func(t *testing.T) { testBackhaulReleaseLoopback(t, "shared-certificate", mode) })
	}
}

// Exercise native IPv6 control and entry independently of the destination
// grammar. Backhaul v0.7.2's ResolveRemoteAddr cannot parse literal IPv6
// backend endpoints (it splits on ":"). First use an IPv4 backend, then a
// hostname resolving to the actual IPv6-only receiver. All listeners use
// existing loopback addresses; no addresses or system settings are changed.
func TestBackhaulReleaseIPv6Loopback(t *testing.T) {
	for _, transport := range protocol.NativeBackhaulTransports() {
		t.Run(transport, func(t *testing.T) {
			t.Run("ipv4-backend", func(t *testing.T) { testBackhaulReleaseLoopback(t, "ipv6", transport) })
			t.Run("hostname-ipv6-backend", func(t *testing.T) { testBackhaulReleaseLoopback(t, "ipv6-hostname-backend", transport) })
		})
	}
}

// Wildcard sockets are deliberately not opened on the shared Dev host.
// This fixture must run in an explicitly isolated network namespace with
// only loopback connectivity; the guard is test-only, never runtime policy.
func TestBackhaulReleaseWildcardIsolated(t *testing.T) {
	if os.Getenv("NODRIX_TEST_BACKHAUL_ISOLATED_WILDCARD") != "1" {
		t.Skip("requires an authorized loopback-only network namespace")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatal("cannot establish isolated network fixture", err)
	}
	loopbackUp := false
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			loopbackUp = loopbackUp || iface.Flags&net.FlagUp != 0
			continue
		}
		// Linux may instantiate default inactive GRE/IPIP interfaces even
		// in a fresh namespace. They must have no addresses and be down.
		addrs, err := iface.Addrs()
		if err != nil || len(addrs) != 0 || iface.Flags&net.FlagUp != 0 {
			t.Fatalf("refusing wildcard test with non-loopback connectivity on %s", iface.Name)
		}
	}
	if !loopbackUp {
		t.Fatal("isolated test requires an active loopback")
	}
	testBackhaulReleaseLoopback(t, "wildcard", protocol.BackhaulTCP)
}

func backhaulFixtureRange(t *testing.T, host string) (uint16, func()) {
	t.Helper()
	for attempt := 0; attempt < 30; attempt++ {
		first, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		port := first.Addr().(*net.TCPAddr).Port
		if port >= 65535 {
			first.Close()
			continue
		}
		second, err := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(port+1)))
		if err != nil {
			first.Close()
			continue
		}
		p1, err := net.ListenPacket("udp4", first.Addr().String())
		if err != nil {
			first.Close()
			second.Close()
			continue
		}
		p2, err := net.ListenPacket("udp4", second.Addr().String())
		if err != nil {
			first.Close()
			second.Close()
			p1.Close()
			continue
		}
		return uint16(port), func() { first.Close(); second.Close(); p1.Close(); p2.Close() }
	}
	t.Fatal("unable to reserve consecutive fixture ports")
	return 0, func() {}
}

func bhFixturePtr[T any](v T) *T { return &v }

func testBackhaulReleaseLoopback(t *testing.T, profile, transport string) {
	bin := os.Getenv("NODRIX_TEST_BACKHAUL_BINARY")
	if bin == "" {
		t.Skip("requires an independently verified upstream Backhaul binary")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("absolute artifact path required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	family, host := "4", "127.0.0.1"
	backendFamily, backendHost := family, host
	if profile == "ipv6" || profile == "ipv6-hostname-backend" {
		family, host = "6", "::1"
	}
	if profile == "ipv6-hostname-backend" {
		backendFamily, backendHost = family, host
	}
	backend, e := net.Listen("tcp"+backendFamily, net.JoinHostPort(backendHost, "0"))
	if e != nil {
		t.Fatal(e)
	}
	defer backend.Close()
	udpBackend, e := net.ListenPacket("udp"+backendFamily, backend.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer udpBackend.Close()
	go func() {
		for {
			c, e := backend.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, e := udpBackend.ReadFrom(buf)
			if e != nil {
				return
			}
			_, _ = udpBackend.WriteTo(buf[:n], addr)
		}
	}()
	control, e := net.Listen("tcp"+family, net.JoinHostPort(host, "0"))
	if e != nil {
		t.Fatal(e)
	}
	entry, e := net.Listen("tcp"+family, net.JoinHostPort(host, "0"))
	if e != nil {
		control.Close()
		t.Fatal(e)
	}
	ctlAddr, entryAddr := control.Addr().String(), entry.Addr().String()
	control.Close()
	entry.Close()
	// Per-test fixture material never leaves the isolated process context,
	// command arguments, or logs. No real deployment credentials are used.
	var nonce [32]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		t.Fatal(e)
	}
	token := hex.EncodeToString(nonce[:])
	srv := protocol.Resource{Engine: "backhaul", Instance: "server-fixture", Backhaul: &protocol.Backhaul{Role: "server", Transport: transport, Tunnel: ctlAddr, Entry: entryAddr, Backend: backend.Addr().String(), Credential: "fixture", UDP: transport == protocol.BackhaulTCP}}
	cli := protocol.Resource{Engine: "backhaul", Instance: "client-fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: transport, Tunnel: ctlAddr, Credential: "fixture"}}
	if profile == "blank-client" {
		cli.Backhaul.Native = &protocol.BackhaulNativeConfig{}
	}
	if profile == "ipv6-hostname-backend" {
		// Select an existing name that resolves exclusively to IPv6 loopback.
		// A dual-stack localhost name can select IPv4 in the upstream resolver.
		var name string
		for _, candidate := range []string{"ip6-localhost", "ip6-loopback", "localhost"} {
			ips, err := net.LookupIP(candidate)
			if err != nil || len(ips) == 0 {
				continue
			}
			onlyIPv6Loopback := true
			for _, ip := range ips {
				if ip.To4() != nil || !ip.Equal(net.IPv6loopback) {
					onlyIPv6Loopback = false
				}
			}
			if onlyIPv6Loopback {
				name = candidate
				break
			}
		}
		if name == "" {
			t.Skip("no existing IPv6-only loopback hostname; hostname backend not qualified")
		}
		_, backendPort, _ := net.SplitHostPort(backend.Addr().String())
		srv.Backhaul.Backend = net.JoinHostPort(name, backendPort)
		t.Logf("selected existing IPv6-only backend hostname %s", name)
	} else if profile == "hostname" {
		// Only the existing OS loopback hostname is used. The controller
		// address, entry listener and synthetic backend remain local.
		_, ctlPort, _ := net.SplitHostPort(ctlAddr)
		_, backendPort, _ := net.SplitHostPort(backend.Addr().String())
		cli.Backhaul.Tunnel = net.JoinHostPort("localhost", ctlPort)
		srv.Backhaul.Backend = net.JoinHostPort("localhost", backendPort)
	} else if profile == "wildcard" {
		_, ctlPort, _ := net.SplitHostPort(ctlAddr)
		_, entryPort, _ := net.SplitHostPort(entryAddr)
		srv.Backhaul.Tunnel = net.JoinHostPort("0.0.0.0", ctlPort)
		srv.Backhaul.Entry = net.JoinHostPort("::", entryPort)
	}
	var extraTargets []string
	if profile == "native-mappings" {
		// A separate loopback address allows the same-port mapping to
		// target the existing receiver on 127.0.0.1 without self-collision.
		startPort, release := backhaulFixtureRange(t, "127.0.0.2")
		defer release()
		backendPort := backend.Addr().(*net.TCPAddr).Port
		for int(startPort) == backendPort || int(startPort)+1 == backendPort {
			release()
			startPort, release = backhaulFixtureRange(t, "127.0.0.2")
			defer release()
		}
		rangeBind := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), startPort).String()
		rangeEnd := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.2"), startPort+1).String()
		samePort := net.JoinHostPort("127.0.0.2", strconv.Itoa(backendPort))
		srv.Backhaul.Entry, srv.Backhaul.Backend = "", ""
		srv.Backhaul.Native = &protocol.BackhaulNativeConfig{
			Mappings: []protocol.BackhaulMapping{
				{Bind: entryAddr, Backend: backend.Addr().String()},
				{Bind: rangeBind, EndPort: startPort + 1, Backend: strconv.Itoa(backendPort)},
				{Bind: samePort},
			},
			Options: protocol.BackhaulOptions{SkipOptz: bhFixturePtr(true), LogLevel: bhFixturePtr("warn"), ChannelSize: bhFixturePtr(32), Heartbeat: bhFixturePtr(5)},
		}
		cli.Backhaul.Native = &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{
			SkipOptz: bhFixturePtr(true), LogLevel: bhFixturePtr("warn"), ConnectionPool: bhFixturePtr(4), RetryInterval: bhFixturePtr(1), DialTimeout: bhFixturePtr(3), AggressivePool: bhFixturePtr(false),
		}}
		for _, cfg := range []*protocol.Backhaul{srv.Backhaul, cli.Backhaul} {
			if transport != protocol.BackhaulUDP {
				cfg.Native.Options.Nodelay = bhFixturePtr(true)
				cfg.Native.Options.Keepalive = bhFixturePtr(20)
			}
			if transport == protocol.BackhaulTCPMux || transport == protocol.BackhaulWSMux || transport == protocol.BackhaulWSSMux {
				cfg.Native.Options.MuxVersion = bhFixturePtr(2)
				cfg.Native.Options.MuxFrameSize = bhFixturePtr(16384)
				if cfg.Role == protocol.BackhaulServer {
					cfg.Native.Options.MuxCon = bhFixturePtr(2)
				}
			}
		}
		extraTargets = []string{rangeBind, rangeEnd, samePort}
		release()
	}
	root := t.TempDir()
	credentials := filepath.Join(root, "credentials")
	if e = os.Mkdir(credentials, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(credentials, "fixture"), []byte(token), 0600); e != nil {
		t.Fatal(e)
	}
	certificateStore := ""
	if native, _ := protocol.BackhaulProfile(transport); native.TLS {
		if profile == "shared-certificate" || family == "6" {
			certificateStore = filepath.Join(root, "certificates")
			cert, key, err := certificates.SelfSigned([]string{host, "localhost"}, time.Hour, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			defer clear(key)
			m, err := certificates.Publish(ctx, certificateStore, cert, key, []string{host})
			if err != nil {
				t.Fatal(err)
			}
			srv.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: m.Generation, Key: m.Generation}
			t.Log("selected shared TLS generation", m.Generation)
		} else {
			writeBackhaulFixtureTLS(t, credentials)
			srv.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: "certificate", Key: "key"}
		}
	}
	start := func(v protocol.Resource) *exec.Cmd {
		t.Helper()
		dir := filepath.Join(root, v.Instance)
		uid, gid := os.Geteuid(), os.Getegid()
		identity := backhaulIdentity(v, protocol.Digest([]byte("loopback binary")))
		files, e := backhaulInstanceFiles(identity, v, credentials, dir, uint32(uid), certificateStore)
		if e != nil {
			t.Fatal(e)
		}
		if e = publishNativeInstance(dir, uid, gid, gid, files); e != nil {
			t.Fatal(e)
		}
		if m, e := readNativeInstance(identity, dir, uint32(uid), backhaulLayout(v, uint32(gid))); e != nil || m == nil {
			t.Fatal("published instance cannot be verified", e)
		}
		file := filepath.Join(dir, "config.toml")
		log, e := os.CreateTemp(root, v.Instance+"-log-*")
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, bin, "-c", file)
		cmd.Stdout = log
		cmd.Stderr = log
		if e = cmd.Start(); e != nil {
			log.Close()
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = log.Close() })
		return cmd
	}
	server := start(srv)
	start(cli)
	payload := make([]byte, 64*1024)
	if _, e = rand.Read(payload); e != nil {
		t.Fatal(e)
	}
	targets := []struct{ network, address string }{{family, entryAddr}}
	for _, endpoint := range extraTargets {
		targets = append(targets, struct{ network, address string }{"4", endpoint})
	}
	if profile == "wildcard" {
		// Qualification of each reachable address family is separate.
		// An absent IPv6 loopback capability does not make IPv4 invalid.
		l, err := net.Listen("tcp6", "[::1]:0")
		if err == nil {
			l.Close()
			_, port, _ := net.SplitHostPort(entryAddr)
			targets = append(targets, struct{ network, address string }{"6", net.JoinHostPort("::1", port)})
		} else {
			t.Logf("IPv6 loopback unavailable; IPv6 entry not qualified: %v", err)
		}
	}
	native, ok := protocol.BackhaulProfile(transport)
	if !ok {
		t.Fatal("missing transport profile")
	}
	for _, target := range targets {
		if native.EntryTCP {
			verifyNativeTCPForwardingEcho(t, ctx, "Backhaul "+transport, target.network, target.address, payload)
		}
		if native.EntryUDP || native.AcceptUDP && srv.Backhaul.UDP {
			verifyNativeUDPForwardingEcho(t, ctx, "Backhaul "+transport, target.network, target.address, payload)
		}
	}
	// Check real native listener output with the same parser used by the
	// systemd adapter, without treating listener presence as payload proof.
	ss, err := exec.LookPath("ss")
	if err != nil {
		t.Fatal("ss is needed for the native listener qualification", err)
	}
	raw, err := exec.CommandContext(ctx, ss, "-H", "-lntup").Output()
	if err != nil {
		t.Fatal(err)
	}
	reading, ok, detail := readBackhaulListeners(string(raw), srv, server.Process.Pid)
	if !ok || !strings.Contains(detail, "control and entry listeners verified") {
		t.Fatal("actual socket readback:", detail)
	}
	if !reading.Complete || reading.Control.State != "verified" || !reading.Control.OwnedMatch {
		t.Fatalf("actual typed control evidence: %+v", reading)
	}
	check := func(ev ListenerEvidence, required bool) {
		t.Helper()
		if required && (ev.State != "verified" || !ev.OwnedMatch) || !required && (ev.State != "not_applicable" || ev.OwnedMatch) {
			t.Fatalf("incorrect native listener applicability: %+v (required=%t)", ev, required)
		}
	}
	check(reading.EntryTCP, native.EntryTCP)
	check(reading.EntryUDP, native.EntryUDP || native.AcceptUDP && srv.Backhaul.UDP)
	if native.TunnelUDP {
		if reading.TunnelUDP == nil {
			t.Fatal("missing native UDP tunnel evidence")
		}
		check(*reading.TunnelUDP, true)
	} else if reading.TunnelUDP != nil {
		t.Fatal("unexpected UDP tunnel")
	}
	if profile == "native-mappings" {
		wantEntries := 3
		if native.AcceptUDP && srv.Backhaul.UDP {
			wantEntries = 6
		}
		if len(reading.Entries) != wantEntries {
			t.Fatalf("mapping evidence count %d, want %d", len(reading.Entries), wantEntries)
		}
		for _, entry := range reading.Entries {
			if entry.Listener.State != "verified" || !entry.Listener.OwnedMatch {
				t.Fatalf("native mapping readback incomplete: %+v", entry)
			}
			if entry.Listener.ExpectedPorts != 0 && entry.Listener.ExpectedPorts != entry.Listener.ObservedPorts {
				t.Fatalf("native range not fully observed: %+v", entry)
			}
		}
	}
	t.Logf("actual %s native listener readback: %+v", transport, reading)

}

func verifyNativeForwardingEcho(t *testing.T, ctx context.Context, engineName, family, entryAddr string, payload []byte) {
	t.Helper()
	verifyNativeTCPForwardingEcho(t, ctx, engineName, family, entryAddr, payload)
	verifyNativeUDPForwardingEcho(t, ctx, engineName, family, entryAddr, payload)
}

func verifyNativeTCPForwardingEcho(t *testing.T, ctx context.Context, engineName, family, entryAddr string, payload []byte) {
	t.Helper()
	var tcpOK bool
	for ctx.Err() == nil {
		c, e := net.DialTimeout("tcp"+family, entryAddr, 300*time.Millisecond)
		if e == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, e = c.Write(payload)
			got := make([]byte, len(payload))
			if e == nil {
				_, e = io.ReadFull(c, got)
			}
			c.Close()
			if e == nil && bytes.Equal(got, payload) {
				tcpOK = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !tcpOK {
		t.Fatal("TCP echo did not return exact payload")
	}
	t.Logf("actual %s TCP%s entry receiver echo verified %d bytes in both directions", engineName, family, len(payload))
}
func verifyNativeUDPForwardingEcho(t *testing.T, ctx context.Context, engineName, family, entryAddr string, payload []byte) {
	t.Helper()
	packet := payload[:1024]
	udp, e := net.Dial("udp"+family, entryAddr)
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	var udpOK bool
	for ctx.Err() == nil {
		_ = udp.SetDeadline(time.Now().Add(time.Second))
		if _, e = udp.Write(packet); e != nil {
			continue
		}
		got := make([]byte, len(packet)+1)
		n, e := udp.Read(got)
		if e == nil && bytes.Equal(got[:n], packet) {
			udpOK = true
			break
		}
	}
	if !udpOK {
		t.Fatal("UDP echo did not return exact datagram")
	}
	t.Logf("actual %s UDP%s entry receiver echo verified %d bytes in both directions", engineName, family, len(packet))
}
