package agent

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/net/dns/dnsmessage"
)

func probeSpec(kind string, addr net.Addr) evidence.NativeProbeSpec {
	a := netip.MustParseAddrPort(addr.String())
	return evidence.NativeProbeSpec{ID: "fixture-probe", Kind: kind, Layer: "reachability", Address: a.Addr().String(), Port: a.Port()}
}
func measure(t *testing.T, p evidence.NativeProbeSpec, timeout time.Duration) evidence.ProbeEvidence {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	v := captureProbe(ctx, "node-a", "epoch-a", p, "")
	if err := v.ValidateReport(); err != nil {
		t.Fatalf("invalid acquisition: %v: %+v", err, v)
	}
	return v
}
func requireProbeOutcome(t *testing.T, v evidence.ProbeEvidence, want string) {
	t.Helper()
	if v.Outcome != want {
		t.Fatalf("expected %s, got %s %s/%s", want, v.Outcome, v.Stage, v.Reason)
	}
}

func TestNativeProbeTCPHTTPAndBinding(t *testing.T) {
	var redirected atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:1/should-not-follow", 302)
			return
		}
		if r.URL.Path == "/unexpected" {
			w.WriteHeader(503)
			return
		}
		if r.URL.Path == "/should-not-follow" {
			redirected.Store(true)
		}
		if r.Host != "fixture.invalid:"+serverPort(r.Host) {
			w.WriteHeader(400)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	p := probeSpec("tcp", server.Listener.Addr())
	p.BindAddress = "127.0.0.1"
	v := measure(t, p, time.Second)
	requireProbeOutcome(t, v, "success")
	if !v.Connected || netip.MustParseAddrPort(v.LocalEndpoint).Addr().String() != p.BindAddress {
		t.Fatal("actual source not observed", v)
	}
	p.BindAddress = "198.18.0.1"
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unavailable")
	if v.Stage != "binding" || v.Connected {
		t.Fatal("binding error treated as target evidence", v)
	}
	p.BindAddress = ""
	p.Interface = "missing-iface"
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unavailable")
	if v.Stage != "binding" {
		t.Fatal("interface binding failure not identified", v)
	}
	p.Interface = ""
	p.Kind = "http"
	p.Host = "fixture.invalid"
	p.Path = "/"
	p.ExpectedStatus = 204
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "success")
	if v.HTTPStatus != 204 || !v.Connected || v.Stage != "http" {
		t.Fatal(v)
	}
	p.Path = "/unexpected"
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unexpected_response")
	if v.HTTPStatus != 503 || v.Reason != "http_status_mismatch" || !v.Connected {
		t.Fatal(v)
	}
	p.Path = "/redirect"
	p.ExpectedStatus = 302
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "success")
	if v.HTTPStatus != 302 || redirected.Load() {
		t.Fatal("unexpected redirect behavior", v)
	}
	server.Close()
	p = probeSpec("tcp", server.Listener.Addr())
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "refused")
	if v.Connected || v.Stage != "connect" {
		t.Fatal(v)
	}
}
func serverPort(s string) string { _, p, _ := net.SplitHostPort(s); return p }

func TestNativeProbeTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	p := probeSpec("tls", server.Listener.Addr())
	v := measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unexpected_response")
	if v.Reason != "tls_verification_failed" || !v.Connected || v.Stage != "tls" {
		t.Fatal(v)
	}
	// Fresh subprocess has an isolated explicitly trusted CA, no insecure
	// TLS setting and no modification of host trust or existing tests.
	cert, err := x509.ParseCertificate(server.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	file := filepath.Join(root, "ca.pem")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestProbeTrustedTLSChild$", "-test.v")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+file, "SSL_CERT_DIR="+root, "NODRIX_TEST_TLS_PROBE_ENDPOINT="+server.Listener.Addr().String())
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("trusted native TLS fixture: %v\n%s", err, raw)
	}
}
func TestProbeTrustedTLSChild(t *testing.T) {
	endpoint := os.Getenv("NODRIX_TEST_TLS_PROBE_ENDPOINT")
	if endpoint == "" {
		t.Skip("isolated trust fixture")
	}
	a, err := net.ResolveTCPAddr("tcp4", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	p := probeSpec("tls", a)
	v := measure(t, p, 2*time.Second)
	requireProbeOutcome(t, v, "success")
	p.Kind = "https"
	p.ExpectedStatus = 204
	v = measure(t, p, 2*time.Second)
	requireProbeOutcome(t, v, "success")
	if v.HTTPStatus != 204 {
		t.Fatal(v)
	}
}

func TestNativeProbeUDPEcho(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := probeSpec("udp_echo", pc.LocalAddr())
	done := make(chan error, 1)
	go func() {
		var b [128]byte
		for i := 0; i < 3; i++ {
			n, a, e := pc.ReadFrom(b[:])
			if e != nil {
				done <- e
				return
			}
			switch i {
			case 0:
				_, e = pc.WriteTo(b[:n], a)
			case 1:
				_, e = pc.WriteTo([]byte("different"), a)
			}
			if e != nil {
				done <- e
				return
			}
		}
		done <- nil
	}()
	v := measure(t, p, time.Second)
	requireProbeOutcome(t, v, "success")
	if v.Connected || v.LocalEndpoint == "" {
		t.Fatal(v)
	}
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unexpected_response")
	v = measure(t, p, 100*time.Millisecond)
	requireProbeOutcome(t, v, "timeout")
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
func TestNativeProbeDNS(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	pc, err := net.ListenPacket("udp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := probeSpec("dns", pc.LocalAddr())
	p.Host = "fixture.example"
	p.DNSQuery = "A"
	response := func(raw []byte, truncate, wrongID, unrelated bool) ([]byte, error) {
		var req dnsmessage.Message
		if err := req.Unpack(raw); err != nil {
			return nil, err
		}
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: req.ID, Response: true, Truncated: truncate}, Questions: req.Questions}
		if wrongID {
			m.ID++
		}
		if !truncate {
			name := req.Questions[0].Name
			if unrelated {
				name, _ = dnsmessage.NewName("unrelated.example.")
			}
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 5}}}}
		}
		return m.Pack()
	}
	udpDone := make(chan error, 1)
	tcpDone := make(chan error, 1)
	go func() {
		var buf [1024]byte
		for i := 0; i < 3; i++ {
			n, a, e := pc.ReadFrom(buf[:])
			if e != nil {
				udpDone <- e
				return
			}
			b, e := response(buf[:n], i == 0, i == 1, i == 2)
			if e == nil {
				_, e = pc.WriteTo(b, a)
			}
			if e != nil {
				udpDone <- e
				return
			}
		}
		udpDone <- nil
	}()
	go func() {
		c, e := l.Accept()
		if e != nil {
			tcpDone <- e
			return
		}
		defer c.Close()
		var size [2]byte
		if _, e = io.ReadFull(c, size[:]); e != nil {
			tcpDone <- e
			return
		}
		raw := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, e = io.ReadFull(c, raw); e != nil {
			tcpDone <- e
			return
		}
		b, e := response(raw, false, false, false)
		if e == nil {
			_, e = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
		}
		tcpDone <- e
	}()
	v := measure(t, p, time.Second)
	requireProbeOutcome(t, v, "success")
	if !v.Connected || v.DNSRCode == nil || *v.DNSRCode != 0 || v.DNSAnswers != 1 {
		t.Fatal(v)
	}
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unexpected_response")
	if v.Reason != "dns_response_invalid" {
		t.Fatal(v)
	}
	v = measure(t, p, time.Second)
	requireProbeOutcome(t, v, "unexpected_response")
	if v.DNSAnswers != 0 || v.Reason != "dns_answer_unqualified" {
		t.Fatal(v)
	}
	if e := <-udpDone; e != nil {
		t.Fatal(e)
	}
	if e := <-tcpDone; e != nil {
		t.Fatal(e)
	}
}

func TestNativeProbeICMPAndCancellation(t *testing.T) {
	if _, err := exec.LookPath("ping"); err == nil {
		p := evidence.NativeProbeSpec{ID: "local-icmp", Kind: "icmp", Layer: "reachability", Address: "127.0.0.1", Interface: "lo"}
		v := measure(t, p, time.Second)
		// An unavailable native permission/tool is a distinct outcome, not
		// target failure. The representative Linux validation requires success.
		if v.Outcome != "success" && v.Outcome != "unavailable" {
			t.Fatal(v)
		}
		if os.Getenv("NODRIX_REQUIRE_NATIVE_PING") == "1" {
			requireProbeOutcome(t, v, "success")
		}
		t.Log("native ICMP loopback:", v.Outcome, v.Reason)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := evidence.NativeProbeSpec{ID: "cancel-probe", Kind: "tcp", Layer: "reachability", Address: "127.0.0.1", Port: 1}
	v := captureProbe(ctx, "node-a", "epoch-a", p, "")
	requireProbeOutcome(t, v, "canceled")
	if v.ValidateReport() != nil || v.Connected {
		t.Fatal(v)
	}
}

func TestNativeICMPBindingContract(t *testing.T) {
	ping, err := exec.LookPath("ping")
	required := os.Getenv("NODRIX_REQUIRE_NATIVE_PING") == "1"
	if err != nil {
		if required {
			t.Fatal(err)
		}
		t.Skip("native ping unavailable")
	}
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, address, source, device string }{
		{"ipv4_interface", "127.0.0.1", "", "lo"},
		{"ipv4_source", "127.0.0.1", "127.0.0.1", ""},
		{"ipv4_combined", "127.0.0.1", "127.0.0.1", "lo"},
		{"ipv6_interface", "::1", "", "lo"},
		{"ipv6_source", "::1", "0:0:0:0:0:0:0:1", ""},
		{"ipv6_combined", "::1", "::1", "lo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := evidence.NativeProbeSpec{ID: "bound-icmp", Kind: "icmp", Layer: "reachability", Address: tc.address, BindAddress: tc.source, Interface: tc.device}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			v := captureProbe(ctx, "node-a", "epoch-a", p, ping)
			if v.ValidateReport() != nil || v.LocalEndpoint != "" {
				t.Fatal("invalid ICMP report", v)
			}
			if required {
				requireProbeOutcome(t, v, "success")
			} else if v.Outcome != "success" && v.Outcome != "unavailable" {
				t.Fatal(v)
			}
			t.Log("native configured ICMP:", v.Outcome, v.Stage, v.Reason)
		})
	}
	p := evidence.NativeProbeSpec{ID: "bound-icmp", Kind: "icmp", Layer: "reachability", Address: "127.0.0.1"}
	// IP-looking interface token previously allowed ping to reinterpret it.
	for _, name := range []string{"127.0.0.1", "no-probe-iface"} {
		p.Interface = name
		v := measure(t, p, time.Second)
		if v.Outcome != "unavailable" || v.Stage != "binding" || v.Reason != "icmp_interface_unavailable" {
			t.Fatal("interface silently substituted", v)
		}
	}
	p.Interface = "lo"
	p.BindAddress = "192.0.2.254"
	v := measure(t, p, time.Second)
	if v.Outcome != "unavailable" || v.Stage != "binding" {
		t.Fatal("unavailable source misclassified", v)
	}
	p.Address = "fe80::1%lo"
	p.BindAddress = "fe80::2%" + strconv.Itoa(iface.Index)
	args, target, reason := icmpBinding(p)
	if reason != "" || target != "fe80::1%lo" || strings.Join(args, " ") != "-I lo -I fe80::2" {
		t.Fatal("scoped binding aliases", args, target, reason)
	}
	p.BindAddress = "fe80::2%no-probe-iface"
	if _, _, reason = icmpBinding(p); reason != "icmp_scope_unavailable" {
		t.Fatal(reason)
	}
	p.BindAddress = "fe80::2"
	for _, other := range mustInterfaces(t) {
		if other.Index != iface.Index {
			p.Address = "fe80::1%" + other.Name
			if _, _, reason = icmpBinding(p); reason != "icmp_scope_conflict" {
				t.Fatal("scope override", reason)
			}
			break
		}
	}
	// Verify alias normalization only when actual observed interface matches.
	raw := &net.TCPAddr{IP: net.ParseIP("fe80::2"), Port: 1234, Zone: "lo"}
	if got := observedProbeEndpoint(raw, "fe80::2%"+strconv.Itoa(iface.Index)); got != "[fe80::2%"+strconv.Itoa(iface.Index)+"]:1234" {
		t.Fatal(got)
	}
	if got := observedProbeEndpoint(raw, "fe80::2%no-probe-iface"); got != raw.String() {
		t.Fatal("unverified scope normalized", got)
	}

	// Local synthetic executable fixtures exercise the exact invocation
	// contract without host permission changes or external traffic.
	root := t.TempDir()
	custom := filepath.Join(root, "custom-ping")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(custom, []byte("#!/bin/sh\n"+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	p.Address, p.BindAddress, p.Interface = "127.0.0.1", "", "lo"
	run := func() evidence.ProbeEvidence {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		return captureProbe(ctx, "node-a", "epoch-a", p, custom)
	}
	write("exit 0\n")
	v = run()
	if v.Outcome != "unavailable" || v.Reason != "icmp_binding_tool_unqualified" {
		t.Fatal("unsupported executable claimed binding", v)
	}
	p.Interface = ""
	requireProbeOutcome(t, run(), "success") // preserve custom unbound behavior
	p.Interface = "lo"
	write("if [ \"$1\" = -V ]; then printf 'ping from iputils fixture\n'; exit 0; fi\nprintf 'SO_BINDTODEVICE: Operation not permitted\n' >&2\nexit 2\n")
	v = run()
	if v.Outcome != "unavailable" || v.Stage != "binding" || v.Reason != "icmp_native_binding_failed" {
		t.Fatal(v)
	}
	if err = os.Remove(custom); err != nil {
		t.Fatal(err)
	}
	v = run()
	if v.Outcome != "unavailable" || v.Stage != "binding" {
		t.Fatal(v)
	}
}
func mustInterfaces(t *testing.T) []net.Interface {
	t.Helper()
	v, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestReachabilitySchedulerAndSpool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, _, bh, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "probe-spool"), 1<<20)
	defer sp.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := probeSpec("tcp", l.Addr())
	config := &ReachabilitySelection{Parallelism: 2}
	for _, id := range []string{"a", "b", "c"} {
		p.ID = id
		config.Probes = append(config.Probes, ProbeSchedule{Spec: p, Interval: "1h"})
	}
	// This deadline also bounds unrelated SQLite reads in step. Wait for
	// actual expiry below without requiring a 25ms journal round trip.
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{BackhaulRuntime: true, Reachability: config})
	if err != nil {
		t.Fatal(err)
	}
	anchor := protocol.SourceAnchor("fixture-before")
	j.sourceAnchor.Store(&anchor)
	entered := make(chan string, 3)
	release := make(chan struct{})
	defer close(release)
	c.probes.observe = func(ctx context.Context, node, epoch string, p evidence.NativeProbeSpec, ping string) evidence.ProbeEvidence {
		entered <- p.ID
		<-release
		return captureProbe(ctx, node, epoch, p, ping)
	}
	after, _, _, err := c.step(ctx, bh.Key())
	if err != nil || after != "probe:a" {
		t.Fatal(after, err)
	}
	after, _, _, err = c.step(ctx, after)
	if err != nil || after != "probe:b" {
		t.Fatal(after, err)
	}
	for range 2 {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if len(c.probes.active) != 2 {
		t.Fatal("parallelism not honored")
	}
	deadline := c.probes.active["probe:a"].ctx.Done()
	select {
	case <-deadline:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for range 8 {
		next, _, _, err := c.step(ctx, after)
		if err != nil || protocol.TelemetryKind(next) == protocol.TelemetryProbe || len(c.probes.active) != 2 {
			t.Fatal("blocked or duplicated active measurement", next, err)
		}
		after = next
	}
	cancel()
	if _, _, _, err = c.step(ctx, after); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestReachabilityNativePublication(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, _, _, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "probe-spool"), 1<<20)
	defer sp.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p := probeSpec("tcp", l.Addr())
	no := false
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, Reachability: &ReachabilitySelection{Probes: []ProbeSchedule{{Spec: p, Interval: "1h"}}}})
	if err != nil {
		t.Fatal(err)
	}
	anchor := protocol.SourceAnchor("fixture-before")
	j.sourceAnchor.Store(&anchor)
	after, _, _, err := c.step(ctx, "")
	if err != nil || after != p.Resource() {
		t.Fatal(after, err)
	}
	for len(c.probes.active) > 0 {
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
		_, _, _, err = c.step(ctx, after)
		if err != nil {
			t.Fatal(err)
		}
	}
	var report evidence.ProbeEvidence
	if err = json.Unmarshal(readTypedSpool(t, ctx, sp, p.Resource()), &report); err != nil {
		t.Fatal(err)
	}
	requireProbeOutcome(t, report, "success")
	if report.SourceAnchor != anchor || !report.RuntimeOrder.Valid() || c.probes.due("", time.Now()) != "" {
		t.Fatal("cadence/provenance", report)
	}
}

// Executed only in the explicitly prepared private user/network namespace.
// No assumptions about the host's address inventory or route configuration.
func TestNativeProbeIsolatedIPv6Scope(t *testing.T) {
	if os.Getenv("NODRIX_ISOLATED_PROBE_SCOPE") != "1" {
		t.Skip("private scoped IPv6 fixture required")
	}
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	p := evidence.NativeProbeSpec{ID: "scope-fixture", Kind: "icmp", Layer: "underlay", Address: "fe80::1%lo", BindAddress: "fe80::1%" + strconv.Itoa(iface.Index), Interface: "lo"}
	requireProbeOutcome(t, measure(t, p, time.Second), "success")
	l, err := net.Listen("tcp6", "[fe80::1%lo]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	p.Kind = "tcp"
	p.Port = netip.MustParseAddrPort(l.Addr().String()).Port()
	report := measure(t, p, time.Second)
	requireProbeOutcome(t, report, "success")
	if netip.MustParseAddrPort(report.LocalEndpoint).Addr().Zone() != strconv.Itoa(iface.Index) {
		t.Fatal("actual scoped source alias not preserved", report)
	}
	t.Log("NATIVE_SCOPED_IPV6_PASS actual ICMP and TCP, explicit source/index alias and interface")
}

func TestNativeProbeIsolatedAmbiguousInterface(t *testing.T) {
	if os.Getenv("NODRIX_ISOLATED_PROBE_AMBIGUOUS") != "1" {
		t.Skip("private numeric interface fixture required")
	}
	if _, err := net.InterfaceByName("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	p := evidence.NativeProbeSpec{ID: "ambiguous-fixture", Kind: "icmp", Layer: "underlay", Address: "127.0.0.1", Interface: "127.0.0.1"}
	report := measure(t, p, time.Second)
	if report.Outcome != "unavailable" || report.Stage != "binding" || report.Reason != "icmp_interface_ambiguous" {
		t.Fatal("numeric interface substituted for source", report)
	}
	t.Log("NATIVE_AMBIGUOUS_INTERFACE_PASS existing numeric device cannot be passed as an IP argument")
}

func TestReachabilityValidationDiagnostics(t *testing.T) {
	p := evidence.NativeProbeSpec{ID: "valid-probe", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 80}
	cfg := &ReachabilitySelection{Probes: []ProbeSchedule{{Spec: p, Interval: "private-value"}}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "reachability.probes[0] (valid-probe).interval") || strings.Contains(err.Error(), "private-value") {
		t.Fatal("unsafe or imprecise interval diagnostic", err)
	}
	cfg.Probes[0].Interval = "1s"
	cfg.Probes[0].Spec.Address = "invalid-private-input"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "valid-probe).spec: unicast numeric probe address required") || strings.Contains(err.Error(), "invalid-private-input") {
		t.Fatal("unsafe or imprecise spec diagnostic", err)
	}
	cfg.Probes[0].Spec = p
	cfg.Probes = append(cfg.Probes, cfg.Probes[0])
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "probes[1] (valid-probe).spec.id: duplicate") {
		t.Fatal(err)
	}
}

func TestDueProbeAlongsideNativeTraversal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j, _, bh, _ := typedTelemetryJournal(t, "node-a")
	sp := openSpool(t, filepath.Join(t.TempDir(), "probe-spool"), 1<<20)
	defer sp.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer server.Close()
	spec := probeSpec("http", server.Listener.Addr())
	c, err := NewTelemetryCollector(j, sp, time.Second, time.Second, TelemetrySources{BackhaulRuntime: true, Reachability: &ReachabilitySelection{Probes: []ProbeSchedule{{Spec: spec, Interval: "1h"}}}})
	if err != nil {
		t.Fatal(err)
	}
	pos, _, _, err := c.step(ctx, "")
	if err != nil || pos != bh.Key() || len(c.probes.active) != 1 {
		t.Fatal(pos, err)
	}
	select {
	case result := <-c.probes.results:
		c.probes.complete(result)
		requireProbeOutcome(t, result.sample, "success")
		if c.probes.due("", time.Now()) != "" {
			t.Fatal("interval ignored")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("probe did not complete")
	}
}
