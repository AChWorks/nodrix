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
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, 25*time.Millisecond, TelemetrySources{BackhaulRuntime: true, Reachability: config})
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
