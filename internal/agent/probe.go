package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

var errProbeBinding = errors.New("requested source binding unavailable")

// A direct, bounded attempt to the numeric target. The system's route
// selection is used unless a source/interface is explicitly bound.
// Even a successful bound attempt is not proof of a composed path's
// entire route or application traffic.
func captureProbe(ctx context.Context, node, epoch string, p evidence.NativeProbeSpec, ping string) (out evidence.ProbeEvidence) {
	start := time.Now()
	out = evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: p.Resource(), StartedAt: start.UTC()}, Spec: p, SpecSHA256: p.Revision(), Outcome: "unavailable", Stage: "prepare", Reason: "probe_configuration_invalid"}
	defer func() { out.ObservedAt = time.Now().UTC(); out.ElapsedNS = time.Since(start).Nanoseconds() }()
	if p.Validate() != nil {
		return
	}
	if ctx.Err() != nil {
		probeFailure(&out, ctx, ctx.Err())
		return
	}
	if p.Kind == "icmp" {
		runICMP(ctx, &out, ping)
		return
	}
	address := netip.MustParseAddr(p.Address)
	family := "6"
	if address.Is4() {
		family = "4"
	}
	endpoint := net.JoinHostPort(address.String(), strconv.Itoa(int(p.Port)))
	// Never consult proxy environment or resolve the HTTP/TLS hostname
	// into another destination. The network and target are fixed by p.
	dial := func(c context.Context, network string) (net.Conn, error) {
		out.Stage = "connect"
		if network == "udp"+family {
			out.Stage = "echo"
			if p.Kind == "dns" {
				out.Stage = "dns"
			}
		}
		var d net.Dialer
		if p.BindAddress != "" {
			source := netip.MustParseAddr(p.BindAddress)
			if strings.HasPrefix(network, "tcp") {
				d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
			} else {
				d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, 0))
			}
		}
		if p.Interface != "" {
			d.Control = func(_, _ string, raw syscall.RawConn) error {
				var e error
				if err := raw.Control(func(fd uintptr) {
					e = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, p.Interface)
				}); err != nil || e != nil {
					return errProbeBinding
				}
				return nil
			}
		}
		conn, err := d.DialContext(c, network, endpoint)
		if err != nil {
			return nil, err
		}
		out.LocalEndpoint = conn.LocalAddr().String()
		if strings.HasPrefix(network, "tcp") {
			out.Connected = true
		}
		if deadline, ok := c.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		return conn, nil
	}
	tcp := func(c context.Context) (net.Conn, error) { return dial(c, "tcp"+family) }
	udp := func(c context.Context) (net.Conn, error) { return dial(c, "udp"+family) }
	tlsDial := func(c context.Context) (net.Conn, error) {
		conn, err := tcp(c)
		if err != nil {
			return nil, err
		}
		out.Stage = "tls"
		host := p.Host
		if host == "" {
			host = address.WithZone("").String()
		}
		tc := tls.Client(conn, &tls.Config{ServerName: host})
		if err = tc.HandshakeContext(c); err != nil {
			conn.Close()
			return nil, err
		}
		return tc, nil
	}
	switch p.Kind {
	case "tcp", "tls":
		f := tcp
		if p.Kind == "tls" {
			f = tlsDial
		}
		conn, err := f(ctx)
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		conn.Close()
		probeSuccess(&out)
	case "udp_echo":
		conn, err := udp(ctx)
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		var nonce [32]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			out.Stage = "prepare"
			probeFailure(&out, ctx, err)
			return
		}
		if _, err = conn.Write(nonce[:]); err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		var reply [33]byte
		n, err := conn.Read(reply[:])
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		if n != len(nonce) || !bytes.Equal(reply[:n], nonce[:]) {
			out.Outcome, out.Reason = "unexpected_response", "echo_mismatch"
			return
		}
		probeSuccess(&out)
	case "http", "https":
		// One header response only; no redirects, credentials, response body
		// retention or environment proxy. Standard Transport owns framing and
		// cancellation; no retries on a reused connection.
		host := p.Host
		if host == "" {
			host = address.String()
		}
		path := p.Path
		if path == "" {
			path = "/"
		}
		u := url.URL{Scheme: p.Kind, Host: net.JoinHostPort(host, strconv.Itoa(int(p.Port))), Path: path}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		// Establish the selected connection synchronously. Transport dial
		// callbacks can outlive a canceled request; they must never mutate
		// observation state or initiate another connection.
		connect := tcp
		if p.Kind == "https" {
			connect = tlsDial
		}
		conn, err := connect(ctx)
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		defer conn.Close()
		out.Stage = "http"
		var used atomic.Bool
		once := func(c context.Context, _, _ string) (net.Conn, error) {
			if err := c.Err(); err != nil {
				return nil, err
			}
			if !used.CompareAndSwap(false, true) {
				return nil, errors.New("single probe connection already used")
			}
			return conn, nil
		}
		transport := &http.Transport{DisableKeepAlives: true, DisableCompression: true, DialContext: once, DialTLSContext: once}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		response, err := client.Do(req)
		if err != nil {
			probeFailure(&out, ctx, err)
			return
		}
		response.Body.Close()
		out.HTTPStatus = response.StatusCode
		if !p.ExpectedHTTPStatus(response.StatusCode) {
			out.Outcome, out.Reason = "unexpected_response", "http_status_mismatch"
			return
		}
		probeSuccess(&out)
	case "dns":
		runDNS(ctx, &out, udp, tcp)
	}
	return
}

func probeSuccess(out *evidence.ProbeEvidence) {
	out.Outcome, out.Reason = "success", "observed_response"
}
func probeFailure(out *evidence.ProbeEvidence, ctx context.Context, err error) {
	out.Outcome, out.Reason = "unavailable", "native_probe_error"
	var n net.Error
	var cert *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	switch {
	case errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled):
		out.Outcome, out.Reason = "canceled", "context_canceled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &n) && n.Timeout():
		out.Outcome, out.Reason = "timeout", "attempt_deadline"
	case errors.Is(err, errProbeBinding) || errors.Is(err, syscall.EADDRNOTAVAIL):
		out.Stage, out.Reason = "binding", "source_binding_unavailable"
	case errors.Is(err, syscall.ECONNREFUSED):
		out.Outcome, out.Reason = "refused", "connection_refused"
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH):
		out.Outcome, out.Reason = "no_reply", "route_or_host_unreachable"
	case errors.As(err, &cert) || errors.As(err, &hostErr):
		out.Outcome, out.Reason = "unexpected_response", "tls_verification_failed"
	case out.Stage == "tls":
		out.Outcome, out.Reason = "unexpected_response", "tls_handshake_incomplete"
	case out.Stage == "http":
		out.Reason = "http_response_unavailable"
	}
}

func runICMP(ctx context.Context, out *evidence.ProbeEvidence, ping string) {
	p := out.Spec
	if ping == "" {
		var err error
		ping, err = exec.LookPath("ping")
		if err != nil {
			out.Reason = "ping_unavailable"
			return
		}
	}
	a := netip.MustParseAddr(p.Address)
	family := "-6"
	if a.Is4() {
		family = "-4"
	}
	args := []string{family, "-n", "-c", "1"}
	if deadline, ok := ctx.Deadline(); ok {
		// iputils accepts fractional seconds; keep the context as the outer
		// independent cancellation bound, without a hardcoded test timeout.
		seconds := max(time.Until(deadline).Seconds(), 0.001)
		args = append(args, "-W", fmt.Sprintf("%.3f", seconds))
	}
	if p.Interface != "" {
		args = append(args, "-I", p.Interface)
	}
	if p.BindAddress != "" {
		args = append(args, "-I", p.BindAddress)
	}
	args = append(args, "--", a.String())
	out.Stage = "echo"
	cmd := exec.CommandContext(ctx, ping, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	err := cmd.Run()
	if err == nil {
		probeSuccess(out)
		return
	}
	if ctx.Err() != nil {
		probeFailure(out, ctx, err)
		return
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		out.Outcome, out.Reason = "no_reply", "icmp_no_reply"
		return
	}
	out.Outcome, out.Reason = "unavailable", "icmp_native_error"
}

// Explicit DNS query to the configured resolver, not /etc/hosts or the
// host's implicit resolver. Retry a truncated UDP answer with TCP to the
// same endpoint; neither response body nor returned address is retained.
func runDNS(ctx context.Context, out *evidence.ProbeEvidence, udp, tcp func(context.Context) (net.Conn, error)) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(out.Spec.Host, ".") + ".")
	if err != nil {
		out.Reason = "dns_question_invalid"
		return
	}
	typ := dnsmessage.TypeA
	if out.Spec.DNSQuery == "AAAA" {
		typ = dnsmessage.TypeAAAA
	}
	var id [2]byte
	if _, err = rand.Read(id[:]); err != nil {
		probeFailure(out, ctx, err)
		return
	}
	question := dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	raw, err := msg.Pack()
	if err != nil {
		probeFailure(out, ctx, err)
		return
	}
	exchange := func(useTCP bool) (dnsmessage.Message, error) {
		var conn net.Conn
		var err error
		if useTCP {
			conn, err = tcp(ctx)
		} else {
			conn, err = udp(ctx)
		}
		if err != nil {
			return dnsmessage.Message{}, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		out.Stage = "dns"
		packet := raw
		if useTCP {
			packet = binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
			packet = append(packet, raw...)
		}
		if _, err = conn.Write(packet); err != nil {
			return dnsmessage.Message{}, err
		}
		var response []byte
		if useTCP {
			var length [2]byte
			if _, err = io.ReadFull(conn, length[:]); err != nil {
				return dnsmessage.Message{}, err
			}
			response = make([]byte, binary.BigEndian.Uint16(length[:]))
			_, err = io.ReadFull(conn, response)
		} else {
			response = make([]byte, 65535)
			var n int
			n, err = conn.Read(response)
			response = response[:n]
		}
		if err != nil {
			return dnsmessage.Message{}, err
		}
		var reply dnsmessage.Message
		if err = reply.Unpack(response); err != nil {
			return dnsmessage.Message{}, errDNSResponse
		}
		if !reply.Response || reply.ID != msg.ID || reply.OpCode != 0 || len(reply.Questions) != 1 || reply.Questions[0].Type != typ ||
			reply.Questions[0].Class != question.Class || !strings.EqualFold(reply.Questions[0].Name.String(), name.String()) {
			return dnsmessage.Message{}, errDNSResponse
		}
		return reply, nil
	}
	reply, err := exchange(false)
	if err == nil && reply.Truncated {
		reply, err = exchange(true)
	}
	if errors.Is(err, errDNSResponse) || err == nil && reply.Truncated {
		out.Outcome, out.Reason = "unexpected_response", "dns_response_invalid"
		return
	}
	if err != nil {
		probeFailure(out, ctx, err)
		return
	}
	rc := uint16(reply.RCode)
	out.DNSRCode = &rc
	// Count only addresses reachable from the queried name through the
	// returned CNAME chain, not unrelated records in an answer section.
	aliases := map[string][]string{}
	for _, a := range reply.Answers {
		if b, ok := a.Body.(*dnsmessage.CNAMEResource); ok && a.Header.Class == question.Class {
			key := strings.ToLower(a.Header.Name.String())
			aliases[key] = append(aliases[key], strings.ToLower(b.CNAME.String()))
		}
	}
	key := strings.ToLower(name.String())
	names := map[string]bool{key: true}
	queue := []string{key}
	for i := 0; i < len(queue); i++ {
		for _, next := range aliases[queue[i]] {
			if !names[next] {
				names[next] = true
				queue = append(queue, next)
			}
		}
	}
	for _, a := range reply.Answers {
		if a.Header.Type == typ && a.Header.Class == question.Class && names[strings.ToLower(a.Header.Name.String())] {
			out.DNSAnswers++
		}
	}
	if rc != 0 || out.DNSAnswers == 0 {
		out.Outcome, out.Reason = "unexpected_response", "dns_answer_unqualified"
		return
	}
	probeSuccess(out)
}

var errDNSResponse = errors.New("invalid DNS response")
