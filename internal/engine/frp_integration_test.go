package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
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
)

// Qualify exact upstream binaries, native JSON, trust and separate
// TCP/UDP forwarding on the existing unprivileged Dev host. This does NOT
// claim Journal/systemd, inter-node or managed ownership acceptance.
func TestFRPReleaseLoopback(t *testing.T) {
	serverBin, clientBin := os.Getenv("NODRIX_TEST_FRPS_BINARY"), os.Getenv("NODRIX_TEST_FRPC_BINARY")
	if serverBin == "" && clientBin == "" {
		t.Skip("requires independently verified upstream FRP binaries")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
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
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	auth := frpFileAuth(write("token", []byte(hex.EncodeToString(token))))
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := private.Public()
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "frp.test.invalid"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"frp.test.invalid"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certFile := write("server.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyFile := write("server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	// Listen only on IPv4 loopback, including independent source and proxy
	// address. Holding the chosen ports until launch minimizes test races.
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	udpBackend, err := net.ListenPacket("udp4", backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpBackend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, err := udpBackend.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = udpBackend.WriteTo(b[:n], addr)
		}
	}()
	control, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	entry, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Close()
	udpEntry, err := net.ListenPacket("udp4", entry.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udpEntry.Close()
	ctl := netip.MustParseAddrPort(control.Addr().String())
	ent := netip.MustParseAddrPort(entry.Addr().String())
	dst := netip.MustParseAddrPort(backend.Addr().String())
	srv := frpServerConfig{BindAddr: ctl.Addr().String(), BindPort: ctl.Port(), ProxyBindAddr: ent.Addr().String(),
		Auth: auth, Transport: frpServerTransport{TLS: frpServerTLS{Force: true,
			frpTLSFiles: frpTLSFiles{CertFile: certFile, KeyFile: keyFile}}},
		// Explicit test selection, not a global policy. TCP and UDP may
		// use the same allowed port number with independent socket claims.
		AllowPorts: []frpPortRange{{Single: ent.Port()}}}
	cli := frpClientConfig{ServerAddr: ctl.Addr().String(), ServerPort: ctl.Port(), Auth: auth,
		Transport: frpClientTransport{Protocol: "tcp", ConnectServerLocalIP: "127.0.0.3",
			TLS: frpClientTLS{Enable: true, ServerName: "frp.test.invalid", frpTLSFiles: frpTLSFiles{TrustedCAFile: certFile}}},
		Proxies: []frpProxyConfig{
			{Name: "fixture-tcp", Type: "tcp", LocalIP: dst.Addr().String(), LocalPort: dst.Port(), RemotePort: ent.Port()},
			{Name: "fixture-udp", Type: "udp", LocalIP: dst.Addr().String(), LocalPort: dst.Port(), RemotePort: ent.Port()},
		}}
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
	raw, err := renderFRPServer(srv)
	serverConfig := config("server", serverBin, raw, err)
	raw, err = renderFRPClient(cli)
	clientConfig := config("client", clientBin, raw, err)
	_ = control.Close()
	_ = entry.Close()
	_ = udpEntry.Close()
	start := func(name, bin, path string) (*exec.Cmd, func()) {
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
	controlClaims := []string{bindClaim("tcp", ctl.String())}
	proxyClaims := []string{bindClaim("tcp", ent.String()), bindClaim("udp", ent.String())}
	allClaims := append(append([]string(nil), controlClaims...), proxyClaims...)
	waitListeners(controlClaims, proxyClaims)
	// The same trusted certificate but a wrong name must fail before
	// proxy registration, despite possession of the correct token.
	wrong := cli
	wrong.Transport.TLS.ServerName = "wrong.test.invalid"
	exit := true
	wrong.LoginFailExit = &exit
	raw, err = renderFRPClient(wrong)
	wrongPath := config("wrong-name", clientBin, raw, err)
	// Native error text is checked locally, never printed.
	wrongCmd := exec.CommandContext(ctx, clientBin, "-c", wrongPath)
	out, e := wrongCmd.CombinedOutput()
	if e == nil || !bytes.Contains(out, []byte("x509:")) || ctx.Err() != nil {
		t.Fatal("wrong TLS identity did not produce a certificate verification failure", e)
	}
	t.Log("wrong TLS identity rejected by native client")
	waitListeners(controlClaims, proxyClaims)
	wrong = cli
	wrong.Auth = frpFileAuth(write("wrong-token", []byte("not-the-fixture-token")))
	wrong.LoginFailExit = &exit
	raw, err = renderFRPClient(wrong)
	wrongTokenPath := config("wrong-token-client", clientBin, raw, err)
	out, e = exec.CommandContext(ctx, clientBin, "-c", wrongTokenPath).CombinedOutput()
	if e == nil || !bytes.Contains(out, []byte("token in login doesn't match token from configuration")) || ctx.Err() != nil {
		t.Fatal("incorrect token did not produce a native authentication failure", e)
	}
	waitListeners(controlClaims, proxyClaims)
	t.Log("wrong token rejected without proxy registration")
	client, stopClient := start("frpc", clientBin, clientConfig)
	defer stopClient()
	waitListeners(allClaims, nil)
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
		if e := verifyNativeProcess(proc.pid, proc.bin, wrongPath, os.Getuid(), os.Getgid()); e == nil {
			t.Fatal("foreign native configuration accepted")
		}
	}
	t.Log("native FRP executable/configuration/UID/GID, control/proxy bind, source address and TCP/UDP receiver echo verified")
	stopClient()
	waitListeners(controlClaims, proxyClaims)
	t.Log("client exit releases both proxy listeners while control listener remains owned")
	_, stopReconnected := start("frpc-reconnected", clientBin, clientConfig)
	defer stopReconnected()
	waitListeners(allClaims, nil)
	verifyNativeForwardingEcho(t, ctx, "FRP reconnect", "4", ent.String(), payload)
	stopReconnected()
	waitListeners(controlClaims, proxyClaims)
	stopServer()
}
