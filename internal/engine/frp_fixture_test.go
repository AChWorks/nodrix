package engine

import (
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
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

const frpFixtureServerName = "frp.test.invalid"

func frpFixtureMaterial(t *testing.T, root, prefix string) (frpMaterialRefs, frpMaterialRefs) {
	t.Helper()
	server := frpMaterialRefs{Token: prefix + "-token", Certificate: prefix + "-certificate", Key: prefix + "-key"}
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		t.Fatal(err)
	}
	write(server.Token, []byte(hex.EncodeToString(token)))
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: frpFixtureServerName},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), DNSNames: []string{frpFixtureServerName},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	write(server.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(server.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	return server, frpMaterialRefs{Token: server.Token, TrustedCA: server.Certificate}
}

type frpLoopbackEndpoints struct {
	control, entry, backend netip.AddrPort
	release                 func()
}

// fixtureEchoBackend also supports rebinding the exact private receiver after
// an installed migration fixture has crossed a real guest reboot.
func fixtureEchoBackend(t *testing.T, addr string) net.Listener {
	t.Helper()
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		t.Fatal("fixture receiver must bind an explicit loopback address")
	}
	backend, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	udpBackend, err := net.ListenPacket("udp4", backend.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpBackend.Close() })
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
	return backend
}

func frpFixtureNetwork(t *testing.T) frpLoopbackEndpoints {
	t.Helper()
	listen := func(addr string) net.Listener {
		t.Helper()
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		return l
	}
	packet := func(addr string) net.PacketConn {
		t.Helper()
		p, err := net.ListenPacket("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	// Distinct local control and proxy bind, source and independent echo
	// application. Hold both proxy transports until selected launch.
	backend := fixtureEchoBackend(t, "127.0.0.1:0")
	control := listen("127.0.0.1:0")
	entry := listen("127.0.0.2:0")
	udpEntry := packet(entry.Addr().String())
	var once sync.Once
	release := func() { once.Do(func() { _ = control.Close(); _ = entry.Close(); _ = udpEntry.Close() }) }
	return frpLoopbackEndpoints{netip.MustParseAddrPort(control.Addr().String()), netip.MustParseAddrPort(entry.Addr().String()), netip.MustParseAddrPort(backend.Addr().String()), release}
}
func (e frpLoopbackEndpoints) resources(prefix string, serverRefs, clientRefs frpMaterialRefs, reserved, dynamic bool) (protocol.Resource, protocol.Resource) {
	server := protocol.Resource{Engine: "frp", Instance: prefix + "-server", FRP: &protocol.FRP{Credential: serverRefs.Token, Server: &protocol.FRPServer{
		Control: e.control.String(), ProxyBind: e.entry.Addr().String(), ForceTLS: true, TLS: protocol.FRPMaterial{Certificate: serverRefs.Certificate, Key: serverRefs.Key}}}}
	if reserved {
		server.FRP.Server.AllowPorts = []protocol.FRPPortRange{{Start: e.entry.Port(), End: e.entry.Port()}}
	}
	port := e.entry.Port()
	if dynamic {
		port = 0
	}
	client := protocol.Resource{Engine: "frp", Instance: prefix + "-client", FRP: &protocol.FRP{Credential: clientRefs.Token, Client: &protocol.FRPClient{
		Server: e.control.String(), Source: "127.0.0.3", EnableTLS: true, ServerName: frpFixtureServerName, TLS: protocol.FRPMaterial{TrustedCA: clientRefs.TrustedCA},
		Proxies: []protocol.FRPProxy{{Name: "fixture-{{fixtureLiteral}}", Protocol: "tcp", Backend: e.backend.String(), RemotePort: port}, {Name: "fixture-udp", Protocol: "udp", Backend: e.backend.String(), RemotePort: port}}}}}
	return server, client
}
