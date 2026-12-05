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
	backend := listen("127.0.0.1:0")
	udpBackend := packet(backend.Addr().String())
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
	control := listen("127.0.0.1:0")
	entry := listen("127.0.0.2:0")
	udpEntry := packet(entry.Addr().String())
	var once sync.Once
	release := func() { once.Do(func() { _ = control.Close(); _ = entry.Close(); _ = udpEntry.Close() }) }
	return frpLoopbackEndpoints{netip.MustParseAddrPort(control.Addr().String()), netip.MustParseAddrPort(entry.Addr().String()), netip.MustParseAddrPort(backend.Addr().String()), release}
}
func (e frpLoopbackEndpoints) configs(reserved bool) (frpServerConfig, frpClientConfig) {
	srv := frpServerConfig{BindAddr: e.control.Addr().String(), BindPort: e.control.Port(), ProxyBindAddr: e.entry.Addr().String(),
		Transport: frpServerTransport{TLS: frpServerTLS{Force: true}}}
	if reserved {
		srv.AllowPorts = []frpPortRange{{Single: e.entry.Port()}}
	}
	cli := frpClientConfig{ServerAddr: e.control.Addr().String(), ServerPort: e.control.Port(),
		Transport: frpClientTransport{Protocol: "tcp", ConnectServerLocalIP: "127.0.0.3", TLS: frpClientTLS{Enable: true, ServerName: frpFixtureServerName}},
		Proxies: []frpProxyConfig{
			{Name: "fixture-{{fixtureLiteral}}", Type: "tcp", LocalIP: e.backend.Addr().String(), LocalPort: e.backend.Port(), RemotePort: e.entry.Port()},
			{Name: "fixture-udp", Type: "udp", LocalIP: e.backend.Addr().String(), LocalPort: e.backend.Port(), RemotePort: e.entry.Port()},
		}}
	return srv, cli
}
