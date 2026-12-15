package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type fixtureControllerOptions struct {
	RequestBytes  int
	PathSchedules any
}

// Run the real selected Controller executable on the same isolated
// PostgreSQL fixture. Current Store reads observe the retained jobs; no
// current remote handler is used while the selected process is serving this
// node. All certificates and sockets belong exclusively to the test.
func startFixtureController(t *testing.T, ctx context.Context, dsn, binary, digest string, serverCert tls.Certificate, caDER []byte, options ...fixtureControllerOptions) (string, func()) {
	t.Helper()
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
		t.Fatal("explicit absolute selected fixture executable and digest required")
	}
	raw, err := os.ReadFile(binary)
	if err != nil || protocol.Digest(raw) != digest {
		t.Fatal("selected fixture artifact mismatch", err)
	}
	dir, err := os.MkdirTemp("", "nodrix-controller-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := write("server.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]}))
	keyPath := write("server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "controller.sock")
	configFields := map[string]any{"dsn": dsn, "epoch": "epoch-a", "socket": socket, "listen": address, "tls": map[string]string{"cert": certPath, "key": keyPath, "ca": caPath}, "local_owners": []int{os.Getuid()}, "request_bytes": 1048576, "request_timeout": "5s"}
	if len(options) != 0 {
		if options[0].RequestBytes > 0 {
			configFields["request_bytes"] = options[0].RequestBytes
		}
		if options[0].PathSchedules != nil {
			configFields["path_schedules"] = options[0].PathSchedules
		}
	}
	config, err := json.Marshal(configFields)
	if err != nil {
		t.Fatal(err)
	}
	path := write("controller.json", config)
	log, err := os.OpenFile(filepath.Join(dir, "controller.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	process := exec.Command(binary, "controller", "-config", path)
	process.Stdout, process.Stderr = log, log
	if err = process.Start(); err != nil {
		log.Close()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- process.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = process.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Error("fixture Controller exit", err)
			}
		case <-time.After(10 * time.Second):
			_ = process.Process.Kill()
			<-done
			t.Error("fixture Controller graceful stop timed out")
		}
		if err := log.Close(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(stop)
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	for {
		conn, err := net.DialTimeout("unix", socket, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("fixture Controller socket unavailable")
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Log("actual fixture Controller executable SHA256", digest)
	return "https://" + address, stop
}
