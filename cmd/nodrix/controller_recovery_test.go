package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func recoveryRuntimeMaterial(t *testing.T, dir, epoch, dsn string) recovery.Material {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: epoch},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	raw, err := json.MarshalIndent(map[string]any{
		"epoch": epoch, "dsn": dsn, "listen": "127.0.0.1:0",
		"socket": filepath.Join(dir, "controller.sock"),
		"tls": map[string]string{"cert": filepath.Join(dir, "cert.pem"),
			"key": filepath.Join(dir, "key.pem"), "ca": filepath.Join(dir, "ca.pem")},
		"request_bytes": 1048576, "request_timeout": "5s",
		"local_owners": []uint32{uint32(os.Getuid())},
		// An invalid optional section is still captured unchanged, without
		// silently normalizing it or breaking critical Controller startup.
		"telemetry_retention": map[string]any{"invalid": true},
	}, "", "  ")
	if err != nil {
		t.Fatal("encode fixture configuration")
	}
	return recovery.Material{
		Config: append(raw, '\n'), Certificate: pemCert,
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		ClientCA:   pemCert,
	}
}

func installRecoveryRuntimeMaterial(t *testing.T, dir string, m recovery.Material) string {
	t.Helper()
	for name, data := range map[string][]byte{
		"controller.json": m.Config, "cert.pem": m.Certificate, "key.pem": m.PrivateKey, "ca.pem": m.ClientCA,
	} {
		// Atomic replacement simulates operator changes after startup.
		path := filepath.Join(dir, name)
		tmp := path + ".next"
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "controller.json")
}

func assertRuntimeMaterial(t *testing.T, actual, expected recovery.Material) {
	t.Helper()
	// Never dump the material (including its private key and DSN) on
	// assertion failure.
	if !reflect.DeepEqual(actual, expected) {
		t.Fatal("recovery material differs from loaded runtime generation")
	}
}

func recoveryTLSClient(t *testing.T, m recovery.Material) *tls.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(m.Certificate, m.PrivateKey)
	if err != nil {
		t.Fatal("invalid fixture keypair")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(m.ClientCA) {
		t.Fatal("invalid fixture CA")
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "localhost"}
}

func assertRuntimeTLS(t *testing.T, server, client *tls.Config, succeeds bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		done <- tls.Server(conn, server).HandshakeContext(ctx)
	}()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
	if err != nil {
		listener.Close()
		<-done
		t.Fatal(err)
	}
	defer conn.Close()
	clientErr := tls.Client(conn, client).HandshakeContext(ctx)
	serverErr := <-done
	if succeeds {
		if clientErr != nil || serverErr != nil {
			t.Fatalf("mutual TLS failed: client=%v server=%v", clientErr, serverErr)
		}
		return
	}
	// A timeout or unrelated I/O error does not prove trust rejection.
	var untrusted x509.UnknownAuthorityError
	if !errors.As(clientErr, &untrusted) && !errors.As(serverErr, &untrusted) {
		t.Fatalf("expected certificate authority rejection: client=%v server=%v", clientErr, serverErr)
	}
}

func TestLoadedControllerRecoveryGeneration(t *testing.T) {
	dir := t.TempDir()
	first := recoveryRuntimeMaterial(t, dir, "runtime-first", "fixture-only")
	path := installRecoveryRuntimeMaterial(t, dir, first)
	old, err := loadControllerRuntime(path)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeMaterial(t, old.material, first)
	second := recoveryRuntimeMaterial(t, dir, "runtime-second", "new-fixture")
	installRecoveryRuntimeMaterial(t, dir, second)
	assertRuntimeMaterial(t, old.material, first)
	assertRuntimeTLS(t, old.tls, recoveryTLSClient(t, first), true)
	assertRuntimeTLS(t, old.tls, recoveryTLSClient(t, second), false)
	// Independently prove the loaded client-CA policy, not only the
	// client's rejection of the old server certificate.
	rotatedClient := recoveryTLSClient(t, second)
	rotatedClient.RootCAs = recoveryTLSClient(t, first).RootCAs
	rotatedClient.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &rotatedClient.Certificates[0], nil
	}
	assertRuntimeTLS(t, old.tls, rotatedClient, false)
	next, err := loadControllerRuntime(path)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeMaterial(t, next.material, second)
	assertRuntimeTLS(t, next.tls, recoveryTLSClient(t, second), true)
	if old.config.Epoch != "runtime-first" || next.config.Epoch != "runtime-second" {
		t.Fatal("runtime epoch not bound to loaded bytes")
	}
	if policy, err := parseRetention(old.config.TelemetryRetention, time.Second); policy != nil || err == nil {
		t.Fatal("optional invalid retention behavior changed")
	}

	// Deleted source files do not erase the actual loaded generation.
	for _, name := range []string{"controller.json", "cert.pem", "key.pem", "ca.pem"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	assertRuntimeMaterial(t, old.material, first)
	if _, err := loadControllerRuntime(path); err == nil {
		t.Fatal("missing config accepted")
	}
}

func TestRecoveryRuntimeLoadFailures(t *testing.T) {
	dir := t.TempDir()
	valid := recoveryRuntimeMaterial(t, dir, "runtime-fixture", "fixture-only")
	other := recoveryRuntimeMaterial(t, dir, "other-fixture", "fixture-only")
	for _, tc := range []struct {
		name   string
		change func(*recovery.Material)
	}{
		{"unknown_config_field", func(m *recovery.Material) {
			m.Config = append(bytes.TrimSpace(m.Config)[:len(bytes.TrimSpace(m.Config))-1], []byte(",\"unexpected\":true}")...)
		}},
		{"trailing_config", func(m *recovery.Material) { m.Config = append(m.Config, []byte("{}")...) }},
		{"mismatched_key", func(m *recovery.Material) { m.PrivateKey = other.PrivateKey }},
		{"invalid_ca", func(m *recovery.Material) { m.ClientCA = []byte("not a certificate") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := valid
			m.Config = bytes.Clone(valid.Config)
			tc.change(&m)
			path := installRecoveryRuntimeMaterial(t, dir, m)
			if loaded, err := loadControllerRuntime(path); loaded != nil || err == nil {
				t.Fatal("invalid runtime generation accepted")
			}
		})
	}
	path := installRecoveryRuntimeMaterial(t, dir, valid)
	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(path); err == nil {
		t.Fatal("group-writable config accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(dir, "symlink")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(symlink); err == nil {
		t.Fatal("symlink config accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadControllerRuntime(fifo); err == nil {
		t.Fatal("nonregular config accepted")
	}
}

// TestNativeLiveRecoverySource shares the private PostgreSQL clusters of
// recovery-bundle.py but uses a distinct empty fixture database. The existing
// agent integration in that fixture proves actual cross-cluster restore.
func TestNativeLiveRecoverySource(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("requires the private recovery-bundle.py fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.parse", err))
	}
	if cfg.Database != "nodrix_stage_b_test_recovery_runtime" ||
		(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
		t.Fatal("requires the dedicated private runtime recovery fixture database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	check, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.connect", err))
	}
	defer check.Close(context.Background())
	var count int
	err = check.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&count)
	if err != nil || count != 0 {
		t.Fatal("runtime fixture database must be empty", diagnostic.Wrap("fixture.runtime.empty", err))
	}
	dir := t.TempDir()
	first := recoveryRuntimeMaterial(t, dir, "runtime-first", dsn)
	path := installRecoveryRuntimeMaterial(t, dir, first)
	r, err := openControllerRuntime(ctx, path)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.open", err))
	}
	defer r.store.Close()
	err = r.store.Register(ctx, protocol.NodeRegistration{
		Node: "runtime-node", CertificateSHA256: strings.Repeat("a", 64),
		JoinSHA256: strings.Repeat("b", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.register", err))
	}

	// Replace the files, then remove them. Capture must still use the
	// running Controller's original config and its actual TLS material.
	second := recoveryRuntimeMaterial(t, dir, "runtime-second", "not-the-live-database")
	installRecoveryRuntimeMaterial(t, dir, second)
	for _, name := range []string{"controller.json", "cert.pem", "key.pem", "ca.pem"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	profile := controller.NativeDumpProfile{
		Service:     os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"),
		ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE"),
	}
	archive := filepath.Join(dir, "runtime-recovery.zip")
	start := time.Now()
	m, err := r.createRecoveryBundle(ctx, archive, profile)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.backup", err))
	}
	inspected, err := recovery.Inspect(ctx, archive)
	if err != nil || !reflect.DeepEqual(m, inspected) || m.Snapshot.Epoch != "runtime-first" ||
		m.Snapshot.Database != cfg.Database {
		t.Fatal("runtime recovery manifest mismatch", err)
	}
	z, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	for _, member := range []struct {
		name string
		data []byte
	}{
		{recovery.ConfigMember, first.Config}, {recovery.CertMember, first.Certificate},
		{recovery.KeyMember, first.PrivateKey}, {recovery.CAMember, first.ClientCA},
	} {
		f, err := z.Open(member.name)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := io.ReadAll(f)
		closeErr := f.Close()
		if err != nil || closeErr != nil || !bytes.Equal(actual, member.data) {
			t.Fatal("runtime archive member does not match loaded generation", member.name)
		}
	}
	// The Store remains usable after the backup and the original runtime
	// TLS configuration still authenticates its original peer.
	err = r.store.Register(ctx, protocol.NodeRegistration{
		Node: "runtime-after-backup", CertificateSHA256: strings.Repeat("c", 64),
		JoinSHA256: strings.Repeat("d", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.runtime.after_backup", err))
	}
	assertRuntimeTLS(t, r.tls, recoveryTLSClient(t, first), true)
	st, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("LIVE_RECOVERY_SOURCE_PASS epoch=%s artifact_bytes=%d duration=%s", m.Snapshot.Epoch, st.Size(), time.Since(start))
}
