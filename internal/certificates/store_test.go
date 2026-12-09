package certificates

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"time"
)

func fixturePair(t *testing.T, names []string, validity time.Duration, now time.Time) ([]byte, []byte) {
	t.Helper()
	c, k, e := SelfSigned(names, validity, now)
	if e != nil {
		t.Fatal(e)
	}
	return c, k
}

func TestCertificateGenerations(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "store")
	names := []string{"example.invalid", "127.0.0.1", "::1", "*.example.invalid"}
	c, k := fixturePair(t, names, 24*time.Hour, time.Now())
	defer clear(k)
	first, e := Publish(ctx, root, c, k, names)
	if e != nil {
		t.Fatal(e)
	}
	if !GenerationID(first.Generation) || !first.CurrentlyValid || len(first.IPAddresses) != 2 || len(first.DNSNames) != 2 {
		t.Fatal(first)
	}
	uid := uint32(os.Geteuid())
	got, key, m, e := Load(root, first.Generation, uid)
	defer clear(key)
	if e != nil || m.Generation != first.Generation || !bytes.Equal(got, c) {
		t.Fatal("first generation", m, e)
	}
	pair, e := ParsePair(got, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = CheckIdentity(pair, []string{"edge.example.invalid", "127.0.0.1", "::1"}, time.Now()); e != nil {
		t.Fatal(e)
	}
	if e = CheckIdentity(pair, []string{"unrelated.invalid"}, time.Now()); e == nil {
		t.Fatal("wrong hostname accepted")
	}
	for _, path := range []string{root, filepath.Dir(m.CertificatePath), m.CertificatePath, m.KeyPath} {
		st, e := os.Stat(path)
		if e != nil || st.Mode().Perm()&0077 != 0 {
			t.Fatal("private publication", path, e)
		}
	}
	again, e := Publish(ctx, root, append(c, '\n'), k, names)
	if e != nil || again.Generation != first.Generation {
		t.Fatal("identical import", again, e)
	}
	// Real TLS verifies the imported key and DNS/IP SAN, independently
	// of any engine or external certificate issuer.
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(got) {
		t.Fatal("test trust")
	}
	listener, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*pair}, MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			done <- e
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, e = conn.Write([]byte("verified"))
		done <- e
	}()
	conn, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "edge.example.invalid", MinVersion: tls.VersionTLS12})
	if e != nil {
		t.Fatal(e)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	data, e := io.ReadAll(conn)
	conn.Close()
	if e != nil || string(data) != "verified" || <-done != nil {
		t.Fatal("actual TLS data", e)
	}
	// A renewal/import creates a different complete generation and does
	// not overwrite either file of the selected previous generation.
	nc, nk := fixturePair(t, names, 48*time.Hour, time.Now())
	defer clear(nk)
	second, e := Publish(ctx, root, nc, nk, names)
	if e != nil || second.Generation == first.Generation {
		t.Fatal("renewed generation", second, e)
	}
	old, oldKey, _, e := Load(root, first.Generation, uid)
	defer clear(oldKey)
	if e != nil || !bytes.Equal(old, got) || !bytes.Equal(oldKey, key) {
		t.Fatal("renewal changed previous generation", e)
	}
	raw, e := json.Marshal(second)
	if e != nil || bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, nk) {
		t.Fatal("metadata contains key bytes")
	}
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) != 2 {
		t.Fatal("unexpected retained entries", entries, e)
	}
	inventory, e := Inventory(ctx, root, uid)
	if e != nil || len(inventory) != 2 {
		t.Fatal("generation inventory", inventory, e)
	}
	for _, entry := range inventory {
		if entry.Metadata == nil || entry.Error != "" {
			t.Fatal("qualified generation not listed", entry)
		}
	}
	if e = os.Remove(second.KeyPath); e != nil {
		t.Fatal(e)
	}
	inventory, e = Inventory(ctx, root, uid)
	if e != nil || len(inventory) != 2 {
		t.Fatal("partial inventory", inventory, e)
	}
	for _, entry := range inventory {
		if entry.Generation == second.Generation {
			if entry.Metadata != nil || entry.Error == "" {
				t.Fatal("damaged generation promoted", entry)
			}
		} else if entry.Metadata == nil || entry.Error != "" {
			t.Fatal("unrelated generation hidden", entry)
		}
	}

}

func TestCertificateImportFailuresPreserveStore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	root := filepath.Join(dir, "store")
	c, k := fixturePair(t, []string{"local.invalid"}, time.Hour, time.Now())
	other, otherKey := fixturePair(t, []string{"other.invalid"}, time.Hour, time.Now())
	defer clear(k)
	defer clear(otherKey)
	m, e := Publish(ctx, root, c, k, nil)
	if e != nil {
		t.Fatal(e)
	}
	expired, expiredKey := fixturePair(t, []string{"local.invalid"}, time.Hour, time.Now().Add(-2*time.Hour))
	defer clear(expiredKey)
	for _, tc := range []struct {
		cert, key []byte
		names     []string
	}{
		{c, otherKey, nil}, {other, k, nil}, {c, k, []string{"wrong.invalid"}},
		{append(append([]byte(nil), c...), k...), k, nil}, {expired, expiredKey, nil},
	} {
		if _, e = Publish(ctx, root, tc.cert, tc.key, tc.names); e == nil {
			t.Fatal("invalid import admitted")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = Publish(cancelled, root, other, otherKey, nil); !errors.Is(e, context.Canceled) {
		t.Fatal("cancelled publication", e)
	}
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) != 1 || entries[0].Name() != m.Generation {
		t.Fatal("failure changed store", entries, e)
	}
	if _, _, _, e = Load(root, "../outside", uint32(os.Geteuid())); e == nil {
		t.Fatal("path escape admitted")
	}
	// Native issuer lineage symlinks are supported on explicit local
	// import, unlike mutable or unowned members of the immutable store.
	certPath, keyPath := filepath.Join(dir, "cert-source"), filepath.Join(dir, "key-source")
	if e = os.WriteFile(certPath, c, 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(keyPath, k, 0600); e != nil {
		t.Fatal(e)
	}
	live := filepath.Join(dir, "live-key")
	if e = os.Symlink(keyPath, live); e != nil {
		t.Fatal(e)
	}
	read, e := ReadSelected(live, true)
	if e != nil || !bytes.Equal(read, k) {
		t.Fatal("native lineage key", e)
	}
	clear(read)
	if e = os.Chmod(keyPath, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = ReadSelected(live, true); e == nil {
		t.Fatal("world readable key imported")
	}
	if e = os.Chmod(keyPath, 0600); e != nil {
		t.Fatal(e)
	}
	uid := uint32(os.Geteuid())
	verifyRejected := func() {
		t.Helper()
		_, raw, _, err := Load(root, m.Generation, uid)
		clear(raw)
		if err == nil {
			t.Fatal("changed generation accepted")
		}
	}
	original, e := os.ReadFile(m.KeyPath)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(original)
	if e = os.Chmod(m.KeyPath, 0644); e != nil {
		t.Fatal(e)
	}
	verifyRejected()
	if e = os.Chmod(m.KeyPath, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(m.KeyPath); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(keyPath, m.KeyPath); e != nil {
		t.Fatal(e)
	}
	verifyRejected()
	if e = os.Remove(m.KeyPath); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(keyPath, m.KeyPath); e != nil {
		t.Fatal(e)
	}
	verifyRejected()
	if e = os.Remove(m.KeyPath); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(m.KeyPath, otherKey, 0600); e != nil {
		t.Fatal(e)
	}
	verifyRejected()
	if e = os.WriteFile(m.KeyPath, original, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(m.CertificatePath, other, 0600); e != nil {
		t.Fatal(e)
	}
	verifyRejected()
	if e = os.WriteFile(m.CertificatePath, c, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = Load(root, m.Generation, uid); e != nil {
		t.Fatal("restored exact generation", e)
	}
}

func TestCertificateConcurrentEquivalentImport(t *testing.T) {
	root := filepath.Join(t.TempDir(), "store")
	c, k := fixturePair(t, nil, time.Hour, time.Now())
	defer clear(k)
	const count = 8
	type result struct {
		m Metadata
		e error
	}
	results := make(chan result, count)
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() { m, e := Publish(context.Background(), root, c, k, nil); results <- result{m, e} })
	}
	wg.Wait()
	close(results)
	id := ""
	for r := range results {
		if r.e != nil {
			t.Fatal(r.e)
		}
		if id != "" && id != r.m.Generation {
			t.Fatal("duplicate generation")
		}
		id = r.m.Generation
	}
	items, e := os.ReadDir(root)
	if e != nil || len(items) != 1 || items[0].Name() != id {
		t.Fatal("concurrent staged leftovers", items, e)
	}
}

func TestCertificatePairDiagnostics(t *testing.T) {
	c, k := fixturePair(t, nil, time.Hour, time.Now())
	_, other := fixturePair(t, nil, time.Hour, time.Now())
	defer clear(k)
	defer clear(other)
	_, err := ParsePair(c, other)
	d := diagnostic.Describe(err)
	if err == nil || d.Stage != "certificates.pair" || d.Class != "configuration" || d.Cause != "certificate or private key is malformed or they do not match" || errors.Unwrap(err) == nil {
		t.Fatal("unhelpful pair diagnostic", d)
	}
	expired, key := fixturePair(t, nil, time.Hour, time.Now().Add(-2*time.Hour))
	defer clear(key)
	pair, err := ParsePair(expired, key)
	if err != nil {
		t.Fatal(err)
	}
	err = CheckIdentity(pair, nil, time.Now())
	d = diagnostic.Describe(err)
	if !errors.Is(err, ErrNotCurrentlyValid) || d.Stage != "certificates.validity" || d.Class != "configuration" {
		t.Fatal("expiry cause lost", d)
	}
}
