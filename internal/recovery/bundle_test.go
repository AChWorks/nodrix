package recovery

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"syscall"
	"testing"
	"time"
)

func fixtureMaterial(t *testing.T) (Snapshot, Material) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	// Historical expiry must not make recovery material unbackuppable.
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "recovery fixture"}, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return Snapshot{Epoch: "recovery-fixture", SchemaVersion: 1, PostgreSQLVersion: 170012, Database: "fixture", StartedAt: now},
		Material{Config: []byte(`{"epoch":"recovery-fixture","dsn":"fixture-only","tls":{"cert":"/fixture/cert","key":"/fixture/key","ca":"/fixture/ca"}}`), Certificate: cert, PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), ClientCA: cert}
}

func fixtureDump(_ context.Context, w io.Writer) error {
	// A large member tests streaming behavior; no native database claim.
	chunk := bytes.Repeat([]byte{0x53}, 64*1024)
	for range 32 {
		if _, err := w.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}

func assertOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(names) {
		t.Fatal("unexpected retained staging artifact count", len(entries))
	}
	for i, n := range names {
		if entries[i].Name() != n {
			t.Fatal("unexpected retained artifact")
		}
	}
}

func TestRecoveryBundlePublicationAndInspection(t *testing.T) {
	s, m := fixtureMaterial(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.zip")
	want, err := Create(context.Background(), path, s, m, fixtureDump)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Inspect(context.Background(), path)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("manifest roundtrip failed", err)
	}
	if got.Components[4].Bytes != 2*1024*1024 {
		t.Fatal("database component size")
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private artifact permissions", err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if _, err = Create(context.Background(), path, s, m, func(context.Context, io.Writer) error { called = true; return nil }); !errors.Is(err, os.ErrExist) || called {
		t.Fatal("existing backup replaced or dump unnecessarily invoked", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, original) {
		t.Fatal("existing archive changed", err)
	}
	assertOnly(t, dir, "backup.zip")
}

func TestRecoveryBundleFailureDoesNotPublish(t *testing.T) {
	s, m := fixtureMaterial(t)
	for _, tc := range []struct {
		name string
		run  func(context.Context, context.CancelFunc, io.Writer) error
	}{
		{"native_failure", func(_ context.Context, _ context.CancelFunc, w io.Writer) error {
			w.Write([]byte("partial"))
			return errors.New("fixture native failure")
		}},
		{"empty_dump", func(context.Context, context.CancelFunc, io.Writer) error { return nil }},
		{"canceled_after_write", func(_ context.Context, cancel context.CancelFunc, w io.Writer) error {
			w.Write([]byte("partial"))
			cancel()
			return nil
		}},
		{"canceled_during_write", func(_ context.Context, cancel context.CancelFunc, w io.Writer) error {
			cancel()
			_, err := w.Write([]byte("partial"))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			dir := t.TempDir()
			_, err := Create(ctx, filepath.Join(dir, "backup.zip"), s, m, func(ctx context.Context, w io.Writer) error { return tc.run(ctx, cancel, w) })
			if err == nil {
				t.Fatal("incomplete backup published")
			}
			assertOnly(t, dir)
		})
	}
	for _, bad := range []Material{
		{Config: []byte(`{"epoch":"other"}`), Certificate: m.Certificate, PrivateKey: m.PrivateKey, ClientCA: m.ClientCA},
		{Config: m.Config, Certificate: m.Certificate, PrivateKey: []byte("invalid"), ClientCA: m.ClientCA},
		{Config: m.Config, Certificate: m.Certificate, PrivateKey: m.PrivateKey, ClientCA: []byte("invalid")},
	} {
		dir := t.TempDir()
		_, err := Create(context.Background(), filepath.Join(dir, "backup.zip"), s, bad, fixtureDump)
		if err == nil {
			t.Fatal("invalid captured material admitted")
		}
		assertOnly(t, dir)
	}
}

func TestConcurrentRecoveryPublication(t *testing.T) {
	s, m := fixtureMaterial(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "backup.zip")
	reached := make(chan struct{}, 2)
	proceed := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			_, err := Create(context.Background(), path, s, m, func(_ context.Context, w io.Writer) error {
				reached <- struct{}{}
				<-proceed
				_, e := w.Write([]byte("candidate"))
				return e
			})
			results <- err
		})
	}
	for range 2 {
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			close(proceed)
			wg.Wait()
			t.Fatal("concurrent staging not reached")
		}
	}
	close(proceed)
	wg.Wait()
	a, b := <-results, <-results
	if (a == nil) == (b == nil) {
		t.Fatal("exactly one publication must win", a, b)
	}
	if a != nil && !errors.Is(a, os.ErrExist) || b != nil && !errors.Is(b, os.ErrExist) {
		t.Fatal("unexpected publication failure", a, b)
	}
	if _, err := Inspect(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	assertOnly(t, dir, "backup.zip")
}

// Rewrite with valid ZIP CRCs to distinguish component-manifest integrity
// from merely recognizing a corrupt ZIP container.
func rewriteFixture(t *testing.T, src, dst string, alter func(name string, body []byte) (string, []byte, bool), extra string) {
	t.Helper()
	z, err := zip.OpenReader(src)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := zip.NewWriter(f)
	write := func(name string, data []byte) {
		h := &zip.FileHeader{Name: name, Method: zip.Store}
		h.SetMode(0600)
		entry, e := w.CreateHeader(h)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = entry.Write(data); e != nil {
			t.Fatal(e)
		}
	}
	for _, entry := range z.File {
		r, e := entry.Open()
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(r)
		r.Close()
		if e != nil {
			t.Fatal(e)
		}
		name, data, keep := alter(entry.Name, data)
		if keep {
			write(name, data)
		}
	}
	if extra != "" {
		write(extra, []byte("unexpected"))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryBundleIntegrityFailures(t *testing.T) {
	s, m := fixtureMaterial(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "good.zip")
	if _, err := Create(context.Background(), src, s, m, fixtureDump); err != nil {
		t.Fatal(err)
	}
	same := func(n string, b []byte) (string, []byte, bool) { return n, b, true }
	for _, tc := range []struct {
		name  string
		alter func(string, []byte) (string, []byte, bool)
		extra string
	}{
		{"digest", func(n string, b []byte) (string, []byte, bool) {
			if n == DatabaseMember {
				b[0] ^= 1
			}
			return n, b, true
		}, ""},
		{"missing", func(n string, b []byte) (string, []byte, bool) { return n, b, n != KeyMember }, ""},
		{"duplicate", func(n string, b []byte) (string, []byte, bool) {
			if n == KeyMember {
				n = CertMember
			}
			return n, b, true
		}, ""},
		{"traversal", func(n string, b []byte) (string, []byte, bool) {
			if n == KeyMember {
				n = "../key"
			}
			return n, b, true
		}, ""},
		{"extra", same, "extra"},
		{"unknown_version", func(n string, b []byte) (string, []byte, bool) {
			if n == ManifestMember {
				var m Manifest
				if e := json.Unmarshal(b, &m); e != nil {
					t.Fatal(e)
				}
				m.Version++
				b, _ = json.Marshal(m)
			}
			return n, b, true
		}, ""},
		{"unknown_fields", func(n string, b []byte) (string, []byte, bool) {
			if n == ManifestMember {
				b = append([]byte(`{"unexpected":true,`), b[1:]...)
			}
			return n, b, true
		}, ""},
		{"trailing_manifest", func(n string, b []byte) (string, []byte, bool) {
			if n == ManifestMember {
				b = append(b, []byte("{}")...)
			}
			return n, b, true
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(dir, tc.name+".zip")
			rewriteFixture(t, src, dst, tc.alter, tc.extra)
			if _, err := Inspect(context.Background(), dst); err == nil {
				t.Fatal("invalid recovery archive accepted")
			}
		})
	}
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	truncated := filepath.Join(dir, "truncated.zip")
	if err = os.WriteFile(truncated, raw[:len(raw)/2], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Inspect(context.Background(), truncated); err == nil {
		t.Fatal("truncated archive accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Inspect(ctx, src); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled inspection continued", err)
	}
}

func TestInspectNonRegularArtifact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(context.Background(), path); err == nil {
		t.Fatal("FIFO accepted as backup")
	}
}
