package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"golang.org/x/crypto/acme/autocert"
)

const panelTLSFixtureHost = "panel.example.invalid"

type panelTLSFixtureCA struct {
	key   *ecdsa.PrivateKey
	cert  *x509.Certificate
	roots *x509.CertPool
	now   time.Time
}

type panelTLSFixturePair struct {
	cert, key []byte
}

func newPanelTLSFixtureCA(t *testing.T) panelTLSFixtureCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Disposable panel TLS fixture"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(180 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return panelTLSFixtureCA{key: key, cert: cert, roots: roots, now: now}
}

func (ca panelTLSFixtureCA) issue(t *testing.T, serial int64, host string, before, after time.Time) panelTLSFixturePair {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: before, NotAfter: after,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return panelTLSFixturePair{
		cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}),
		key:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: private}),
	}
}

func panelTLSFixtureWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

// Use the actual panel listener and handler, with a trusted test CA and
// DNS-independent loopback transport. Each HTTP request uses a new handshake.
func panelTLSFixtureServe(t *testing.T, cfg panelConfig, roots *x509.CertPool) *http.Client {
	t.Helper()
	client, _ := panelTLSFixtureServeAt(t, cfg, roots)
	return client
}

func panelTLSFixtureServeAt(t *testing.T, cfg panelConfig, roots *x509.CertPool) (*http.Client, string) {
	t.Helper()
	h, err := newPanel(context.Background(), cfg, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	l, err := panelListener(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: h, ErrorLog: nil}
	done := make(chan error, 1)
	go func() { done <- server.Serve(l) }()
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// All traffic stays on the actual listener, with the requested
			// origin retained for SNI, certificate and HTTP Host checks.
			var d net.Dialer
			return d.DialContext(ctx, "tcp", l.Addr().String())
		},
	}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		if err := server.Close(); err != nil {
			t.Error(err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("panel serve: %v", err)
		}
	})
	return &http.Client{Transport: tr, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, l.Addr().String()
}

func panelTLSFixtureLogin(t *testing.T, client *http.Client, serial int64, lang string) {
	t.Helper()
	resp, err := client.Get("https://" + panelTLSFixtureHost + "/login?lang=" + lang)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 ||
		resp.TLS.PeerCertificates[0].SerialNumber.Int64() != serial {
		t.Fatal("selected panel certificate or HTTPS response not observed")
	}
	dir := "ltr"
	if lang == "fa" {
		dir = "rtl"
	}
	requirePanelText(t, body, "lang=\""+lang+"\" dir=\""+dir+"\"")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing private response cache policy")
	}
}

func TestPanelDirectTLSCertificateLifecycle(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	c.Listen = "127.0.0.1:0"
	c.PublicURL = "https://" + panelTLSFixtureHost
	c.Cert = filepath.Join(root, "leaf.pem")
	c.Key = filepath.Join(root, "key.pem")
	ca := newPanelTLSFixtureCA(t)
	first := ca.issue(t, 10, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.Add(90*24*time.Hour))
	next := ca.issue(t, 11, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.Add(90*24*time.Hour))
	wrong := ca.issue(t, 12, "wrong.example.invalid", ca.now.Add(-time.Hour), ca.now.Add(90*24*time.Hour))
	expired := ca.issue(t, 13, panelTLSFixtureHost, ca.now.Add(-24*time.Hour), ca.now.Add(-time.Hour))
	put := func(p panelTLSFixturePair) {
		panelTLSFixtureWrite(t, c.Cert, p.cert)
		panelTLSFixtureWrite(t, c.Key, p.key)
	}
	put(first)
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	client := panelTLSFixtureServe(t, c, ca.roots)
	panelTLSFixtureLogin(t, client, 10, "en")
	// Exercise secure owner login over the direct listener, not a simulated
	// forwarded header. The generated session itself is never logged.
	resp, err := client.PostForm(c.PublicURL+"/login", url.Values{"owner": {"fixture-owner"}, "password": {panelTestPassword}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("direct HTTPS login: %d", resp.StatusCode)
	}
	found := false
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "nodrix-session" {
			found = true
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatal("direct TLS session attributes")
			}
		}
	}
	if !found {
		t.Fatal("missing owner session")
	}

	// A temporarily mismatched pair must not be served; a complete valid
	// replacement is picked up by new handshakes without restarting.
	panelTLSFixtureWrite(t, c.Cert, next.cert)
	expectRejected := func() {
		t.Helper()
		resp, err := client.Get(c.PublicURL + "/login")
		if err == nil {
			resp.Body.Close()
			t.Fatal("invalid certificate material accepted")
		}
	}
	expectRejected()
	panelTLSFixtureWrite(t, c.Key, next.key)
	panelTLSFixtureLogin(t, client, 11, "fa")
	for _, p := range []panelTLSFixturePair{wrong, expired} {
		put(p)
		expectRejected()
		// A new listener also rejects invalid selected material.
		if l, err := panelListener(c); err == nil {
			l.Close()
			t.Fatal("invalid certificate accepted during preparation")
		}
	}
	put(first)
	panelTLSFixtureLogin(t, client, 10, "en")
	t.Log("PANEL_DIRECT_TLS_RELOAD_PASS valid rotation, mismatch/hostname/expiry rejection, recovery, EN/FA HTTPS and secure session")
}

type panelOfflineTransport struct{ attempts atomic.Int64 }

func (p *panelOfflineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	p.attempts.Add(1)
	return nil, errors.New("external HTTP disabled in isolated ACME fixture")
}

func TestPanelACMEOfflineCache(t *testing.T) {
	// Isolate the default HTTP client substitution from all other tests,
	// including the autocert renewal timer. Never contact a public CA,
	// even if this fixture fails to find the expected cached certificate.
	const child = "NODRIX_TEST_PANEL_ACME_CACHE_CHILD"
	if os.Getenv(child) != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPanelACMEOfflineCache$", "-test.v")
		cmd.Env = append(os.Environ(), child+"=1")
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("offline ACME child: %v\n%s", err, raw)
		}
		t.Log(string(raw))
		return
	}
	guard := &panelOfflineTransport{}
	http.DefaultClient = &http.Client{Transport: guard, Timeout: time.Second}
	c := panelTestConfig(t, t.TempDir())
	c.Listen = "127.0.0.1:0"
	c.PublicURL = "https://" + panelTLSFixtureHost
	c.ACMEDomain = panelTLSFixtureHost
	if err := c.validate(); err == nil {
		t.Fatal("ACME without accepted terms")
	}
	c.AcceptACMETerms = true
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	wrong := c
	wrong.PublicURL = "https://wrong.example.invalid"
	if err := wrong.validate(); err == nil {
		t.Fatal("mismatched ACME origin")
	}
	wrong = c
	wrong.PublicURL += ":8443"
	if err := wrong.validate(); err == nil {
		t.Fatal("non-443 ACME public origin")
	}

	cfg, err := panelTLS(c)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MinVersion != tls.VersionTLS12 || !strings.Contains(strings.Join(cfg.NextProtos, ","), "acme-tls/1") {
		t.Fatal("ACME TLS-ALPN listener not configured")
	}
	cache := filepath.Join(c.State, "acme")
	info, err := os.Stat(cache)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("private ACME cache not prepared")
	}
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "wrong.example.invalid"}); err == nil {
		t.Fatal("unselected ACME host accepted")
	}
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: panelTLSFixtureHost, SupportedProtos: []string{"acme-tls/1"}}); err == nil {
		t.Fatal("missing TLS-ALPN challenge treated as available")
	}
	ca := newPanelTLSFixtureCA(t)
	pair := ca.issue(t, 20, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.Add(90*24*time.Hour))
	// x/crypto autocert's selected ECDSA cache representation is a key
	// PEM followed by certificate PEM(s), keyed by the canonical domain.
	// This is a test fixture, not an application cache-writing API or CA proof.
	if err := autocert.DirCache(cache).Put(context.Background(), panelTLSFixtureHost, append(pair.key, pair.cert...)); err != nil {
		t.Fatal(err)
	}
	// Two independent listener/manager instances reuse persisted material.
	for i := 0; i < 2; i++ {
		t.Run("cache_reuse_"+string(rune('a'+i)), func(t *testing.T) {
			client := panelTLSFixtureServe(t, c, ca.roots)
			panelTLSFixtureLogin(t, client, 20, "en")
		})
	}
	// The host installer must verify the actual HTTPS endpoint using
	// normal trust rather than report readiness from a TCP connection.
	// Set the test-only CA in this already isolated subprocess before
	// the native probe's system root lookup.
	trustFile := filepath.Join(t.TempDir(), "fixture-ca.pem")
	panelTLSFixtureWrite(t, trustFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
	t.Setenv("SSL_CERT_FILE", trustFile)
	_, address := panelTLSFixtureServeAt(t, c, ca.roots)
	selected := c
	selected.Listen = address
	path := filepath.Join(t.TempDir(), "panel.json")
	if err := writeNewPanelConfig(path, selected); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(path)
	if err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	if err := runControllerSetupPanelProbe(context.Background(), bytes.NewReader(raw), &result); err != nil {
		t.Fatal(err)
	}
	var observed map[string]string
	if err := json.Unmarshal(result.Bytes(), &observed); err != nil || observed["state"] != "local_https_verified" {
		t.Fatalf("native automatic TLS probe: %v %s", err, result.String())
	}
	if n := guard.attempts.Load(); n != 0 {
		t.Fatalf("unexpected ACME HTTP attempt: %d", n)
	}
	t.Log("PANEL_ACME_OFFLINE_CACHE_PASS actual cached TLS handshake, independent restart, host/terms/ALPN checks; no public issuance or renewal attempted")
}

func TestPanelSharedCertificateGeneration(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	c.Listen = "127.0.0.1:0"
	c.PublicURL = "https://" + panelTLSFixtureHost
	ca := newPanelTLSFixtureCA(t)
	pair := ca.issue(t, 21, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.Add(time.Hour))
	m, err := certificates.Publish(context.Background(), filepath.Join(root, "certificates"), pair.cert, pair.key, []string{panelTLSFixtureHost})
	if err != nil {
		t.Fatal(err)
	}
	c.Cert, c.Key = m.CertificatePath, m.KeyPath
	if err = c.validate(); err != nil {
		t.Fatal(err)
	}
	client := panelTLSFixtureServe(t, c, ca.roots)
	panelTLSFixtureLogin(t, client, 21, "en")
	next := ca.issue(t, 22, panelTLSFixtureHost, ca.now.Add(-time.Hour), ca.now.Add(time.Hour))
	nextGeneration, err := certificates.Publish(context.Background(), filepath.Join(root, "certificates"), next.cert, next.key, []string{panelTLSFixtureHost})
	if err != nil || nextGeneration.Generation == m.Generation {
		t.Fatal("renewal stage", err)
	}
	// Publication alone must not silently replace the active selection.
	panelTLSFixtureLogin(t, client, 21, "fa")
	c.Cert, c.Key = nextGeneration.CertificatePath, nextGeneration.KeyPath
	newClient := panelTLSFixtureServe(t, c, ca.roots)
	panelTLSFixtureLogin(t, newClient, 22, "fa")
	panelTLSFixtureLogin(t, client, 21, "en")
}

func TestPanelSelectedDefaultPortOrigin(t *testing.T) {
	for _, tc := range []struct {
		origin   string
		hosts    []string
		rejected string
	}{
		{"https://panel.example.invalid:443", []string{"panel.example.invalid", "panel.example.invalid:443"}, "panel.example.invalid:8443"},
		{"https://panel.example.invalid", []string{"panel.example.invalid", "panel.example.invalid:443"}, "panel.example.invalid:8443"},
		{"https://192.0.2.7:443", []string{"192.0.2.7", "192.0.2.7:443"}, "192.0.2.7:80"},
		{"https://[2001:db8::1]:443", []string{"[2001:db8::1]", "[2001:db8::1]:443"}, "[2001:db8::1]:8443"},
		{"https://panel.example.invalid:8443", []string{"panel.example.invalid:8443"}, "panel.example.invalid"},
		{"http://localhost:80", []string{"localhost", "localhost:80"}, "localhost:443"},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			c := panelTestConfig(t, t.TempDir())
			c.PublicURL = tc.origin
			h, err := newPanel(context.Background(), c, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(tc.origin)
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range tc.hosts {
				r := httptest.NewRequest("GET", u.Scheme+"://"+host+"/login", nil)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != http.StatusOK {
					t.Fatalf("ordinary endpoint %s: %d", host, w.Code)
				}
				for _, browserHost := range tc.hosts {
					values := url.Values{"owner": {"fixture-owner"}, "password": {panelTestPassword}}
					r = httptest.NewRequest("POST", u.Scheme+"://"+host+"/login", strings.NewReader(values.Encode()))
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					r.Header.Set("Origin", u.Scheme+"://"+browserHost)
					w = httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != http.StatusSeeOther {
						t.Fatalf("same origin %s / %s: %d", host, browserHost, w.Code)
					}
				}
			}
			r := httptest.NewRequest("GET", u.Scheme+"://"+tc.rejected+"/login", nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("different authority accepted: %d", w.Code)
			}
			r = httptest.NewRequest("GET", u.Scheme+"://other.example.invalid/login", nil)
			r.Header.Set("X-Forwarded-Host", tc.hosts[0])
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("different forwarded authority accepted: %d", w.Code)
			}
			// Preserve the existing cross-origin guard: an equivalent
			// default-port spelling is not a different origin/port grant.
			r = httptest.NewRequest("POST", u.Scheme+"://"+tc.hosts[0]+"/login", nil)
			r.Header.Set("Origin", u.Scheme+"://"+tc.rejected)
			r.Header.Set("Sec-Fetch-Site", "same-site")
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden {
				t.Fatalf("different-origin action accepted: %d", w.Code)
			}
		})
	}
}
