package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/deployment"
)

func TestPanelInitialIPTLS(t *testing.T) { qualifyPanelInitialIPTLS(t, "") }
func TestPanelInitialIPTLSCandidateCLI(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	obs, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || obs.Disk.State != "observed" || obs.Disk.File == nil || obs.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	qualifyPanelInitialIPTLS(t, binary)
}
func qualifyPanelInitialIPTLS(t *testing.T, binary string) {
	ctx := context.Background()
	root := t.TempDir()
	password := filepath.Join(root, "password")
	if err := os.WriteFile(password, []byte(panelTestPassword), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "panel.json")
	state := filepath.Join(root, "state")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	args := []string{"init", "-config", path, "-state", state, "-catalog", filepath.Join(root, "backups"), "-listen", addr, "-owner", "fixture-owner", "-password-file", password, "-initial-ip", "127.0.0.1"}
	var out bytes.Buffer
	run := func(out io.Writer) error {
		if binary == "" {
			return panelCommand(ctx, args, strings.NewReader(""), out)
		}
		cmd := exec.Command(binary, append([]string{"panel"}, args...)...)
		cmd.Stdout = out
		return cmd.Run()
	}
	if err = run(&out); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadPanelConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PublicURL != "https://"+addr || cfg.Listen != addr || cfg.Cert == "" || cfg.Key == "" {
		t.Fatal("wrong IP TLS configuration")
	}
	if strings.Contains(out.String(), panelTestPassword) || strings.Contains(out.String(), cfg.Key) {
		t.Fatal("private material printed")
	}
	cert, err := os.ReadFile(cfg.Cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("public certificate unavailable")
	}
	client := panelTLSFixtureServe(t, cfg, roots)
	resp, err := client.Get(cfg.PublicURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
		t.Fatal("initial panel not reached with verified IP TLS")
	}
	resp.Body.Close()
	resp, err = client.PostForm(cfg.PublicURL+"/login", url.Values{"owner": {"fixture-owner"}, "password": {panelTestPassword}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	found := false
	for _, c := range resp.Cookies() {
		if c.Name == "nodrix-session" {
			found = c.Secure && c.HttpOnly
		}
	}
	if !found {
		t.Fatal("missing secure session")
	}
	// Without the authenticated trust material the actual listener must
	// reject the TLS connection. Never disable certificate validation.
	tr := client.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	defer tr.CloseIdleConnections()
	untrusted := &http.Client{Transport: tr}
	if resp, err = untrusted.Get(cfg.PublicURL + "/login"); err == nil {
		resp.Body.Close()
		t.Fatal("untrusted initial TLS accepted")
	}
	again, err := prepareInitialPanelTLS(ctx, state, "127.0.0.1")
	if err != nil || again.CertificatePath != cfg.Cert {
		t.Fatalf("initial trust rotated on retry: %v", err)
	}
	if _, err = prepareInitialPanelTLS(ctx, state, "127.0.0.2"); err == nil {
		t.Fatal("unexpected replacement of retained identity")
	}
	if err = run(io.Discard); err == nil {
		t.Fatal("existing panel initialization overwritten")
	}
	retained, err := certificates.Inventory(ctx, filepath.Join(state, "initial-panel-tls"), uint32(os.Geteuid()))
	if err != nil || len(retained) != 1 {
		t.Fatalf("duplicate TLS material: %v", err)
	}
	now, err := os.ReadFile(cfg.Cert)
	if err != nil || !bytes.Equal(now, cert) {
		t.Fatal("initial certificate changed")
	}
}

func TestPanelInitialIPTLSResumeAfterBindConflict(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	state := filepath.Join(root, "state")
	path := filepath.Join(root, "panel.json")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	args := []string{"init", "-config", path, "-state", state, "-catalog", filepath.Join(root, "backup"), "-initial-ip", "127.0.0.1", "-listen", l.Addr().String()}
	run := func() error { return panelCommand(ctx, args, strings.NewReader(""), io.Discard) }
	if err = run(); err == nil {
		t.Fatal("occupied port accepted")
	}
	if _, err = os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("failed setup published config")
	}
	retained, err := prepareInitialPanelTLS(ctx, state, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if err = run(); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadPanelConfig(path)
	if err != nil || cfg.Cert != retained.CertificatePath {
		t.Fatal("retry did not preserve the selected initial TLS material", err)
	}
}

func TestPanelInitialEndpointDefaultsIPv6AndExplicitChoices(t *testing.T) {
	cfg := panelTestConfig(t, t.TempDir())
	ip, err := initialPanelEndpoint(&cfg, "2001:db8::1", false)
	if err != nil || ip != "2001:db8::1" || cfg.Listen != ":7788" || cfg.PublicURL != "https://[2001:db8::1]:7788" {
		t.Fatal("IPv6 default endpoint", err)
	}
	external := panelTestConfig(t, t.TempDir())
	external.Listen = "0.0.0.0:7788"
	external.PublicURL = "https://192.0.2.1"
	if _, err = initialPanelEndpoint(&external, "192.0.2.1", true); err != nil || external.PublicURL != "https://192.0.2.1" {
		t.Fatal("selected external port was not preserved", err)
	}
	invalid := panelTestConfig(t, t.TempDir())
	invalid.PublicURL = "https://chosen.example.invalid"
	if _, err = initialPanelEndpoint(&invalid, "192.0.2.1", false); err == nil {
		t.Fatal("contradictory explicit origin accepted")
	}
}
