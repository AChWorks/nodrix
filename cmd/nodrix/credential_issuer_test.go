package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestRenewalIssuerBoundaries(t *testing.T) {
	f := newIdentityFixture(t)
	trust, err := prepareControllerTrust(context.Background(), trustFixturePlan(filepath.Join(f.dir, "renewal")))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	raw, err := os.ReadFile(f.controller)
	if err != nil || json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("fixture config")
	}
	cfg["tls"] = trust.TLS
	cfg["client_renewal"] = clientRenewalConfig{Certificate: trust.TLS.CA, Key: trust.ClientIssuerKey, SHA256: trust.ClientCASHA256}
	f.writeJSON(f.controller, cfg)
	loaded, err := loadControllerRuntime(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	rt := &controllerRuntime{loadedController: loaded}
	issuer := rt.clientIssuer()
	if issuer == nil {
		t.Fatal("missing dedicated issuer")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "renewable"}, DNSNames: []string{"ignored.invalid"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{90 * time.Second, 80 * time.Hour} {
		now := time.Now().Truncate(time.Second)
		old := &x509.Certificate{NotBefore: now.Add(-ttl * 3 / 4), NotAfter: now.Add(ttl / 4)}
		chain, e := issuer.Issue("renewable", old, csr)
		if e != nil {
			t.Fatal(e)
		}
		leaf, e := x509.ParseCertificate(chain[0])
		if e != nil || leaf.CheckSignatureFrom(issuer.Certificate) != nil || leaf.IsCA || len(leaf.DNSNames) > 0 || leaf.Subject.CommonName != "renewable" ||
			len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
			t.Fatal("invalid successor profile", e)
		}
		if ttl < time.Hour && leaf.NotAfter.Sub(leaf.NotBefore) != ttl || ttl > time.Hour && !leaf.NotAfter.Equal(issuer.Certificate.NotAfter) {
			t.Fatal("selected lifetime not preserved or issuer outlived")
		}
	}
	exhausted := &x509.Certificate{NotBefore: time.Now().Add(-time.Hour), NotAfter: issuer.Certificate.NotAfter}
	if _, err = issuer.Issue("renewable", exhausted, csr); err == nil {
		t.Fatal("extended an exhausted issuer")
	}
	rt.config.ClientRenewal.SHA256 = protocol.Digest([]byte("changed"))
	if rt.clientIssuer() != nil {
		t.Fatal("accepted different issuer")
	}
	rt.config.ClientRenewal.SHA256 = trust.ClientCASHA256
	rt.config.ClientRenewal.Key = trust.TLS.Key
	if rt.clientIssuer() != nil {
		t.Fatal("used the serving key")
	}
	proposal, err := prepareControllerRestoreConfig(rt.material.Config, f.dir, controllerRestoreBinding{})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeControllerRuntimeConfig(proposal)
	if err != nil || restored.ClientRenewal != nil {
		t.Fatal("automatically resumed archived issuer", err)
	}
}
