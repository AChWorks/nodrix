package controller

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"testing"
	"time"
)

func TestCredentialIssuerRequiresCurrentVerifiedChain(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{Raw: []byte("leaf"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), Subject: pkix.Name{CommonName: "node-a"}}
	ca := &x509.Certificate{Raw: []byte("issuer"), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour)}
	request := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, ca}}}}
	issuer := &ClientIssuer{Certificate: ca, Issue: func(string, *x509.Certificate, *x509.CertificateRequest) ([][]byte, error) { return nil, nil }}
	if !issuer.managed(request, "node-a") || issuer.managed(request, "node-b") {
		t.Fatal("incorrect managed node selection")
	}
	issuer.Certificate = &x509.Certificate{Raw: []byte("different")}
	if issuer.managed(request, "node-a") || verifiedClient(request, nil) == nil {
		t.Fatal("external client incorrectly selected or denied")
	}
	ca.NotAfter = now
	if verifiedClient(request, nil) != nil {
		t.Fatal("expired trust on pooled connection")
	}
	ca.NotAfter = now.Add(time.Hour)
	leaf.NotAfter = now
	if verifiedClient(request, nil) != nil {
		t.Fatal("expired leaf on pooled connection")
	}
}
