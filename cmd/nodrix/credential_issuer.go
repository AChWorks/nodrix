package main

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type clientRenewalConfig struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	SHA256      string `json:"sha256"`
}

func (r *controllerRuntime) clientIssuer() *controller.ClientIssuer {
	p := r.config.ClientRenewal
	if p == nil {
		return nil
	}
	if !protocol.ValidDigest(p.SHA256) || !filepath.IsAbs(p.Certificate) || !filepath.IsAbs(p.Key) {
		slog.Warn("Agent credential renewal unavailable: select protected absolute issuer paths and the exact public chain digest")
		return nil
	}
	issuer, chain, err := selectedNodeIssuer(r.config, r.tls.ClientCAs, r.material.Certificate, p.Certificate, p.Key, p.SHA256, time.Now())
	if err != nil {
		slog.Warn("Agent credential renewal unavailable", diagnostic.Describe(err).Attrs()...)
		return nil
	}
	return &controller.ClientIssuer{Certificate: issuer, Issue: func(node string, old *x509.Certificate, csr *x509.CertificateRequest) ([][]byte, error) {
		now := time.Now().UTC().Truncate(time.Second)
		expiry := now.Add(old.NotAfter.Sub(old.NotBefore))
		// Constrain the successor to one actually trusted issuer path.
		intermediates := x509.NewCertPool()
		intermediates.AppendCertsFromPEM(chain)
		paths, err := issuer.Verify(x509.VerifyOptions{Roots: r.tls.ClientCAs, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		if err != nil {
			return nil, err
		}
		var until time.Time
		for _, path := range paths {
			end := expiry
			for _, cert := range path {
				if cert.NotAfter.Before(end) {
					end = cert.NotAfter
				}
			}
			if end.After(until) {
				until = end
			}
		}
		if !until.After(old.NotAfter) {
			return nil, diagnostic.Known("credential.issuer", "configuration", errors.New("client issuer has no remaining extension; recover issuer trust or stage a trusted replacement"))
		}
		issued, err := signNodeClient(node, csr, issuer, chain, p.Key, now, until)
		if err != nil {
			return nil, err
		}
		ders, leaf, _, err := identityCertificateChain(issued)
		if err != nil {
			return nil, err
		}
		for _, at := range []time.Time{now, until} {
			if err = validateIdentityClient(ders, leaf, csr, r.tls.ClientCAs, at); err != nil {
				return nil, err
			}
		}
		return ders, nil
	}}
}
