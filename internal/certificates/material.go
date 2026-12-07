// Package certificates owns reusable certificate material generation,
// validation and protected immutable generations. It has no dependency
// on an engine, issuer daemon, public listener, or central controller.
package certificates

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const CertificateFile = "fullchain.pem"
const KeyFile = "privkey.pem"

var ErrNotCurrentlyValid = errors.New("selected certificate is not currently valid")

// Pair validates the actual key match and parses every certificate in the
// selected chain. It makes no claim about public trust, reachability, or
// the consumer's peer verification policy.
func ParsePair(cert, key []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, fmt.Errorf("invalid TLS certificate/private key pair: %w", err)
	}
	for i, raw := range pair.Certificate {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, errors.New("invalid certificate in TLS chain")
		}
		if i == 0 {
			pair.Leaf = c
		}
	}
	return &pair, nil
}

// CheckIdentity is an explicit serving-identity check, not a CA trust
// check. Reading retained material and observing expired certificates are
// still possible. A DNS/IP identity is checked only when selected.
func CheckIdentity(pair *tls.Certificate, names []string, now time.Time) error {
	if pair == nil || pair.Leaf == nil {
		return errors.New("certificate leaf unavailable")
	}
	for _, name := range names {
		if err := pair.Leaf.VerifyHostname(name); err != nil {
			return err
		}
	}
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return ErrNotCurrentlyValid
	}
	return nil
}

// Retain only actual certificate blocks, in their original chain order.
// Avoid storing arbitrary text or an inadvertently combined private key
// in the certificate member. The canonical chain identifies a generation.
func canonicalChain(raw []byte) ([]byte, error) {
	var out []byte
	for len(bytes.TrimSpace(raw)) != 0 {
		raw = bytes.TrimSpace(raw)
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("expected a PEM certificate chain")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid PEM certificate chain")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, errors.New("invalid certificate in PEM chain")
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		raw = rest
	}
	if len(out) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	return out, nil
}
