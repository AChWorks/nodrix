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
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

const CertificateFile = "fullchain.pem"
const KeyFile = "privkey.pem"

var ErrNotCurrentlyValid = errors.New("selected certificate is not currently valid")

// Only static authored detail crosses the diagnostic boundary; the
// underlying TLS/parser/OS error remains available to local callers.
func invalid(stage, detail string, cause error) error {
	if cause == nil {
		cause = errors.New(detail)
	}
	return diagnostic.WithDetail("certificates."+stage, "configuration", detail, cause)
}

// Pair validates the actual key match and parses every certificate in the
// selected chain. It makes no claim about public trust, reachability, or
// the consumer's peer verification policy.
func ParsePair(cert, key []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, invalid("pair", "certificate or private key is malformed or they do not match", err)
	}
	for i, raw := range pair.Certificate {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, invalid("chain", "invalid certificate in TLS chain", err)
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
		return invalid("identity", "certificate leaf unavailable", nil)
	}
	for _, name := range names {
		if err := pair.Leaf.VerifyHostname(name); err != nil {
			return err
		}
	}
	if now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		return invalid("validity", "selected certificate is expired or not yet valid", ErrNotCurrentlyValid)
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
			return nil, invalid("chain", "expected a PEM certificate chain", nil)
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, invalid("chain", "invalid PEM certificate chain", nil)
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, invalid("chain", "invalid certificate in PEM chain", nil)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		raw = rest
	}
	if len(out) == 0 {
		return nil, invalid("chain", "empty certificate chain", nil)
	}
	return out, nil
}
