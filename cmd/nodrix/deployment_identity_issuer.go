package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// An explicit local signing operation, not a network CA or a replacement
// Controller trust policy. Read the selected Controller's public trust
// and serving certificate, never its serving private key.
type localClientIssuePlan struct {
	Directory         string `json:"directory"`
	ControllerConfig  string `json:"controller_config"`
	IssuerCertificate string `json:"issuer_certificate"`
	IssuerKey         string `json:"issuer_key"`
	IssuerSHA256      string `json:"issuer_sha256,omitempty"`
	Request           string `json:"request"`
	RequestSHA256     string `json:"request_sha256"`
	NotAfter          string `json:"not_after"`
}

type clientIssueSelection struct {
	RequestSHA256  string `json:"request_sha256"`
	ClientCASHA256 string `json:"client_ca_sha256"`
	IssuerSHA256   string `json:"issuer_sha256"`
	NotAfter       string `json:"not_after"`
}

type clientIssueResult struct {
	RequestSHA256     string `json:"request_sha256"`
	CertificateSHA256 string `json:"certificate_sha256"`
	NotAfter          string `json:"not_after"`
}

const clientIssueSelectionMember = "selection.json"

func identityCertificateChain(raw []byte) (chain [][]byte, leaf *x509.Certificate, canonical []byte, err error) {
	// Only public certificate bytes are ever staged, including if a
	// selected PEM source happens to contain additional material.
	chain, leaf, err = publicCertificateChain(raw)
	if err != nil {
		return nil, nil, nil, identityFailure("certificate", "configuration", "selected public certificate chain unavailable", err)
	}
	for _, der := range chain {
		if _, e := x509.ParseCertificate(der); e != nil {
			return nil, nil, nil, identityFailure("certificate", "validation", "invalid selected public certificate chain", e)
		}
		canonical = append(canonical, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return
}

func validateIdentityClient(chain [][]byte, leaf *x509.Certificate, csr *x509.CertificateRequest, roots *x509.CertPool, now time.Time) error {
	if leaf == nil || leaf.IsCA {
		return identityFailure("certificate", "integrity", "selected client certificate does not match the Node request", nil)
	}
	equal, err := sameIdentityPublicKey(leaf.PublicKey, csr.PublicKey)
	if err != nil || !equal {
		return identityFailure("certificate", "integrity", "selected client certificate does not match the Node request", nil)
	}
	if err := verifyRecoveryChain(chain, roots, "", x509.ExtKeyUsageClientAuth, now); err != nil {
		// Preserve strict verification at the Node's actual time. The
		// typed error identifies the certificate that failed validity,
		// including an issuer; never infer clock skew from other errors.
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired && invalid.Cert != nil {
			if now.Before(invalid.Cert.NotBefore) {
				return identityFailure(deployment.SSHInstallCertificateNotYetValid, "validation", "a client trust certificate is not yet valid at the local verification time; check Controller and Node system clocks and retry the original enrollment", err)
			}
			if now.After(invalid.Cert.NotAfter) {
				return identityFailure(deployment.SSHInstallCertificateExpired, "validation", "a client trust certificate has expired at the local verification time; check system clocks and the selected certificate validity", err)
			}
		}
		return identityFailure("certificate_trust", "validation", "client certificate is not valid under the selected Controller client trust", err)
	}
	return nil
}

func identityControllerConfigReadFailure(err error) error {
	if errors.Is(err, errUnexpectedConfigOwner) {
		return identityFailure("controller", "configuration", "selected Controller configuration belongs to another account; run issuance as its authorized configuration owner", err)
	}
	return identityFailure("controller", "configuration", "selected Controller configuration unavailable", err)
}

func issueLocalNodeClient(ctx context.Context, p localClientIssuePlan) (out clientIssueResult, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	requestRaw, err := readConfigBytes(p.Request)
	if err != nil {
		return out, identityFailure("request", "configuration", "selected public identity request unavailable", err)
	}
	cfgRaw, err := readConfigBytes(p.ControllerConfig)
	if err != nil {
		return out, identityControllerConfigReadFailure(err)
	}
	cfg, err := decodeControllerRuntimeConfig(cfgRaw)
	if err != nil {
		return out, identityFailure("controller", "configuration", "selected Controller configuration unavailable", err)
	}
	trust, err := readConfigBytes(cfg.TLS.CA)
	if err != nil {
		return out, identityFailure("controller_trust", "configuration", "selected Controller client CA unavailable", err)
	}
	servingRaw, err := readConfigBytes(cfg.TLS.Cert)
	if err != nil {
		return out, identityFailure("controller_certificate", "configuration", "selected Controller public serving certificate unavailable", err)
	}
	return issueSelectedNodeClient(ctx, p, requestRaw, cfg, trust, servingRaw)
}

// Shared validation of the selected dedicated Node issuer, without reading its private key.
func selectedNodeIssuer(cfg controllerConfig, roots *x509.CertPool, servingRaw []byte, certFile, keyFile, expectedDigest string, times ...time.Time) (*x509.Certificate, []byte, error) {
	_, serving, _, err := identityCertificateChain(servingRaw)
	if err != nil {
		return nil, nil, err
	}
	issuerRaw, err := readConfigBytes(certFile)
	if err != nil {
		return nil, nil, identityFailure("issuer", "configuration", "selected dedicated issuer certificate unavailable", err)
	}
	issuerChain, issuer, issuerPEM, err := identityCertificateChain(issuerRaw)
	if err != nil {
		return nil, nil, err
	}
	if expectedDigest != "" && protocol.Digest(issuerPEM) != expectedDigest {
		return nil, nil, identityFailure("issuer", "conflict", "dedicated issuer differs from the exact selected certificate", nil)
	}
	sameServingKey, e := sameIdentityPublicKey(issuer.PublicKey, serving.PublicKey)
	if e != nil || sameServingKey || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCertSign == 0 ||
		filepath.Clean(keyFile) == filepath.Clean(cfg.TLS.Key) {
		return nil, nil, identityFailure("issuer", "configuration", "select a dedicated CA signing key distinct from the Controller serving identity", nil)
	}
	for _, at := range times {
		if err = verifyRecoveryChain(issuerChain, roots, "", x509.ExtKeyUsageClientAuth, at); err != nil {
			return nil, nil, identityFailure("issuer_trust", "validation", "selected dedicated issuer is not trusted for the requested client lifetime", err)
		}
	}
	return issuer, issuerPEM, nil
}

// The panel uses the running Controller's captured public trust and
// serving certificate, rather than reading another config from disk.
func issueSelectedNodeClient(ctx context.Context, p localClientIssuePlan, requestRaw []byte, cfg controllerConfig, trust, servingRaw []byte) (out clientIssueResult, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	if !identityDirectory(p.Directory) || !protocol.ValidDigest(p.RequestSHA256) {
		return out, identityFailure("issue_selection", "validation", "select new protected issue directory and exact public request digest", nil)
	}
	expiry, err := time.Parse(time.RFC3339, p.NotAfter)
	now := time.Now().UTC().Truncate(time.Second)
	expiry = expiry.UTC().Truncate(time.Second)
	if err != nil || !expiry.After(now) {
		return out, identityFailure("validity", "validation", "select a future client certificate expiry", err)
	}
	if protocol.Digest(requestRaw) != p.RequestSHA256 {
		return out, identityFailure("request", "integrity", "selected public request differs from accepted digest", nil)
	}
	req, csr, err := decodeNodeIdentityRequest(requestRaw)
	if err != nil {
		return out, err
	}
	if cfg.Epoch != req.Epoch {
		return out, identityFailure("controller", "conflict", "selected Controller epoch differs from Node request", nil)
	}
	trust, err = identityPublicTrust(trust)
	if err != nil {
		return out, err
	}
	if req.ClientCASHA256 != protocol.Digest(trust) {
		return out, identityFailure("controller_trust", "conflict", "selected Controller client trust differs from accepted Node request", nil)
	}
	roots, err := identityRoots(trust)
	if err != nil {
		return out, err
	}
	issuer, issuerPEM, err := selectedNodeIssuer(cfg, roots, servingRaw, p.IssuerCertificate, p.IssuerKey, p.IssuerSHA256, now, expiry)
	if err != nil {
		return out, err
	}
	selection := clientIssueSelection{RequestSHA256: p.RequestSHA256, ClientCASHA256: req.ClientCASHA256, IssuerSHA256: protocol.Digest(issuerPEM), NotAfter: expiry.Format(time.RFC3339)}
	selectionRaw, err := json.Marshal(selection)
	if err != nil {
		return out, err
	}
	validate := func(raw []byte) (clientIssueResult, error) {
		chain, leaf, _, e := identityCertificateChain(raw)
		if e != nil {
			return out, e
		}
		if leaf.Subject.CommonName != req.Node || !leaf.NotAfter.Equal(expiry) ||
			leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
			leaf.CheckSignatureFrom(issuer) != nil {
			return out, identityFailure("issued_certificate", "integrity", "retained client certificate differs from the selected issuance", nil)
		}
		if e = validateIdentityClient(chain, leaf, csr, roots, now); e != nil {
			return out, e
		}
		// A child lifetime cannot silently outlast the selected chain.
		if e = validateIdentityClient(chain, leaf, csr, roots, expiry); e != nil {
			return out, e
		}
		return clientIssueResult{RequestSHA256: p.RequestSHA256, CertificateSHA256: protocol.Digest(leaf.Raw), NotAfter: selection.NotAfter}, nil
	}
	reconcile := func() (clientIssueResult, error) {
		if e := checkIdentityDirectory(p.Directory); e != nil {
			return out, e
		}
		prior, e := readIdentityPrivate(filepath.Join(p.Directory, clientIssueSelectionMember))
		if e != nil {
			return out, e
		}
		if !bytes.Equal(prior, selectionRaw) {
			return out, identityFailure("issue_selection", "conflict", "existing issuance differs; select original request and validity", nil)
		}
		raw, e := readIdentityPrivate(filepath.Join(p.Directory, nodeIdentityCert))
		if e != nil {
			return out, e
		}
		return validate(raw)
	}
	if _, e := os.Lstat(p.Directory); e == nil {
		return reconcile()
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	// Do not read the issuer key at all when reconciling an existing
	// exact publication. No key recovery or auto-generation is inferred.
	if err = deployment.TrustedInstallDirectory(filepath.Dir(p.Directory)); err != nil {
		return out, err
	}
	chainPEM, err := signNodeClient(req.Node, csr, issuer, issuerPEM, p.IssuerKey, now, expiry)
	if err != nil {
		return out, err
	}
	if _, err = validate(chainPEM); err != nil {
		return out, err
	}
	_, err = privatefs.Publish(ctx, p.Directory, "deployment.identity.issue", ".nodrix-issued-", func(root *os.Root, _ string) error {
		if e := identityWrite(root, clientIssueSelectionMember, selectionRaw); e != nil {
			return e
		}
		return identityWrite(root, nodeIdentityCert, chainPEM)
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return out, err
	}
	return reconcile()
}

type localNodeFinalizePlan struct {
	Directory             string `json:"directory"`
	RequestSHA256         string `json:"request_sha256"`
	Certificate           string `json:"certificate"`
	RegistrationExpiresAt string `json:"registration_expires_at"`
}
type localNodeFinalizeResult struct {
	RequestSHA256 string                    `json:"request_sha256"`
	Configuration artifact.Identity         `json:"configuration"`
	Registration  protocol.NodeRegistration `json:"registration"`
}

// The built-in and external issuer paths converge here. Only an exact
// trusted public client certificate can complete the prepared identity.
// The ordinary existing digest admission is still a separate operation.
func finalizeLocalNodeIdentity(ctx context.Context, p localNodeFinalizePlan) (out localNodeFinalizeResult, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	if _, err = protocol.ParseRegistrationExpiry(p.RegistrationExpiresAt); err != nil {
		return out, identityFailure("registration_expiry", "validation", "select ordinary registration expiry", err)
	}
	node, err := readLocalNodeIdentity(p.Directory)
	if err != nil {
		return out, err
	}
	if p.RequestSHA256 != node.result.RequestSHA256 {
		return out, identityFailure("request", "conflict", "selected Node request differs from retained identity", nil)
	}
	raw, err := readConfigBytes(p.Certificate)
	if err != nil {
		return out, identityFailure("certificate", "configuration", "selected public client certificate unavailable", err)
	}
	return finalizeSelectedNodeIdentity(ctx, p.Directory, p.RegistrationExpiresAt, node, raw)
}

// Shared finalization for a locally selected public certificate response.
func finalizeSelectedNodeIdentity(ctx context.Context, directory, registrationExpiry string, node localNodeIdentity, raw []byte) (out localNodeFinalizeResult, err error) {
	if err = ctx.Err(); err != nil {
		return
	}
	if _, err = protocol.ParseRegistrationExpiry(registrationExpiry); err != nil {
		return out, identityFailure("registration_expiry", "validation", "select ordinary registration expiry", err)
	}
	chain, leaf, canonical, err := identityCertificateChain(raw)
	if err != nil {
		return out, err
	}
	roots, err := identityRoots(node.clientCA)
	if err != nil {
		return out, err
	}
	if err = validateIdentityClient(chain, leaf, node.csr, roots, time.Now()); err != nil {
		return out, err
	}
	destination := filepath.Join(directory, nodeIdentityCertDir)
	_, err = privatefs.Publish(ctx, destination, "deployment.identity.finalize", ".nodrix-client-", func(root *os.Root, _ string) error {
		return identityWrite(root, nodeIdentityCert, canonical)
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return out, err
	}
	if err = checkIdentityDirectory(destination); err != nil {
		return out, err
	}
	retained, err := readIdentityPrivate(filepath.Join(destination, nodeIdentityCert))
	if err != nil {
		return out, err
	}
	if !bytes.Equal(retained, canonical) {
		return out, identityFailure("certificate", "conflict", "existing client certificate differs; preserve original identity and reconcile", nil)
	}
	// Reuse the actual registration consumer, including its existing join
	// expiry semantics and exact TLS certificate digest.
	reg, err := prepareAgentRegistration(node.configuration, registrationExpiry, node.result.Request.Epoch)
	if err != nil {
		return out, err
	}
	if reg.CertificateSHA256 != protocol.Digest(leaf.Raw) || reg.JoinSHA256 != node.result.Request.JoinSHA256 || reg.Node != node.result.Request.Node {
		return out, identityFailure("registration", "integrity", "observed registration differs from retained identity", nil)
	}
	return localNodeFinalizeResult{RequestSHA256: node.result.RequestSHA256, Configuration: node.result.Request.Configuration, Registration: reg}, nil
}

func signNodeClient(node string, csr *x509.CertificateRequest, issuer *x509.Certificate, issuerPEM []byte, keyPath string, now, expiry time.Time) ([]byte, error) {
	keyRaw, err := readIdentityPrivate(keyPath)
	if err != nil {
		return nil, err
	}
	defer clear(keyRaw)
	pair, err := tls.X509KeyPair(issuerPEM, keyRaw)
	if err != nil {
		return nil, identityFailure("issuer_key", "configuration", "selected issuer certificate and private key do not match", err)
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, identityFailure("issuer_key", "configuration", "selected issuer key cannot sign certificates", nil)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	// Construct a client-only certificate. Never copy CSR-controlled SAN,
	// key-usage, CA or other extension requests into the issued identity.
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: node}, NotBefore: now, NotAfter: expiry, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, csr.PublicKey, signer)
	if err != nil {
		return nil, identityFailure("issue", "validation", "selected issuer could not issue client certificate", err)
	}
	chainPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), issuerPEM...)
	return chainPEM, nil
}
