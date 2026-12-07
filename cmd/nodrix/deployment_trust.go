package main

import (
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
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/net/idna"
)

// Optional first-install material. Existing/external trust remains valid;
// this never changes runtime configuration, OS trust, or a live CA.
type localControllerTrustPlan struct {
	Directory         string   `json:"directory"`
	Names             []string `json:"names"`
	AuthorityNotAfter string   `json:"authority_not_after"`
	ServingNotAfter   string   `json:"serving_not_after"`
}
type controllerTrustSelection struct {
	Names             []string `json:"names"`
	AuthorityNotAfter string   `json:"authority_not_after"`
	ServingNotAfter   string   `json:"serving_not_after"`
}
type controllerTrustRecord struct {
	Selection        controllerTrustSelection `json:"selection"`
	ServerCASHA256   string                   `json:"server_ca_sha256"`
	ClientCASHA256   string                   `json:"client_ca_sha256"`
	ServingPEMSHA256 string                   `json:"serving_pem_sha256"`
}
type controllerTrustResult struct {
	State           string                   `json:"state"`
	Selection       controllerTrustSelection `json:"selection"`
	TLS             tlsFiles                 `json:"tls"`
	ServerCA        string                   `json:"server_ca"`
	ServerCASHA256  string                   `json:"server_ca_sha256"`
	ServingSHA256   string                   `json:"serving_sha256"`
	ClientCASHA256  string                   `json:"client_ca_sha256"`
	ClientIssuerKey string                   `json:"client_issuer_key"`
	ServerIssuerKey string                   `json:"server_issuer_key"`
}

const (
	trustSelectionFile = "selection.json"
	trustServingCert   = "server.pem"
	trustServingKey    = "server.key"
	trustServerCA      = "server-ca.pem"
	trustServerIssuer  = "server-ca.key"
	trustClientCA      = "client-ca.pem"
	trustClientIssuer  = "client-ca.key"
)

func controllerTrustSelectionFor(p localControllerTrustPlan, now time.Time) (controllerTrustSelection, error) {
	s := controllerTrustSelection{Names: []string{}}
	if !identityDirectory(p.Directory) {
		return s, lifecycleArgument("select an absolute private trust directory")
	}
	authority, e := time.Parse(time.RFC3339, p.AuthorityNotAfter)
	if e != nil {
		return s, lifecycleArgument("select authority expiration in RFC3339")
	}
	serving, e := time.Parse(time.RFC3339, p.ServingNotAfter)
	if e != nil {
		return s, lifecycleArgument("select serving expiration in RFC3339")
	}
	authority, serving = authority.UTC().Truncate(time.Second), serving.UTC().Truncate(time.Second)
	if !authority.After(now) || !serving.After(now) || serving.After(authority) {
		return s, lifecycleArgument("select future certificate lifetimes within the issuing authority validity")
	}
	s.AuthorityNotAfter, s.ServingNotAfter = authority.Format(time.RFC3339), serving.Format(time.RFC3339)
	for _, name := range p.Names {
		if ip := net.ParseIP(name); ip != nil {
			name = ip.String()
		} else {
			var err error
			name, err = idna.Lookup.ToASCII(strings.TrimSuffix(strings.ToLower(name), "."))
			if err != nil || name == "" || strings.ContainsAny(name, "*/\\:@ \t\r\n") {
				return s, lifecycleArgument("select concrete Controller DNS names or IP addresses, not URLs")
			}
			// VerifyHostname implements the same name semantics as the TLS
			// consumer; an endpoint is never inferred from the listen address.
			if (&x509.Certificate{DNSNames: []string{name}}).VerifyHostname(name) != nil {
				return s, lifecycleArgument("select a valid Controller DNS name")
			}
		}
		if !slices.Contains(s.Names, name) {
			s.Names = append(s.Names, name)
		}
	}
	if len(s.Names) == 0 {
		return s, lifecycleArgument("select at least one actual Controller TLS endpoint name")
	}
	slices.Sort(s.Names)
	return s, nil
}
func trustSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err == nil && n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, err
}
func trustCertificate(template, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) ([]byte, []byte, *x509.Certificate, error) {
	serial, err := trustSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	template.SerialNumber = serial
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(keyDER)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), cert, nil
}
func controllerTrustMaterial(root *os.Root, s controllerTrustSelection, now time.Time) error {
	expiry, _ := time.Parse(time.RFC3339, s.AuthorityNotAfter)
	servingExpiry, _ := time.Parse(time.RFC3339, s.ServingNotAfter)
	authority := func(label string, usage x509.ExtKeyUsage, certName, keyName string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		template := &x509.Certificate{Subject: pkix.Name{CommonName: label}, NotBefore: now, NotAfter: expiry, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		cert, private, parsed, err := trustCertificate(template, template, key, key)
		if err != nil {
			return nil, nil, err
		}
		defer clear(private)
		if err = identityWrite(root, certName, cert); err != nil {
			return nil, nil, err
		}
		if err = identityWrite(root, keyName, private); err != nil {
			return nil, nil, err
		}
		return parsed, key, nil
	}
	serverCA, issuer, err := authority("NODRIX serving authority", x509.ExtKeyUsageServerAuth, trustServerCA, trustServerIssuer)
	if err != nil {
		return err
	}
	if _, _, err = authority("NODRIX node client authority", x509.ExtKeyUsageClientAuth, trustClientCA, trustClientIssuer); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{Subject: pkix.Name{CommonName: "NODRIX Controller"}, NotBefore: now, NotAfter: servingExpiry, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, name := range s.Names {
		if ip := net.ParseIP(name); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, name)
		}
	}
	cert, private, _, err := trustCertificate(leaf, serverCA, key, issuer)
	if err != nil {
		return err
	}
	defer clear(private)
	if err = identityWrite(root, trustServingCert, cert); err != nil {
		return err
	}
	return identityWrite(root, trustServingKey, private)
}
func reconcileControllerTrust(directory string, s controllerTrustSelection, now time.Time) (out controllerTrustResult, err error) {
	if err = checkIdentityDirectory(directory); err != nil {
		return out, err
	}
	raw, err := readIdentityPrivate(filepath.Join(directory, trustSelectionFile))
	if err != nil {
		return out, err
	}
	var record controllerTrustRecord
	if err = decodeConfig(strings.NewReader(string(raw)), &record); err != nil {
		return out, identityFailure("trust_selection", "integrity", "invalid retained trust selection record", err)
	}
	if !slices.Equal(record.Selection.Names, s.Names) || record.Selection.AuthorityNotAfter != s.AuthorityNotAfter || record.Selection.ServingNotAfter != s.ServingNotAfter {
		return out, identityFailure("trust_selection", "conflict", "existing trust differs; reconcile the original selected names and lifetimes", nil)
	}
	pair := func(cert, key string) (*x509.Certificate, []byte, error) {
		certRaw, e := readIdentityPrivate(filepath.Join(directory, cert))
		if e != nil {
			return nil, nil, e
		}
		keyRaw, e := readIdentityPrivate(filepath.Join(directory, key))
		if e != nil {
			return nil, nil, e
		}
		defer clear(keyRaw)
		p, e := tls.X509KeyPair(certRaw, keyRaw)
		if e != nil || len(p.Certificate) != 1 {
			return nil, nil, identityFailure("trust_pair", "integrity", "retained trust certificate/key pair differs", nil)
		}
		leaf, e := x509.ParseCertificate(p.Certificate[0])
		return leaf, certRaw, e
	}
	serving, servingRaw, err := pair(trustServingCert, trustServingKey)
	if err != nil {
		return out, err
	}
	server, serverRaw, err := pair(trustServerCA, trustServerIssuer)
	if err != nil {
		return out, err
	}
	client, clientRaw, err := pair(trustClientCA, trustClientIssuer)
	if err != nil {
		return out, err
	}
	authorityExpiry, _ := time.Parse(time.RFC3339, s.AuthorityNotAfter)
	leafExpiry, _ := time.Parse(time.RFC3339, s.ServingNotAfter)
	if serving.IsCA || !server.IsCA || !client.IsCA || !server.NotAfter.Equal(authorityExpiry) || !client.NotAfter.Equal(authorityExpiry) || !serving.NotAfter.Equal(leafExpiry) ||
		server.CheckSignatureFrom(server) != nil || client.CheckSignatureFrom(client) != nil || serving.CheckSignatureFrom(server) != nil ||
		!slices.Equal(serving.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || !slices.Equal(server.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || !slices.Equal(client.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		return out, identityFailure("trust_material", "integrity", "retained trust certificate purposes or lifetimes differ", nil)
	}
	for _, p := range [][2]*x509.Certificate{{server, client}, {server, serving}, {client, serving}} {
		same, e := sameIdentityPublicKey(p[0].PublicKey, p[1].PublicKey)
		if e != nil || same {
			return out, identityFailure("trust_keys", "integrity", "serving and issuing identities must be distinct", nil)
		}
	}
	names := slices.Clone(serving.DNSNames)
	for _, ip := range serving.IPAddresses {
		names = append(names, ip.String())
	}
	slices.Sort(names)
	if !slices.Equal(names, s.Names) {
		return out, identityFailure("trust_names", "integrity", "retained serving names differ", nil)
	}
	roots, err := identityRoots(serverRaw)
	if err != nil {
		return out, err
	}
	clientRoots, err := identityRoots(clientRaw)
	if err != nil {
		return out, err
	}
	for _, at := range []time.Time{now, leafExpiry} {
		for _, name := range s.Names {
			if err = verifyRecoveryChain([][]byte{serving.Raw}, roots, name, x509.ExtKeyUsageServerAuth, at); err != nil {
				return out, identityFailure("trust_serving", "validation", "selected serving trust is not valid", err)
			}
		}
	}
	if err = verifyRecoveryChain([][]byte{client.Raw}, clientRoots, "", x509.ExtKeyUsageClientAuth, now); err != nil {
		return out, identityFailure("trust_client", "validation", "selected Node issuer is not valid", err)
	}
	if record.ServerCASHA256 != protocol.Digest(serverRaw) || record.ClientCASHA256 != protocol.Digest(clientRaw) || record.ServingPEMSHA256 != protocol.Digest(servingRaw) {
		return out, identityFailure("trust_material", "integrity", "retained trust identity differs from original publication", nil)
	}
	out = controllerTrustResult{State: "trust_prepared", Selection: s, TLS: tlsFiles{Cert: filepath.Join(directory, trustServingCert), Key: filepath.Join(directory, trustServingKey), CA: filepath.Join(directory, trustClientCA)}, ServerCA: filepath.Join(directory, trustServerCA), ServerCASHA256: protocol.Digest(serverRaw), ServingSHA256: protocol.Digest(serving.Raw), ClientCASHA256: protocol.Digest(clientRaw), ClientIssuerKey: filepath.Join(directory, trustClientIssuer), ServerIssuerKey: filepath.Join(directory, trustServerIssuer)}
	return out, nil
}
func prepareControllerTrust(ctx context.Context, p localControllerTrustPlan) (controllerTrustResult, error) {
	if err := ctx.Err(); err != nil {
		return controllerTrustResult{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	s, err := controllerTrustSelectionFor(p, now)
	if err != nil {
		return controllerTrustResult{}, err
	}
	if _, err = os.Lstat(p.Directory); err == nil {
		return reconcileControllerTrust(p.Directory, s, now)
	} else if !errors.Is(err, os.ErrNotExist) {
		return controllerTrustResult{}, err
	}
	if err = deployment.TrustedInstallDirectory(filepath.Dir(p.Directory)); err != nil {
		return controllerTrustResult{}, err
	}
	_, err = privatefs.Publish(ctx, p.Directory, "deployment.controller_trust", ".nodrix-trust-", func(root *os.Root, _ string) error {
		if e := controllerTrustMaterial(root, s, now); e != nil {
			return e
		}
		record := controllerTrustRecord{Selection: s}
		for _, v := range []struct {
			name   string
			digest *string
		}{{trustServerCA, &record.ServerCASHA256}, {trustClientCA, &record.ClientCASHA256}, {trustServingCert, &record.ServingPEMSHA256}} {
			raw, e := root.ReadFile(v.name)
			if e != nil {
				return e
			}
			*v.digest = protocol.Digest(raw)
		}
		raw, e := json.Marshal(record)
		if e != nil {
			return e
		}
		return identityWrite(root, trustSelectionFile, raw)
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return controllerTrustResult{}, err
	}
	return reconcileControllerTrust(p.Directory, s, now)
}
