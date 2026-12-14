package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The new identity directory belongs to the selected local Agent account.
// Existing manual configs/keys and their admission contract are untouched.
// Only the signed public CSR and digests may leave this directory.
const (
	nodeIdentityConfig   = "agent.json"
	nodeIdentityKey      = "node.key"
	nodeIdentityJoin     = "join"
	nodeIdentityRequest  = "request.json"
	nodeIdentityServerCA = "controller-ca.pem"
	nodeIdentityClientCA = "client-ca.pem"
	nodeIdentityCertDir  = "client"
	nodeIdentityCert     = "cert.pem"
)

type localNodeIdentityPlan struct {
	Directory      string  `json:"directory"`
	ConfigTemplate string  `json:"config_template"`
	ClientCA       string  `json:"client_ca"`
	ExpectedUID    *uint32 `json:"expected_uid,omitempty"`
}

type localNodeIdentityRequest struct {
	Node           string            `json:"node"`
	Epoch          string            `json:"epoch"`
	Configuration  artifact.Identity `json:"configuration"`
	ServerCASHA256 string            `json:"server_ca_sha256"`
	ClientCASHA256 string            `json:"client_ca_sha256"`
	JoinSHA256     string            `json:"join_sha256"`
	CSR            string            `json:"csr"`
}

type localNodeIdentityResult struct {
	Request       localNodeIdentityRequest `json:"request"`
	RequestSHA256 string                   `json:"request_sha256"`
}

type localNodeIdentity struct {
	result        localNodeIdentityResult
	configuration []byte
	clientCA      []byte
	csr           *x509.CertificateRequest
}

func identityFailure(stage, class, detail string, cause error) error {
	if cause == nil {
		cause = errors.New(detail)
	}
	return diagnostic.WithDetail("deployment.identity."+stage, class, detail, cause)
}

func identityDirectory(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

// Generated credential files have the same private/no-follow ownership
// boundary as the selected SSH encryption key. Do not impose this new
// workflow's generated-file layout on pre-existing manual enrollment.
func readIdentityPrivate(path string) ([]byte, error) {
	f, err := openConfig(path)
	if err != nil {
		return nil, identityFailure("read", "configuration", "selected protected identity member unavailable", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, identityFailure("stat", "observation", "cannot inspect identity member", err)
	}
	if st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, identityFailure("permissions", "configuration", "identity material must be a private regular file with one link", nil)
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, identityFailure("read", "observation", "cannot read selected identity member", err)
	}
	return raw, nil
}

func checkIdentityDirectory(path string) error {
	if !identityDirectory(path) {
		return identityFailure("directory", "validation", "select an absolute identity directory", nil)
	}
	if err := deployment.TrustedInstallDirectory(path); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return identityFailure("directory", "observation", "cannot inspect selected identity directory", err)
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return identityFailure("directory", "configuration", "select a private directory owned by the local identity account", nil)
	}
	return nil
}

func identityWrite(root *os.Root, name string, raw []byte) error {
	return privatefs.WriteFile(root, name, 0600, func(w io.Writer) error {
		n, err := w.Write(raw)
		if err == nil && n != len(raw) {
			err = io.ErrShortWrite
		}
		return err
	})
}

// Canonicalize exactly the certificate blocks the existing Go trust
// loader accepts. In particular, a PEM block with headers is not a
// trusted certificate in AppendCertsFromPEM. Never promote such a block
// or copy unrelated private material into an identity directory.
func identityPublicTrust(raw []byte) ([]byte, error) {
	var canonical []byte
	for len(raw) > 0 {
		block, rest := pem.Decode(raw)
		if block == nil {
			break
		}
		raw = rest
		if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			continue
		}
		canonical = append(canonical, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
	}
	if len(canonical) == 0 {
		return nil, identityFailure("trust", "configuration", "select an existing public CA bundle", nil)
	}
	return canonical, nil
}

func identityRoots(raw []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, identityFailure("trust", "configuration", "select an existing public CA bundle", nil)
	}
	return pool, nil
}

func decodeNodeIdentityRequest(raw []byte) (r localNodeIdentityRequest, csr *x509.CertificateRequest, err error) {
	if e := decodeConfig(bytes.NewReader(raw), &r); e != nil {
		return r, nil, identityFailure("request", "validation", "invalid selected public identity request", e)
	}
	if !protocol.ValidID(r.Node) || !protocol.ValidID(r.Epoch) || !exactArtifact(r.Configuration) ||
		!protocol.ValidDigest(r.ServerCASHA256) || !protocol.ValidDigest(r.ClientCASHA256) || !protocol.ValidDigest(r.JoinSHA256) {
		return r, nil, identityFailure("request", "validation", "invalid node, epoch or request identity", nil)
	}
	block, rest := pem.Decode([]byte(r.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return r, nil, identityFailure("csr", "validation", "select one public certificate request", nil)
	}
	csr, err = x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.Subject.CommonName != r.Node {
		return r, nil, identityFailure("csr", "integrity", "certificate request does not identify selected node", err)
	}
	if err = csr.CheckSignature(); err != nil {
		return r, nil, identityFailure("csr", "integrity", "certificate request signature is invalid", err)
	}
	return r, csr, nil
}

// Compare parsed keys rather than certificate/CSR encoding variations.
func sameIdentityPublicKey(a, b any) (bool, error) {
	first, err := x509.MarshalPKIXPublicKey(a)
	if err != nil {
		return false, err
	}
	second, err := x509.MarshalPKIXPublicKey(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(first, second), nil
}

func identityKeyMatches(raw []byte, csr *x509.CertificateRequest) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return identityFailure("key", "integrity", "generated private key is invalid", nil)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes)
	if err != nil {
		return identityFailure("key", "integrity", "generated private key is invalid", err)
	}
	key, ok := parsed.(crypto.Signer)
	if !ok {
		return identityFailure("key", "integrity", "generated signing key is invalid", nil)
	}
	equal, err := sameIdentityPublicKey(key.Public(), csr.PublicKey)
	if err != nil || !equal {
		return identityFailure("key", "integrity", "local key differs from retained request", err)
	}
	return nil
}

func readLocalNodeIdentity(directory string) (out localNodeIdentity, err error) {
	if err = checkIdentityDirectory(directory); err != nil {
		return
	}
	read := func(name string) ([]byte, error) { return readIdentityPrivate(filepath.Join(directory, name)) }
	raw, err := read(nodeIdentityRequest)
	if err != nil {
		return
	}
	req, csr, err := decodeNodeIdentityRequest(raw)
	if err != nil {
		return
	}
	out.result = localNodeIdentityResult{Request: req, RequestSHA256: protocol.Digest(raw)}
	out.csr = csr
	out.configuration, err = read(nodeIdentityConfig)
	if err != nil {
		return
	}
	var c agentConfig
	if e := decodeConfig(bytes.NewReader(out.configuration), &c); e != nil {
		return out, identityFailure("configuration", "integrity", "invalid retained Agent configuration", e)
	}
	if bundleIdentity(out.configuration) != req.Configuration || c.Node != req.Node || c.Epoch != req.Epoch ||
		c.TLS.Cert != filepath.Join(directory, nodeIdentityCertDir, nodeIdentityCert) ||
		c.TLS.Key != filepath.Join(directory, nodeIdentityKey) || c.TLS.CA != filepath.Join(directory, nodeIdentityServerCA) ||
		c.JoinFile != filepath.Join(directory, nodeIdentityJoin) {
		return out, identityFailure("configuration", "integrity", "retained configuration differs from identity request", nil)
	}
	server, err := read(nodeIdentityServerCA)
	if err != nil {
		return out, err
	}
	out.clientCA, err = read(nodeIdentityClientCA)
	if err != nil {
		return out, err
	}
	if protocol.Digest(server) != req.ServerCASHA256 || protocol.Digest(out.clientCA) != req.ClientCASHA256 {
		return out, identityFailure("trust", "integrity", "retained CA selection changed", nil)
	}
	key, err := read(nodeIdentityKey)
	if err != nil {
		return out, err
	}
	defer clear(key)
	if err = identityKeyMatches(key, csr); err != nil {
		return out, err
	}
	join, err := read(nodeIdentityJoin)
	if err != nil {
		return out, err
	}
	defer clear(join)
	if !protocol.ValidJoinSecret(string(bytes.TrimSpace(join))) || protocol.Digest(bytes.TrimSpace(join)) != req.JoinSHA256 {
		return out, identityFailure("join", "integrity", "retained join credential changed; reconcile original identity", nil)
	}
	return out, nil
}

// Build the normal Agent config without serializing duration fields as
// numeric values or discarding configured optional engines. Rebind only
// the generated identity files; every other field is caller-selected.
// Render the exact final configuration from a selected template. The same
// pure transformation is used when compiling a Controller-side bundle and
// when the selected Node creates its local identity.
func renderNodeIdentityConfig(original []byte, directory string) (raw []byte, c agentConfig, err error) {
	if !identityDirectory(directory) {
		return nil, c, identityFailure("directory", "validation", "select an absolute new identity directory", nil)
	}
	if e := decodeConfig(bytes.NewReader(original), &c); e != nil {
		return nil, c, identityFailure("template", "validation", "invalid selected Agent configuration template", e)
	}
	u, e := url.Parse(c.ControllerURL)
	if !protocol.ValidID(c.Node) || !protocol.ValidID(c.Epoch) || e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		c.RequestBytes <= 0 || c.RequestTimeout <= 0 || c.EffectTimeout <= 0 || c.PollInterval <= 0 || c.Parallelism <= 0 {
		return nil, c, identityFailure("template", "validation", "select valid Agent identity, trusted HTTPS Controller and existing positive runtime settings", nil)
	}
	if c.ControllerDialAddress != "" {
		if e = agent.ValidateManagementAlternateAddresses([]string{c.ControllerDialAddress}); e != nil {
			return nil, c, identityFailure("template_management_path", "validation", e.Error(), e)
		}
	}
	if e = agent.ValidateManagementAlternateAddresses(c.ControllerAlternateAddresses); e != nil {
		return nil, c, identityFailure("template_management_path", "validation", e.Error(), e)
	}
	var fields map[string]json.RawMessage
	if e = json.Unmarshal(original, &fields); e != nil {
		return nil, c, e
	}
	c.TLS.Cert = filepath.Join(directory, nodeIdentityCertDir, nodeIdentityCert)
	c.TLS.Key = filepath.Join(directory, nodeIdentityKey)
	c.TLS.CA = filepath.Join(directory, nodeIdentityServerCA)
	c.JoinFile = filepath.Join(directory, nodeIdentityJoin)
	fields["tls"], e = json.Marshal(c.TLS)
	if e != nil {
		return nil, c, e
	}
	fields["join_file"], e = json.Marshal(c.JoinFile)
	if e != nil {
		return nil, c, e
	}
	raw, err = json.Marshal(fields)
	return
}

func selectedNodeIdentityConfig(p localNodeIdentityPlan) (raw, serverCA, clientCA []byte, c agentConfig, err error) {
	original, e := readConfigBytes(p.ConfigTemplate)
	if e != nil {
		err = identityFailure("template", "configuration", "selected Agent configuration template unavailable", e)
		return
	}
	// Read the original trust selection, not the newly generated path.
	var template agentConfig
	if e = decodeConfig(bytes.NewReader(original), &template); e != nil {
		err = identityFailure("template", "validation", "invalid selected Agent configuration template", e)
		return
	}
	raw, c, err = renderNodeIdentityConfig(original, p.Directory)
	if err != nil {
		return
	}
	serverCA, e = readConfigBytes(template.TLS.CA)
	if e != nil {
		err = identityFailure("server_ca", "configuration", "selected Controller server CA unavailable", e)
		return
	}
	clientCA, e = readConfigBytes(p.ClientCA)
	if e != nil {
		err = identityFailure("client_ca", "configuration", "selected Controller client CA unavailable", e)
		return
	}
	// Only canonical public certificate PEM enters the generated directory.
	serverCA, err = identityPublicTrust(serverCA)
	if err != nil {
		return
	}
	clientCA, err = identityPublicTrust(clientCA)
	return
}

func prepareNodeIdentity(ctx context.Context, p localNodeIdentityPlan) (localNodeIdentityResult, error) {
	var out localNodeIdentityResult
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if p.ExpectedUID != nil && *p.ExpectedUID != uint32(os.Geteuid()) {
		return out, identityFailure("account", "configuration", "use the selected existing Agent account to prepare its private identity", nil)
	}
	cfg, server, client, c, err := selectedNodeIdentityConfig(p)
	if err != nil {
		return out, err
	}
	return prepareSelectedNodeIdentity(ctx, p.Directory, cfg, server, client, c)
}

// All preparation paths converge on this existing private identity publication.
// The caller must render the exact local config and canonicalize the public trust.
func prepareSelectedNodeIdentity(ctx context.Context, directory string, cfg, server, client []byte, c agentConfig) (localNodeIdentityResult, error) {
	var out localNodeIdentityResult
	if err := ctx.Err(); err != nil {
		return out, err
	}
	reconcile := func() (localNodeIdentityResult, error) {
		v, e := readLocalNodeIdentity(directory)
		if e != nil {
			return out, e
		}
		r := v.result.Request
		if r.Configuration != bundleIdentity(cfg) || r.ServerCASHA256 != protocol.Digest(server) || r.ClientCASHA256 != protocol.Digest(client) {
			return out, identityFailure("selection", "conflict", "existing identity has a different configuration or trust selection", nil)
		}
		return v.result, nil
	}
	if _, e := os.Lstat(directory); e == nil {
		return reconcile()
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, e
	}
	if err := deployment.TrustedInstallDirectory(filepath.Dir(directory)); err != nil {
		return out, err
	}
	_, err := privatefs.Publish(ctx, directory, "deployment.identity.prepare", ".nodrix-identity-", func(root *os.Root, _ string) error {
		key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			return identityFailure("generate_key", "internal_error", "could not generate node key", e)
		}
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return identityFailure("generate_key", "internal_error", "could not encode node key", e)
		}
		defer clear(der)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(keyPEM)
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: c.Node}}, key)
		if e != nil {
			return identityFailure("generate_csr", "internal_error", "could not generate node request", e)
		}
		var joinEntropy [32]byte
		defer clear(joinEntropy[:])
		if _, e = rand.Read(joinEntropy[:]); e != nil {
			return e
		}
		join := make([]byte, base64.RawURLEncoding.EncodedLen(len(joinEntropy)))
		base64.RawURLEncoding.Encode(join, joinEntropy[:])
		defer clear(join)
		request := localNodeIdentityRequest{Node: c.Node, Epoch: c.Epoch, Configuration: bundleIdentity(cfg), ServerCASHA256: protocol.Digest(server), ClientCASHA256: protocol.Digest(client), JoinSHA256: protocol.Digest(join), CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
		requestRaw, e := json.Marshal(request)
		if e != nil {
			return e
		}
		for _, f := range []struct {
			name string
			raw  []byte
		}{{nodeIdentityConfig, cfg}, {nodeIdentityKey, keyPEM}, {nodeIdentityJoin, join}, {nodeIdentityServerCA, server}, {nodeIdentityClientCA, client}, {nodeIdentityRequest, requestRaw}} {
			if e = identityWrite(root, f.name, f.raw); e != nil {
				return identityFailure("publish", "observation", "could not stage selected identity member", e)
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, os.ErrExist) {
		return out, err
	}
	return reconcile()
}
