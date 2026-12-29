package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestIndependentDocumentReadFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errUnexpectedConfigOwner, "belongs to another account"},
		{&os.PathError{Op: "open", Path: "/private/transfer", Err: os.ErrNotExist}, "Check the path"},
	} {
		err := independentDocumentReadFailure(tc.err)
		d := diagnostic.Describe(err)
		if d.Stage != "deployment.identity.document" || d.Class != "configuration" || !strings.Contains(d.Cause, tc.want) || strings.Contains(d.Cause, "/private/") || !errors.Is(err, tc.err) {
			t.Fatalf("unexpected document failure: %+v", d)
		}
	}
}

func TestLocalIdentityControllerConfigReadFailure(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"owner", errUnexpectedConfigOwner, "selected Controller configuration belongs to another account; run issuance as its authorized configuration owner"},
		{"missing", os.ErrNotExist, "selected Controller configuration unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := identityControllerConfigReadFailure(tc.err)
			d := diagnostic.Describe(err)
			if d.Stage != "deployment.identity.controller" || d.Class != "configuration" || d.Cause != tc.want {
				t.Fatalf("unexpected diagnostic: %+v", d)
			}
			if !errors.Is(err, tc.err) {
				t.Fatal("original error not preserved")
			}
		})
	}
}

type identityFixture struct {
	binary                                                                                        string
	t                                                                                             *testing.T
	dir, controller, template, serverCA, clientCA, issuerCert, issuerKey, servingCert, servingKey string
}

func newIdentityFixture(t *testing.T) *identityFixture {
	t.Helper()
	f := &identityFixture{t: t, dir: t.TempDir()}
	serverDir, issuerDir := filepath.Join(f.dir, "server"), filepath.Join(f.dir, "issuer")
	for _, dir := range []string{serverDir, issuerDir} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	server := recoveryRuntimeMaterial(t, serverDir, "fixture-epoch", "unused-fixture-dsn")
	issuer := recoveryRuntimeMaterial(t, issuerDir, "dedicated-issuer", "unused-fixture-dsn")
	f.controller = installRecoveryRuntimeMaterial(t, serverDir, server)
	installRecoveryRuntimeMaterial(t, issuerDir, issuer)
	f.serverCA = filepath.Join(f.dir, "server-trust.pem")
	f.clientCA = filepath.Join(serverDir, "ca.pem")
	f.issuerCert, f.issuerKey = filepath.Join(issuerDir, "cert.pem"), filepath.Join(issuerDir, "key.pem")
	f.servingCert, f.servingKey = filepath.Join(serverDir, "cert.pem"), filepath.Join(serverDir, "key.pem")
	f.write(f.serverCA, server.Certificate)
	f.write(f.clientCA, issuer.Certificate)
	f.template = filepath.Join(f.dir, "template.json")
	f.writeJSON(f.template, map[string]any{
		"node": "fixture-node", "epoch": "fixture-epoch", "controller_url": "https://localhost:8443",
		"socket": filepath.Join(f.dir, "agent.sock"), "journal": filepath.Join(f.dir, "journal"),
		"tls":           map[string]string{"ca": f.serverCA, "server_name": "localhost"},
		"request_bytes": 1048576, "request_timeout": "5s", "poll_interval": "2s", "effect_timeout": "5s", "parallelism": 2,
		"controller_alternate_addresses": []string{"127.0.0.1:8443"},
		"route_bindings":                 true, "logical_address_ip": "/usr/sbin/ip",
	})
	return f
}
func (f *identityFixture) write(path string, raw []byte) {
	f.t.Helper()
	if err := os.WriteFile(path, raw, 0600); err != nil {
		f.t.Fatal(err)
	}
}
func (f *identityFixture) writeJSON(path string, v any) {
	f.t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(path, raw)
}
func (f *identityFixture) run(action string, plan, result any) error {
	f.t.Helper()
	path := filepath.Join(f.dir, "selected-plan.json")
	f.writeJSON(path, plan)
	var out bytes.Buffer
	var err error
	if f.binary == "" {
		err = runLocalLifecycle(context.Background(), []string{"-plan", path, "-action", action}, &out)
	} else {
		cmd := exec.Command(f.binary, "deployment-local", "-plan", path, "-action", action)
		cmd.Stdout = &out
		err = cmd.Run()
	}
	if err != nil {
		if out.Len() != 0 {
			f.t.Fatal("failed identity operation returned success payload")
		}
		return err
	}
	if strings.Contains(out.String(), "PRIVATE KEY") || strings.Contains(out.String(), "unused-fixture-dsn") || strings.Contains(out.String(), f.dir) {
		f.t.Fatal("identity response included private material or paths")
	}
	return json.Unmarshal(out.Bytes(), result)
}
func (f *identityFixture) absent(paths ...string) {
	f.t.Helper()
	for _, path := range paths {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			f.t.Fatal("unexpected published state")
		}
	}
}
func (f *identityFixture) prep(dir string) localNodeIdentityPlan {
	return localNodeIdentityPlan{Directory: filepath.Join(f.dir, dir), ConfigTemplate: f.template, ClientCA: f.clientCA}
}
func (f *identityFixture) issue(p localNodeIdentityPlan, req localNodeIdentityResult, dir string) localClientIssuePlan {
	return localClientIssuePlan{Directory: filepath.Join(f.dir, dir), ControllerConfig: f.controller, IssuerCertificate: f.issuerCert, IssuerKey: f.issuerKey,
		Request: filepath.Join(p.Directory, nodeIdentityRequest), RequestSHA256: req.RequestSHA256, NotAfter: time.Now().Add(20 * time.Minute).UTC().Format(time.RFC3339)}
}
func (f *identityFixture) finalize(p localNodeIdentityPlan, req localNodeIdentityResult, cert string) localNodeFinalizePlan {
	return localNodeFinalizePlan{Directory: p.Directory, RequestSHA256: req.RequestSHA256, Certificate: cert, RegistrationExpiresAt: time.Now().Add(10 * time.Minute).UTC().Format(time.RFC3339)}
}

func TestNodeIdentityLifecycle(t *testing.T) {
	qualifyNodeIdentityLifecycle(t, "")
}

// The same lifecycle with the independently selected exact built CLI.
// Private local fixtures only; no SSH, Controller admission or host units.
func TestNodeIdentityCandidateCLI(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_INSTALL_BINARY"), os.Getenv("NODRIX_TEST_INSTALL_SHA256")
	if binary == "" && digest == "" {
		t.Skip("select exact private candidate executable")
	}
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) {
		t.Fatal("exact private candidate selection required")
	}
	observed, err := deployment.Observe(context.Background(), binary, nil)
	if err != nil || observed.Disk.State != "observed" || observed.Disk.File == nil || observed.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity differs", err)
	}
	qualifyNodeIdentityLifecycle(t, binary)
}

func qualifyNodeIdentityLifecycle(t *testing.T, binary string) {
	f := newIdentityFixture(t)
	f.binary = binary
	p := f.prep("identity")
	var req localNodeIdentityResult
	if err := f.run("node-identity-prepare", p, &req); err != nil {
		t.Fatal(err)
	}
	if req.Request.Node != "fixture-node" || req.Request.Epoch != "fixture-epoch" || !protocol.ValidDigest(req.RequestSHA256) {
		t.Fatal("missing identity")
	}
	n, err := readLocalNodeIdentity(p.Directory)
	if err != nil || n.result != req {
		t.Fatal("retained request mismatch", err)
	}
	var cfg agentConfig
	if err = decodeConfig(bytes.NewReader(n.configuration), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.ServerName != "localhost" || cfg.ControllerURL != "https://localhost:8443" || cfg.RequestTimeout != duration(5*time.Second) || !cfg.RouteBindings || cfg.LogicalAddressIP != "/usr/sbin/ip" || len(cfg.ControllerAlternateAddresses) != 1 {
		t.Fatal("template settings were lost or changed")
	}
	for _, name := range []string{nodeIdentityKey, nodeIdentityJoin, nodeIdentityConfig, nodeIdentityRequest, nodeIdentityServerCA, nodeIdentityClientCA} {
		st, e := os.Stat(filepath.Join(p.Directory, name))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("generated file not protected", e)
		}
	}
	join, err := readIdentityPrivate(filepath.Join(p.Directory, nodeIdentityJoin))
	if err != nil || !protocol.ValidJoinSecret(string(join)) || protocol.Digest(join) != req.Request.JoinSHA256 {
		t.Fatal("join binding", err)
	}
	var again localNodeIdentityResult
	if err = f.run("node-identity-prepare", p, &again); err != nil || again != req {
		t.Fatal("exact prepare replay changed identity", err)
	}
	f.absent(filepath.Join(p.Directory, nodeIdentityCertDir), cfg.Journal, cfg.Socket)

	i := f.issue(p, req, "issued")
	var issued clientIssueResult
	if err = f.run("node-client-issue", i, &issued); err != nil {
		t.Fatal(err)
	}
	if issued.RequestSHA256 != req.RequestSHA256 || !protocol.ValidDigest(issued.CertificateSHA256) {
		t.Fatal("missing issuance receipt")
	}
	// The signer key need not be available for exact issuance readback.
	replay := i
	replay.IssuerKey = filepath.Join(f.dir, "not-present")
	var readback clientIssueResult
	if err = f.run("node-client-issue", replay, &readback); err != nil || readback != issued {
		t.Fatal("issuance replay replaced identity", err)
	}
	replay.NotAfter = time.Now().Add(25 * time.Minute).UTC().Format(time.RFC3339)
	if err = f.run("node-client-issue", replay, &readback); err == nil {
		t.Fatal("changed issuance reused original selection")
	}
	cert := filepath.Join(i.Directory, nodeIdentityCert)
	raw, err := readIdentityPrivate(cert)
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, _, err := identityCertificateChain(raw)
	if err != nil || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.DNSNames) != 0 || leaf.Subject.CommonName != req.Request.Node {
		t.Fatal("certificate is not exact client identity", err)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) || bytes.Contains(raw, join) {
		t.Fatal("certificate contains private material")
	}
	final := f.finalize(p, req, cert)
	var completed localNodeFinalizeResult
	if err = f.run("node-identity-finalize", final, &completed); err != nil {
		t.Fatal(err)
	}
	if completed.Configuration != req.Request.Configuration || completed.RequestSHA256 != req.RequestSHA256 ||
		completed.Registration != (protocol.NodeRegistration{Node: req.Request.Node, CertificateSHA256: issued.CertificateSHA256, JoinSHA256: req.Request.JoinSHA256, ExpiresAt: final.RegistrationExpiresAt}) {
		t.Fatal("wrong ordinary registration binding")
	}
	var finishAgain localNodeFinalizeResult
	if err = f.run("node-identity-finalize", final, &finishAgain); err != nil || finishAgain != completed {
		t.Fatal("finalize replay", err)
	}
	// Consume the generated config through the unchanged local enrollment
	// operation, and prove actual TLS with independently selected roots.
	reg, err := prepareLocalEnrollment(context.Background(), localLifecyclePlan{
		Binding:               &deployment.SystemdBinding{Role: deployment.AgentRole, Config: filepath.Join(p.Directory, nodeIdentityConfig), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid())},
		RegistrationExpiresAt: final.RegistrationExpiresAt, RegistrationEpoch: req.Request.Epoch, ExpectedConfiguration: completed.Configuration})
	if err != nil || reg != completed.Registration {
		t.Fatal("ordinary enrollment consumer differs", err)
	}
	controller, err := loadControllerRuntime(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := loadTLS(cfg.TLS, false)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeTLS(t, controller.tls, agent.config, true)
	f.absent(cfg.Journal, cfg.Socket)
	// Preparing a finalized directory is still an exact readback, never
	// regenerates keys or credentials. Neither operation admitted a node.
	if err = f.run("node-identity-prepare", p, &again); err != nil || again != req {
		t.Fatal("completed preparation replay", err)
	}
	t.Log("NODE_IDENTITY_LOCAL_PASS generated protected key/CSR/join, exact config and request, dedicated client issuance/replay, existing enrollment consumer, actual mutual TLS, no admission or service activation")
}

func TestNodeIdentityPreparationConflictAndConcurrency(t *testing.T) {
	f := newIdentityFixture(t)
	p := f.prep("identity")
	var wg sync.WaitGroup
	type result struct {
		v   localNodeIdentityResult
		err error
	}
	ch := make(chan result, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); v, err := prepareNodeIdentity(context.Background(), p); ch <- result{v, err} }()
	}
	wg.Wait()
	close(ch)
	var first localNodeIdentityResult
	for v := range ch {
		if v.err != nil {
			t.Fatal(v.err)
		}
		if first.RequestSHA256 == "" {
			first = v.v
		} else if first != v.v {
			t.Fatal("concurrent prepare produced different identities")
		}
	}
	raw, err := readConfigBytes(f.template)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["poll_interval"] = json.RawMessage(`"3s"`)
	f.writeJSON(f.template, fields)
	if _, err = prepareNodeIdentity(context.Background(), p); diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("different config accepted", err)
	}
	f.write(f.template, raw)
	joinPath := filepath.Join(p.Directory, nodeIdentityJoin)
	join, err := readIdentityPrivate(joinPath)
	if err != nil {
		t.Fatal(err)
	}
	f.write(joinPath, []byte(strings.Repeat("x", 43)))
	if _, err = prepareNodeIdentity(context.Background(), p); diagnostic.Describe(err).Class != "integrity" {
		t.Fatal("changed join accepted", err)
	}
	f.write(joinPath, join)
	if err = os.Chmod(joinPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = prepareNodeIdentity(context.Background(), p); err == nil {
		t.Fatal("unprotected generated join accepted")
	}
	if err = os.Chmod(joinPath, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := prepareNodeIdentity(context.Background(), p); err != nil || got != first {
		t.Fatal("original identity lost", err)
	}
	f.absent(filepath.Join(p.Directory, nodeIdentityCertDir))
}

func TestNodeIdentityIssuerSelectionAndExternalCertificate(t *testing.T) {
	f := newIdentityFixture(t)
	p := f.prep("identity")
	req, err := prepareNodeIdentity(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	i := f.issue(p, req, "issued")
	for _, tc := range []struct {
		name, stage string
		modify      func(*localClientIssuePlan)
	}{
		{"wrong-request", "deployment.identity.request", func(v *localClientIssuePlan) { v.RequestSHA256 = protocol.Digest([]byte("different request")) }},
		{"serving-key", "deployment.identity.issuer", func(v *localClientIssuePlan) { v.IssuerCertificate = f.servingCert; v.IssuerKey = f.servingKey }},
		{"wrong-key", "deployment.identity.issuer", func(v *localClientIssuePlan) { v.IssuerKey = f.servingKey }},
		{"expired-lifetime", "deployment.identity.issuer_trust", func(v *localClientIssuePlan) { v.NotAfter = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := i
			plan.Directory = filepath.Join(f.dir, tc.name)
			tc.modify(&plan)
			if _, e := issueLocalNodeClient(context.Background(), plan); e == nil || !strings.HasPrefix(diagnostic.Describe(e).Stage, tc.stage) {
				t.Fatal("invalid issuer selection accepted or unexpected diagnostic", e)
			}
			f.absent(plan.Directory)
		})
	}
	// Same accepted public request but independently produced external
	// client certificate. Finalization requires no locally configured
	// issuer key and accepts a trusted non-CA leaf with the exact key.
	identity, err := readLocalNodeIdentity(p.Directory)
	if err != nil {
		t.Fatal(err)
	}
	issuerRaw, err := readConfigBytes(f.issuerCert)
	if err != nil {
		t.Fatal(err)
	}
	_, issuer, _, err := identityCertificateChain(issuerRaw)
	if err != nil {
		t.Fatal(err)
	}
	keyRaw, err := readIdentityPrivate(f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyRaw)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "external-fixture-client"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, template, issuer, identity.csr.PublicKey, key.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "external.pem")
	f.write(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	final := f.finalize(p, req, path)
	// A trusted certificate for a different key must not be accepted.
	wrong := final
	wrong.Certificate = f.issuerCert
	if _, err = finalizeLocalNodeIdentity(context.Background(), wrong); err == nil {
		t.Fatal("foreign key/CA leaf accepted")
	}
	f.absent(filepath.Join(p.Directory, nodeIdentityCertDir))
	got, err := finalizeLocalNodeIdentity(context.Background(), final)
	if err != nil || got.Registration.CertificateSHA256 != protocol.Digest(cert) {
		t.Fatal("external client certificate rejected", err)
	}
	// No accidental overwrite if another valid certificate is issued
	// for the same key. Existing cert bytes must remain authoritative.
	template.SerialNumber = big.NewInt(5)
	other, err := x509.CreateCertificate(rand.Reader, template, issuer, identity.csr.PublicKey, key.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	f.write(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other}))
	if _, err = finalizeLocalNodeIdentity(context.Background(), final); diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("different valid certificate replaced retained identity", err)
	}
	retained, err := readConfigBytes(filepath.Join(p.Directory, nodeIdentityCertDir, nodeIdentityCert))
	if err != nil {
		t.Fatal(err)
	}
	_, leaf, _, err := identityCertificateChain(retained)
	if err != nil || protocol.Digest(leaf.Raw) != got.Registration.CertificateSHA256 {
		t.Fatal("original certificate lost", err)
	}
}

func TestNodeIdentityIntermediateIssuer(t *testing.T) {
	f := newIdentityFixture(t)
	rootRaw, err := readConfigBytes(f.issuerCert)
	if err != nil {
		t.Fatal(err)
	}
	_, root, _, err := identityCertificateChain(rootRaw)
	if err != nil {
		t.Fatal(err)
	}
	rootKeyRaw, err := readIdentityPrivate(f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(rootKeyRaw)
	rootKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	intermediateMaterial := recoveryRuntimeMaterial(t, f.dir, "intermediate-fixture", "unused-fixture-dsn")
	block, _ = pem.Decode(intermediateMaterial.PrivateKey)
	intermediateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "dedicated-client-intermediate"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(45 * time.Minute),
		BasicConstraintsValid: true, IsCA: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, ca, root, intermediateKey.(crypto.Signer).Public(), rootKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	intermediateCert, intermediateKeyPath := filepath.Join(f.dir, "intermediate.pem"), filepath.Join(f.dir, "intermediate.key")
	f.write(intermediateCert, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), rootRaw...))
	f.write(intermediateKeyPath, intermediateMaterial.PrivateKey)
	p := f.prep("identity")
	req, err := prepareNodeIdentity(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	i := f.issue(p, req, "issued")
	i.IssuerCertificate, i.IssuerKey = intermediateCert, intermediateKeyPath
	// The same exact signing selection can be reconciled after concurrent
	// requests without replacing an already published certificate.
	type result struct {
		v   clientIssueResult
		err error
	}
	ch := make(chan result, 4)
	for range 4 {
		go func() { v, e := issueLocalNodeClient(context.Background(), i); ch <- result{v, e} }()
	}
	var issued clientIssueResult
	for range 4 {
		got := <-ch
		if got.err != nil {
			t.Fatal(got.err)
		}
		if issued.RequestSHA256 == "" {
			issued = got.v
		} else if issued != got.v {
			t.Fatal("concurrent issuance published different certificates")
		}
	}
	n, err := finalizeLocalNodeIdentity(context.Background(), f.finalize(p, req, filepath.Join(i.Directory, nodeIdentityCert)))
	if err != nil || n.Registration.CertificateSHA256 != issued.CertificateSHA256 {
		t.Fatal("intermediate-issued identity not finalized", err)
	}
	node, err := readLocalNodeIdentity(p.Directory)
	if err != nil {
		t.Fatal(err)
	}
	var cfg agentConfig
	if err = decodeConfig(bytes.NewReader(node.configuration), &cfg); err != nil {
		t.Fatal(err)
	}
	server, err := loadControllerRuntime(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	client, err := loadTLS(cfg.TLS, false)
	if err != nil {
		t.Fatal(err)
	}
	assertRuntimeTLS(t, server.tls, client.config, true)
	// The root remains accepted but the requested certificate may not
	// outlast an intermediate in the selected trust chain.
	bad := i
	bad.Directory = filepath.Join(f.dir, "outlast-intermediate")
	bad.NotAfter = now.Add(50 * time.Minute).Format(time.RFC3339)
	if _, err = issueLocalNodeClient(context.Background(), bad); diagnostic.Describe(err).Stage != "deployment.identity.issuer_trust" {
		t.Fatal("issuer chain lifetime was not checked", err)
	}
	f.absent(bad.Directory)
}

func TestNodeIdentityExistingInstallerComposition(t *testing.T) {
	id := newIdentityFixture(t)
	p := id.prep("identity")
	req, err := prepareNodeIdentity(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	i := id.issue(p, req, "issued")
	if _, err = issueLocalNodeClient(context.Background(), i); err != nil {
		t.Fatal(err)
	}
	final := id.finalize(p, req, filepath.Join(i.Directory, nodeIdentityCert))
	result, err := finalizeLocalNodeIdentity(context.Background(), final)
	if err != nil {
		t.Fatal(err)
	}
	f := newInstallFixture(t)
	configuration := filepath.Join(p.Directory, nodeIdentityConfig)
	f.rawUnit = bytes.ReplaceAll(f.rawUnit, []byte(f.config), []byte(configuration))
	f.write(f.unitSource, f.rawUnit, 0600)
	manager, err := os.ReadFile(f.input.Activation.Binding.Busctl)
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.input.Activation.Binding.Busctl, bytes.ReplaceAll(manager, []byte(f.config), []byte(configuration)), 0700)
	f.input.Activation.Binding.Config = configuration
	f.input.Unit.Fragment.Identity = installIdentity(f.rawUnit)
	f.input.RetainWorkerPlan = true
	f.input.ExpectedConfiguration = result.Configuration
	receipt := filepath.Join(f.dir, "identity-receipt.json")
	id.writeJSON(receipt, result)
	stage := filepath.Join(f.dir, "selected-stage")
	bundle := localOnboardingBundle{
		LocalStage: stage, RemoteDirectory: stage, Version: "fixture",
		BinarySource: f.artifactSource, BinaryIdentity: f.input.Artifact, ConfigurationSource: configuration,
		IdentityReceipt: receipt, UnitSource: f.unitSource, UnitPath: f.fragment, Store: f.input.Store,
		Operation: f.input.Activation.Operation, Binding: f.input.Activation.Binding,
		TargetPeer: deployment.SSHPeer{Address: "127.0.0.1:22", User: "fixture", HostKeySHA256: "SHA256:" + base64.RawStdEncoding.EncodeToString(make([]byte, 32))},
	}
	publish := localOnboardingPublishPlan{Catalog: filepath.Join(f.dir, "catalog"), ID: "identity", Prepared: &bundle}
	planPath := filepath.Join(f.dir, "publish.json")
	id.writeJSON(planPath, publish)
	var emitted bytes.Buffer
	if err = runLocalLifecycle(context.Background(), []string{"-action", "ssh-onboarding-stage", "-plan", planPath}, &emitted); err != nil {
		t.Fatal(err)
	}
	selected, _, err := loadOnboardingSelection(publish.Catalog, publish.ID)
	if err != nil {
		t.Fatal(err)
	}
	o, err := newSSHOnboarding(context.Background(), selected)
	if err != nil || o.selected.ExpectedRegistration == nil || *o.selected.ExpectedRegistration != result.Registration ||
		o.install.ExpectedConfiguration != result.Configuration || o.enroll.RegistrationExpiresAt != result.Registration.ExpiresAt {
		t.Fatal("finalized identity not bound to compiled bundle", err)
	}
	if err = o.validateRegistration(result.Registration); err != nil {
		t.Fatal(err)
	}
	changed := result.Registration
	changed.CertificateSHA256 = protocol.Digest([]byte("different leaf"))
	if err = o.validateRegistration(changed); err == nil {
		t.Fatal("different registration accepted")
	}
	// Reject a mismatched finalized receipt before stage publication.
	wrong := result
	wrong.Configuration = installIdentity([]byte("different config"))
	id.writeJSON(receipt, wrong)
	publish.ID = "wrong"
	bundle.LocalStage = filepath.Join(f.dir, "wrong-stage")
	id.writeJSON(planPath, publish)
	emitted.Reset()
	if err = runLocalLifecycle(context.Background(), []string{"-action", "ssh-onboarding-stage", "-plan", planPath}, &emitted); err == nil {
		t.Fatal("mismatched receipt published")
	}
	f.absent(bundle.LocalStage, filepath.Join(publish.Catalog, publish.ID))
	preview, err := f.run(o.install, "install-preview")
	if err != nil || preview.Inspection.Configuration != result.Configuration || preview.Update.Plan != nil {
		t.Fatal("generated config native preview", err)
	}
	f.absent(f.input.Store, f.fragment, f.reloadLog)
	prepared, err := f.run(o.install, "install-prepare")
	if err != nil {
		t.Fatal("generated config native preparation", err)
	}
	f.assertPrepared(prepared)
	if err = o.validatePreparation(prepared); err != nil {
		t.Fatal("bound native preparation differs", err)
	}
	if prepared.Worker == nil || prepared.Worker.State != "not_submitted" {
		t.Fatal("generated config worker not retained")
	}
	var cfg agentConfig
	if err = config(configuration, &cfg); err != nil {
		t.Fatal(err)
	}
	id.absent(cfg.Journal, cfg.Socket)
	t.Log("NODE_IDENTITY_EXISTING_INSTALLER_PASS exact generated config and finalized receipt, compiled bundle, selected-account preview, native-manager fixture preparation, retained worker not submitted")
}

// Public trust sources may contain mixed PEM material. The new identity
// workflow must never copy a non-certificate PEM block to the Node or
// return it in the public request. Compare the exact canonical cert set.
func TestNodeIdentityCopiesOnlyPublicTrust(t *testing.T) {
	f := newIdentityFixture(t)
	server, err := readConfigBytes(f.serverCA)
	if err != nil {
		t.Fatal(err)
	}
	client, err := readConfigBytes(f.clientCA)
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := readIdentityPrivate(f.issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	ignoredBlock, _ := pem.Decode(server)
	ignored := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ignoredBlock.Bytes, Headers: map[string]string{"fixture": "ignored-by-native-loader"}})
	f.write(f.serverCA, append(append([]byte{}, server...), unrelated...))
	f.write(f.clientCA, append(append(append([]byte{}, client...), unrelated...), ignored...))
	p := f.prep("identity")
	req, err := prepareNodeIdentity(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]byte{nodeIdentityServerCA: server, nodeIdentityClientCA: client} {
		raw, err := readIdentityPrivate(filepath.Join(p.Directory, name))
		if err != nil || !bytes.Equal(raw, want) || bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatal("non-public trust data retained", err)
		}
	}
	if req.Request.ServerCASHA256 != protocol.Digest(server) || req.Request.ClientCASHA256 != protocol.Digest(client) {
		t.Fatal("request did not bind exact public CA selection")
	}
	issued, err := issueLocalNodeClient(context.Background(), f.issue(p, req, "issued"))
	if err != nil || issued.RequestSHA256 != req.RequestSHA256 {
		t.Fatal("canonical Controller trust rejected", err)
	}
}

func TestNodeIdentityChangedRequestAndTrust(t *testing.T) {
	f := newIdentityFixture(t)
	p := f.prep("identity")
	req, err := prepareNodeIdentity(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	i := f.issue(p, req, "issued")
	raw, err := readConfigBytes(i.Request)
	if err != nil {
		t.Fatal(err)
	}
	bad := req.Request
	bad.CSR = "not a certificate request"
	path := filepath.Join(f.dir, "bad-request.json")
	f.writeJSON(path, bad)
	badRaw, err := readConfigBytes(path)
	if err != nil {
		t.Fatal(err)
	}
	badIssue := i
	badIssue.Request = path
	badIssue.RequestSHA256 = protocol.Digest(badRaw)
	if _, err = issueLocalNodeClient(context.Background(), badIssue); diagnostic.Describe(err).Stage != "deployment.identity.csr" {
		t.Fatal("invalid CSR accepted", err)
	}
	f.absent(i.Directory)
	// Even a locally selected exact digest cannot substitute another
	// Controller epoch or CA set for the accepted request.
	var fields map[string]json.RawMessage
	cfg, err := readConfigBytes(f.controller)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(cfg, &fields); err != nil {
		t.Fatal(err)
	}
	fields["epoch"] = json.RawMessage(`"different-epoch"`)
	f.writeJSON(f.controller, fields)
	if _, err = issueLocalNodeClient(context.Background(), i); diagnostic.Describe(err).Stage != "deployment.identity.controller" {
		t.Fatal("different epoch accepted", err)
	}
	f.write(f.controller, cfg)
	trust, err := readConfigBytes(f.clientCA)
	if err != nil {
		t.Fatal(err)
	}
	other, err := readConfigBytes(f.serverCA)
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.clientCA, other)
	if _, err = issueLocalNodeClient(context.Background(), i); diagnostic.Describe(err).Stage != "deployment.identity.controller_trust" {
		t.Fatal("different CA accepted", err)
	}
	f.write(f.clientCA, trust)
	f.absent(i.Directory)
	// Original selection remains usable and the public request unchanged.
	after, err := readConfigBytes(i.Request)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("public request changed", err)
	}
	if _, err = issueLocalNodeClient(context.Background(), i); err != nil {
		t.Fatal(err)
	}
}

func TestNodeIdentityRejectsUnusableManagementPathBeforePublication(t *testing.T) {
	f := newIdentityFixture(t)
	raw, err := os.ReadFile(f.template)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"127.0.0.1", "localhost:0", "[::1]:65536"} {
		fields["controller_alternate_addresses"] = []string{"localhost:8443", bad}
		f.writeJSON(f.template, fields)
		dir := filepath.Join(f.dir, "identity")
		p := localNodeIdentityPlan{Directory: dir, ConfigTemplate: f.template, ClientCA: f.clientCA}
		var result localNodeIdentityResult
		err = f.run("node-identity-prepare", p, &result)
		if err == nil || !strings.Contains(err.Error(), "alternate management path 2") {
			t.Fatal("unusable configured address not identified", err)
		}
		f.absent(dir)
	}
	fields["controller_alternate_addresses"] = []string{"localhost:8443", "[::1]:9443"}
	f.writeJSON(f.template, fields)
	dir := filepath.Join(f.dir, "identity")
	var result localNodeIdentityResult
	if err = f.run("node-identity-prepare", localNodeIdentityPlan{Directory: dir, ConfigTemplate: f.template, ClientCA: f.clientCA}, &result); err != nil {
		t.Fatal(err)
	}
	var c agentConfig
	if err = config(filepath.Join(dir, nodeIdentityConfig), &c); err != nil || len(c.ControllerAlternateAddresses) != 2 || c.ControllerAlternateAddresses[1] != "[::1]:9443" {
		t.Fatal("valid selection not preserved", err)
	}
}
