package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func trustFixturePlan(dir string) localControllerTrustPlan {
	now := time.Now().UTC()
	return localControllerTrustPlan{Directory: dir, Names: []string{"localhost", "127.0.0.1", "::1", "Controller.Example.Invalid."}, AuthorityNotAfter: now.Add(72 * time.Hour).Format(time.RFC3339), ServingNotAfter: now.Add(24 * time.Hour).Format(time.RFC3339)}
}
func TestControllerTrustPreparationAndNodeTLS(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	p := trustFixturePlan(filepath.Join(f.dir, "trust"))
	r, err := prepareControllerTrust(ctx, p)
	if err != nil || r.State != "trust_prepared" {
		t.Fatal("trust preparation failed", err)
	}
	again, err := prepareControllerTrust(ctx, p)
	if err != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("exact trust reconciliation changed identity", err)
	}
	for _, name := range []string{trustSelectionFile, trustServingCert, trustServingKey, trustServerCA, trustServerIssuer, trustClientCA, trustClientIssuer} {
		st, e := os.Stat(filepath.Join(p.Directory, name))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("trust member not private", name, e)
		}
	}
	if st, e := os.Stat(p.Directory); e != nil || st.Mode().Perm() != 0700 {
		t.Fatal("trust directory not private", e)
	}
	// Use the production native configuration and identity consumers,
	// not a second test-only issuance/authentication path.
	var cfg map[string]any
	raw, e := os.ReadFile(f.controller)
	if e != nil || json.Unmarshal(raw, &cfg) != nil {
		t.Fatal("fixture controller configuration", e)
	}
	cfg["tls"] = r.TLS
	f.writeJSON(f.controller, cfg)
	f.clientCA, f.serverCA = r.TLS.CA, r.ServerCA
	f.issuerCert, f.issuerKey = r.TLS.CA, r.ClientIssuerKey
	var template map[string]any
	raw, e = os.ReadFile(f.template)
	if e != nil || json.Unmarshal(raw, &template) != nil {
		t.Fatal("fixture Agent template", e)
	}
	template["tls"] = tlsFiles{CA: r.ServerCA}
	f.writeJSON(f.template, template)
	node := f.prep("node-generated-trust")
	request, e := prepareNodeIdentity(ctx, node)
	if e != nil {
		t.Fatal("native node identity", e)
	}
	issue := f.issue(node, request, "issued-generated-trust")
	issue.IssuerSHA256 = r.ClientCASHA256
	issued, e := issueLocalNodeClient(ctx, issue)
	if e != nil || !protocol.ValidDigest(issued.CertificateSHA256) {
		t.Fatal("native issuer failed", e)
	}
	final, e := finalizeLocalNodeIdentity(ctx, f.finalize(node, request, filepath.Join(issue.Directory, nodeIdentityCert)))
	if e != nil || final.Registration.CertificateSHA256 != issued.CertificateSHA256 {
		t.Fatal("native identity finalization failed", e)
	}
	// Real TLS exchange, with actual existing Controller and Agent TLS
	// loaders. This does not create database admission or host trust.
	serverTLS, e := tlsConfig(r.TLS, true)
	if e != nil {
		t.Fatal(e)
	}
	var agent agentConfig
	if e = config(filepath.Join(node.Directory, nodeIdentityConfig), &agent); e != nil {
		t.Fatal(e)
	}
	agentTLS, e := tlsConfig(agent.TLS, false)
	if e != nil {
		t.Fatal(e)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.TLS == nil || len(req.TLS.PeerCertificates) == 0 || protocol.Digest(req.TLS.PeerCertificates[0].Raw) != issued.CertificateSHA256 {
			http.Error(w, "wrong client", 403)
			return
		}
		w.WriteHeader(204)
	}))
	server.TLS = serverTLS
	server.StartTLS()
	defer server.Close()
	call := func(tlsConfig *tls.Config) (int, error) {
		tr := &http.Transport{TLSClientConfig: tlsConfig}
		defer tr.CloseIdleConnections()
		resp, e := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(server.URL)
		if e != nil {
			return 0, e
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}
	if status, e := call(agentTLS); e != nil || status != 204 {
		t.Fatal("generated trust mTLS", status, e)
	}
	wrong := agentTLS.Clone()
	wrong.ServerName = "wrong.example.invalid"
	if _, e := call(wrong); e == nil {
		t.Fatal("wrong server identity accepted")
	}
	noClient := agentTLS.Clone()
	noClient.Certificates = nil
	if _, e := call(noClient); e == nil {
		t.Fatal("missing client identity accepted")
	}
	wrongCA := agentTLS.Clone()
	wrongCA.RootCAs = serverTLS.ClientCAs
	if _, e := call(wrongCA); e == nil {
		t.Fatal("client authority trusted as serving authority")
	}
	changed := p
	changed.Names = []string{"other.example.invalid"}
	if _, e := prepareControllerTrust(ctx, changed); e == nil {
		t.Fatal("different selection replaced trust")
	}
	// Change only a retained fixture member, never an installed key.
	record, err := os.ReadFile(filepath.Join(p.Directory, trustSelectionFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec controllerTrustRecord
	if json.Unmarshal(record, &rec) != nil {
		t.Fatal("record decode")
	}
	rec.ServingPEMSHA256 = strings.Repeat("a", 64)
	f.writeJSON(filepath.Join(p.Directory, trustSelectionFile), rec)
	if _, e := prepareControllerTrust(ctx, p); e == nil {
		t.Fatal("tampered retained identity accepted")
	}
	t.Log("GENERATED_CONTROLLER_TRUST_PASS separate serving and issuer identity, exact publication and native Node issuance/finalization, real mutual TLS, wrong trust/name/client rejected")
}
func TestControllerTrustInvalidSelectionAndConcurrentReplay(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	p := trustFixturePlan(filepath.Join(dir, "selected"))
	for _, change := range []func(*localControllerTrustPlan){
		func(p *localControllerTrustPlan) { p.Names = nil },
		func(p *localControllerTrustPlan) { p.Names = []string{"https://localhost:7443"} },
		func(p *localControllerTrustPlan) {
			p.AuthorityNotAfter = p.ServingNotAfter
			p.ServingNotAfter = time.Now().Add(100 * time.Hour).UTC().Format(time.RFC3339)
		},
		func(p *localControllerTrustPlan) { p.ServingNotAfter = "expired" },
	} {
		q := p
		change(&q)
		if _, e := prepareControllerTrust(ctx, q); e == nil {
			t.Fatal("invalid trust accepted")
		}
		if _, e := os.Lstat(p.Directory); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("invalid selection published")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e := prepareControllerTrust(canceled, p); e == nil {
		t.Fatal("canceled trust published")
	}
	var wg sync.WaitGroup
	var results [2]controllerTrustResult
	var errs [2]error
	for i := range results {
		wg.Go(func() { results[i], errs[i] = prepareControllerTrust(ctx, p) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil || !reflect.DeepEqual(results[0], results[1]) {
		t.Fatal("concurrent publication did not reconcile", errs)
	}
	plan := filepath.Join(dir, "plan.json")
	raw, _ := json.Marshal(p)
	if err := os.WriteFile(plan, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if e := runLocalLifecycle(ctx, []string{"-plan", plan, "-action", "controller-trust-prepare"}, &out); e != nil || strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("structured local trust result", e)
	}
}
