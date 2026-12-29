package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Real PG, private Agent state, mTLS and Unix peer authentication. Lose
// both responses independently and restart the Agent after each loss.
func testCredentialPG(t *testing.T, ctx context.Context, store *controller.Store, pool *x509.CertPool, serverCert tls.Certificate, ca *x509.Certificate, signer ed25519.PrivateKey) {
	const node = "renewable"
	issue := func(serial int64, pub any, start time.Time) ([][]byte, error) {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: node}, NotBefore: start, NotAfter: start.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		if template.NotAfter.After(ca.NotAfter) {
			template.NotAfter = ca.NotAfter
		}
		raw, e := x509.CreateCertificate(rand.Reader, template, ca, pub, signer)
		return [][]byte{raw, ca.Raw}, e
	}
	pair := func(serial int64, start time.Time) tls.Certificate {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		chain, e := issue(serial, pub, start)
		if e != nil {
			t.Fatal(e)
		}
		return tls.Certificate{Certificate: chain, PrivateKey: key}
	}
	old := pair(150, time.Now().Add(-45*time.Minute))
	oldID := protocol.Digest(old.Certificate[0])
	join := "dedicated-renewal-private-fixture-join-secret"
	reg := protocol.NodeRegistration{Node: node, CertificateSHA256: oldID, JoinSHA256: protocol.Digest([]byte(join))}
	if e := store.Register(ctx, reg); e != nil {
		t.Fatal(e)
	}
	if _, e := store.Join(ctx, oldID, protocol.Join{Version: protocol.Version, Node: node, Epoch: "epoch-a", Secret: join}); e != nil {
		t.Fatal(e)
	}
	var signed atomic.Int32
	issuer := controller.ClientIssuer{Certificate: ca, Issue: func(n string, leaf *x509.Certificate, csr *x509.CertificateRequest) ([][]byte, error) {
		if n != node || protocol.Digest(leaf.Raw) != oldID || csr.CheckSignature() != nil {
			return nil, errors.New("foreign issuance")
		}
		signed.Add(1)
		return issue(151, csr.PublicKey, time.Now())
	}}
	remote := store.RemoteWithRenewal(5*time.Second, &issuer)
	var lostRequest, lostProof atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/credentials/renew" && !lostRequest.Swap(true) || r.URL.Path == "/v1/credentials/prove" && !lostProof.Load() && protocol.Digest(r.TLS.PeerCertificates[0].Raw) != oldID {
			rec := httptest.NewRecorder()
			remote.ServeHTTP(rec, r)
			if rec.Code != 200 {
				t.Errorf("expected committed %s, got %d", r.URL.Path, rec.Code)
			}
			if r.URL.Path == "/v1/credentials/prove" {
				lostProof.Store(true)
			}
			// Do not deliver the committed response.
			panic(http.ErrAbortHandler)
		}
		remote.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.db")
	var syncer *Syncer
	stop := func() {
		if syncer != nil {
			syncer.closeManagementClients()
			syncer.j.Close()
			syncer = nil
		}
	}
	defer stop()
	restart := func() {
		stop()
		j, e := Open(ctx, path, node, "epoch-a", engine.Registry{})
		if e != nil {
			t.Fatal(e)
		}
		syncer, e = NewSyncer(j, SyncConfig{URL: server.URL, TLS: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{old}, MinVersion: tls.VersionTLS12}, RequestTimeout: 5 * time.Second, EffectTimeout: 5 * time.Second, PollInterval: time.Hour, Parallelism: 1})
		if e != nil {
			j.Close()
			t.Fatal(e)
		}
	}
	check := func(id string, expected bool) {
		n, e := store.Authenticate(ctx, id)
		if expected && (e != nil || n != node) || !expected && !errors.Is(e, controller.ErrDenied) {
			t.Fatal("unexpected credential admission", n, e)
		}
	}
	restart()
	if e := syncer.cycle(ctx); e != nil || !lostRequest.Load() || signed.Load() != 1 {
		t.Fatal("management failed before proof", e)
	}
	check(oldID, true)
	if d := syncer.nextSyncDelay(); d < time.Second || d >= time.Until(syncer.credential.leaf.NotAfter) {
		t.Fatal("lost offer slept past the old credential", d)
	}
	req := *syncer.credential.Request
	var offer protocol.CredentialOffer
	if e := syncer.request(ctx, "POST", "/v1/credentials/renew", req, &offer); e != nil {
		t.Fatal(e)
	}
	next := protocol.Digest(offer.Chain[0])
	check(next, false)
	other := *syncer.credential
	if e := other.prepare(""); e != nil {
		t.Fatal(e)
	}
	if e := syncer.request(ctx, "POST", "/v1/credentials/renew", other.Request, nil); !errors.Is(e, httpStatus(409)) {
		t.Fatal("CSR substitution", e)
	}
	for _, change := range []func(*protocol.CredentialRequest){
		func(r *protocol.CredentialRequest) { r.Epoch = "wrong" },
		func(r *protocol.CredentialRequest) { r.WriterGeneration = protocol.Digest([]byte("other")) },
		func(r *protocol.CredentialRequest) { r.CSR = []byte("invalid") },
	} {
		r := req
		change(&r)
		if e := syncer.request(ctx, "POST", "/v1/credentials/renew", r, nil); !errors.Is(e, httpStatus(403)) {
			t.Fatal("unexpected offer", e)
		}
	}
	proof := protocol.CredentialProof{CredentialRevision: req.CredentialRevision, Next: next}
	if e := syncer.request(ctx, "POST", "/v1/credentials/prove", proof, nil); !errors.Is(e, httpStatus(403)) {
		t.Fatal("old certificate proved successor", e)
	}
	check(oldID, true)
	restart()
	if !bytes.Equal(syncer.credential.Request.CSR, req.CSR) {
		t.Fatal("lost original CSR")
	}
	if e := syncer.cycle(ctx); e == nil || !lostProof.Load() || signed.Load() != 1 {
		t.Fatal("expected lost proof response", e)
	}
	if d := syncer.nextSyncDelay(); d < time.Second || d >= time.Until(syncer.credential.leaf.NotAfter) {
		t.Fatal("lost proof slept past the old credential", d)
	}
	check(next, true)
	check(oldID, false)
	if e := store.Register(ctx, reg); e != nil {
		t.Fatal("immutable enrollment replay", e)
	}
	if e := store.Register(ctx, protocol.NodeRegistration{Node: "another", CertificateSHA256: next, JoinSHA256: reg.JoinSHA256}); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("reused successor across nodes", e)
	}
	restart()
	if e := syncer.cycle(ctx); e != nil || syncer.credential.Pending != nil {
		t.Fatal("proof retry", e)
	}
	check(oldID, false)
	restart()
	if e := syncer.cycle(ctx); e != nil || syncer.credential.revision("").Previous != next {
		t.Fatal("active credential lost", e)
	}
	replacement := pair(152, time.Now().Add(-time.Minute))
	if _, e := StageClientCredential(ctx, path, node, "epoch-a", old, replacement, next, ""); e == nil {
		t.Fatal("offline staging raced live executor")
	}
	stop()
	recovery, e := StageClientCredential(ctx, path, node, "epoch-a", old, replacement, next, "")
	if e != nil {
		t.Fatal(e)
	}
	post := credentialOwnerClient(t, store, node)
	stale := recovery
	stale.Previous = oldID
	post(stale, 409)
	abandoned := recovery
	abandoned.Next = protocol.Digest([]byte("previous manual selection"))
	post(abandoned, 200)
	post(recovery, 409)
	recovery.Supersede = abandoned.Next
	post(recovery, 200)
	post(recovery, 200)
	check(next, true)
	check(recovery.Next, false)
	restart()
	if e := syncer.cycle(ctx); e != nil {
		t.Fatal("manual recovery failed", e)
	}
	check(next, false)
	check(recovery.Next, true)
	stale = recovery
	stale.Previous = recovery.Next
	stale.Next = next
	stale.Supersede = ""
	post(stale, 409)
	pending := stale
	pending.Next = protocol.Digest(pair(153, time.Now().Add(-time.Minute)).Certificate[0])
	post(pending, 200)
	if e := store.Revoke(ctx, node); e != nil {
		t.Fatal(e)
	}
	check(recovery.Next, false)
	if e := syncer.request(ctx, "POST", "/v1/credentials/prove", recovery.CredentialProof, nil); !errors.Is(e, httpStatus(403)) {
		t.Fatal("revoked replay", e)
	}
	post(recovery, 403)
	check(pending.Next, false)
}

func credentialOwnerClient(t *testing.T, store *controller.Store, node string) func(protocol.CredentialRecovery, int) {
	dir, e := os.MkdirTemp("", "nx-renew-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "owner.sock")
	owner := func(uid uint32) bool { return uid == uint32(os.Geteuid()) }
	server, l, e := localapi.Listen(socket, store.LocalWithOwnerCreation(time.Second, owner), owner)
	if e != nil {
		t.Fatal(e)
	}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	c := http.Client{Timeout: time.Second * 5, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}
	t.Cleanup(c.CloseIdleConnections)
	url := "http://localhost/v1/nodes/" + node + "/credential"
	return func(r protocol.CredentialRecovery, status int) {
		raw, e := json.Marshal(r)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := c.Post(url, "application/json", bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("expected owner result %d got %d", status, resp.StatusCode)
		}
		if status == 200 {
			res, e := c.Get(url)
			if e != nil {
				t.Fatal(e)
			}
			defer res.Body.Close()
			var readback protocol.CredentialProof
			if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&readback) != nil || readback != r.CredentialProof {
				t.Fatal("owner readback differs")
			}
		}
	}
}

func TestCredentialPersistenceAndScheduling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.db")
	base := httptest.NewTLSServer(http.NotFoundHandler())
	defer base.Close()
	pair := base.TLS.Certificates[0]
	c, _, e := loadCredential(path, "node-a", "epoch-a", pair)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.prepare(""); e != nil {
		t.Fatal(e)
	}
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	if st, e := os.Stat(c.path); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("private key file permissions", e)
	}
	if _, _, e = loadCredential(path, "node-a", "epoch-b", pair); !errors.Is(e, errCredential) {
		t.Fatal("wrong epoch admitted", e)
	}
	if _, _, e = loadCredential(path, "node-a", "epoch-a", pair); e != nil {
		t.Fatal(e)
	}
	c.Pending.Key = []byte("invalid")
	if e = c.save(); e != nil {
		t.Fatal(e)
	}
	if _, _, e = loadCredential(path, "node-a", "epoch-a", pair); !errors.Is(e, errCredential) {
		t.Fatal("damaged pending key admitted", e)
	}
	if e = os.Chmod(c.path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, _, e = loadCredential(path, "node-a", "epoch-a", pair); !errors.Is(e, errCredential) {
		t.Fatal("public credential state admitted", e)
	}
	now := time.Now()
	c.leaf = &x509.Certificate{NotBefore: now, NotAfter: now.Add(90 * time.Second)}
	c.Request, c.Pending = nil, nil
	s := Syncer{credential: c, c: SyncConfig{PollInterval: time.Hour}}
	if d := s.nextSyncDelay(); d <= 0 || d > time.Minute {
		t.Fatal("long poll skipped renewal window", d)
	}

	// Session failure before any CSR was prepared at the two-thirds mark.
	c.leaf = &x509.Certificate{NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Second)}
	if d := s.nextSyncDelay(); d < time.Second || d > 8*time.Second {
		t.Fatal("already-due session retry", d)
	}
	c.leaf.NotAfter = time.Now().Add(3 * time.Second)
	if d := s.nextSyncDelay(); d != time.Second {
		t.Fatal("retry floor", d)
	}
	c.leaf.NotAfter = now
	if d := s.nextSyncDelay(); d != time.Hour {
		t.Fatal("busy loop after expiry", d)
	}
}
