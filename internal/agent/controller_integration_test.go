package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Current operations must never change the database layout or writer binding.
func fixtureControllerSchema(t *testing.T, ctx context.Context) int {
	t.Helper()
	conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var version int
	if err = conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

func assertFixtureControllerSchema(t *testing.T, ctx context.Context, before int) {
	t.Helper()
	if got := fixtureControllerSchema(t, ctx); got != before {
		t.Fatalf("Controller schema changed: before=%d got=%d", before, got)
	}
}

// This test is deliberately restricted to an explicitly provisioned disposable
// database. It exercises real PostgreSQL, SQLite and the production HTTPS
// handlers and sync client using process-local, short-lived test credentials.
// It does not claim to validate deployment PKI or the native engine.
func TestControllerAgentPostgresTLS(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL integration database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test" && !strings.HasPrefix(cfg.Database, "nodrix_stage_b_test_") {
		t.Fatal("use a dedicated empty nodrix_stage_b_test database")
	}
	// The retained-history batch comparison also runs under the race
	// detector; this is only the disposable integration fixture budget.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	var tables int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	defer conn.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("integration database must be empty")
	}
	s, err := controller.Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Check the effective setting at INSERT and UPDATE, including dispatch,
	// replay and local takeover, without relying on a destructive crash test.
	condition := fixtureCommitCondition(t, ctx, conn)
	for _, table := range []string{"jobs", "local_evidence"} {
		if _, err = conn.Exec(ctx, "ALTER TABLE "+table+" ADD CONSTRAINT fixture_effect_commit CHECK("+condition+")"); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "NODRIX test CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(t *testing.T, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	serverCert := issue(t, 2, x509.ExtKeyUsageServerAuth)
	clientCert := issue(t, 3, x509.ExtKeyUsageClientAuth)
	server := httptest.NewUnstartedServer(s.Remote(5 * time.Second))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{serverCert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}
	server.StartTLS()
	defer server.Close()
	// Fixture data is generated inside the test; no deployed credentials.
	join := "nodrix-integration-test-only-enrollment-fixture"
	reg := protocol.NodeRegistration{Node: "node-a", CertificateSHA256: protocol.Digest(clientCert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(join)), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if err = s.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	// Registration response loss must be recoverable by repeating the
	// identical admission, without a second identity or renewed credential.
	if err = s.Register(ctx, reg); err != nil {
		t.Fatalf("exact pending registration replay failed: %v", err)
	}
	for _, changed := range []protocol.NodeRegistration{
		{Node: reg.Node, CertificateSHA256: protocol.Digest([]byte("other-cert")), JoinSHA256: reg.JoinSHA256, ExpiresAt: reg.ExpiresAt},
		{Node: reg.Node, CertificateSHA256: reg.CertificateSHA256, JoinSHA256: protocol.Digest([]byte("other-join")), ExpiresAt: reg.ExpiresAt},
		{Node: reg.Node, CertificateSHA256: reg.CertificateSHA256, JoinSHA256: reg.JoinSHA256, ExpiresAt: now.Add(2 * time.Hour).Format(time.RFC3339)},
		{Node: "registration-conflicting-node", CertificateSHA256: reg.CertificateSHA256, JoinSHA256: reg.JoinSHA256, ExpiresAt: reg.ExpiresAt},
	} {
		if err = s.Register(ctx, changed); !errors.Is(err, controller.ErrConflict) {
			t.Fatalf("conflicting registration was not classified: %v", err)
		}
	}
	// Concurrent identical submissions must converge on one immutable row;
	// one successful insert does not make the competing reply ambiguous.
	parallel := protocol.NodeRegistration{Node: "registration-parallel", CertificateSHA256: protocol.Digest([]byte("parallel-cert")), JoinSHA256: protocol.Digest([]byte("parallel-join")), ExpiresAt: reg.ExpiresAt}
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Go(func() { results <- s.Register(ctx, parallel) })
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal("concurrent exact registration", err)
		}
	}
	dir := t.TempDir()
	joinFile := filepath.Join(dir, "fixture")
	if err = os.WriteFile(joinFile, []byte(join), 0600); err != nil {
		t.Fatal(err)
	}
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, filepath.Join(dir, "journal.db"), a)
	defer j.Close()
	syncer, err := NewSyncer(j, SyncConfig{URL: server.URL, JoinFile: joinFile, RequestTimeout: 5 * time.Second, PollInterval: time.Millisecond, EffectTimeout: 5 * time.Second, Parallelism: 2, TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool, Certificates: []tls.Certificate{clientCert}}})
	if err != nil {
		t.Fatal(err)
	}
	defer syncer.client.CloseIdleConnections()
	// A correct fixture credential presented to the wrong generation
	// cannot consume the one-use enrollment. The subsequent real HTTPS
	// session must still succeed.
	if err = syncer.request(ctx, "POST", "/v1/join", protocol.Join{Version: protocol.Version, Node: "node-a", Epoch: "other-epoch", Secret: join}, nil); err == nil {
		t.Fatal("foreign epoch enrollment admitted")
	}
	if err = syncer.session(ctx); err != nil {
		t.Fatal(err)
	}
	beforeRegistrationReplay, err := s.Inventory(ctx, reg.Node)
	if err != nil || !beforeRegistrationReplay.Enrolled || beforeRegistrationReplay.Revoked {
		t.Fatal("unexpected enrolled inventory", err)
	}
	if err = s.Register(ctx, reg); err != nil {
		t.Fatal("exact enrolled registration replay", err)
	}
	afterRegistrationReplay, err := s.Inventory(ctx, reg.Node)
	if err != nil || !reflect.DeepEqual(beforeRegistrationReplay, afterRegistrationReplay) {
		t.Fatal("registration replay changed enrolled identity/contact", err)
	}
	if _, err = s.Join(ctx, reg.CertificateSHA256, protocol.Join{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", Secret: join}); err == nil {
		t.Fatal("enrollment replay admitted")
	}
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	c := cmd("pg-ensure", "ensure", v, 0)
	if err = s.Enqueue(ctx, c, c.Actor); err != nil {
		t.Fatal(err)
	}
	// A dispatched mutation with no readback is not a verified effect.
	if p, e := s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", ConfiguredAdapters: j.adapterRegistry().Configured()}); e != nil || len(p.Commands) != 1 || p.Commands[0].ID != c.ID {
		t.Fatalf("dispatch: %+v, %v", p, e)
	}
	unsupported := protocol.NewReceipt(c, "verified", "no observation")
	if err = s.AcceptReceipt(ctx, "node-a", unsupported); err == nil {
		t.Fatal("verified mutation without exact readback admitted")
	}
	if job, e := s.Job(ctx, c.ID); e != nil || job.State != "dispatched" || job.Receipt != nil {
		t.Fatalf("invalid receipt changed job: %+v, %v", job, e)
	}
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.Job(ctx, c.ID)
	if err != nil || got.State != "verified" || got.Receipt == nil || !got.Receipt.Match(c) || got.Receipt.Observed != "present" || a.count != 1 {
		t.Fatalf("controller receipt/effect mismatch: %+v, %v", got, err)
	}
	if err = s.Enqueue(ctx, c, c.Actor); err != nil {
		t.Fatal(err)
	}
	if err = syncer.cycle(ctx); err != nil || a.count != 1 {
		t.Fatal("duplicate controller effect", err)
	}
	stale := cmd("pg-stale", "remove", v, 0)
	if err = s.Enqueue(ctx, stale, stale.Actor); err != nil {
		t.Fatal(err)
	}
	execute(t, j, cmd(stale.ID, "takeover", v, 0), "local", "verified")
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	got, err = s.Job(ctx, stale.ID)
	if err != nil || got.State != "rejected" || got.Receipt.CurrentFence != 1 || !got.Receipt.LocalAuthority || !a.state[v.Key()] {
		t.Fatalf("stale queued effect not fenced: %+v, %v", got, err)
	}
	execute(t, j, cmd("pg-release", "release", v, 1), "local", "verified")
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	auth, err := s.Authority(ctx, "node-a", v.Key())
	if err != nil || auth["fence"] != int64(2) || auth["local_authority"] != false {
		t.Fatalf("authority reconciliation mismatch: %+v, %v", auth, err)
	}
	returned, ok := auth["returned_state"].(map[string]any)
	desired, ok2 := auth["central_desired"].(map[string]any)
	if !ok || !ok2 || returned["present"] != true || returned["current_fence"] != true || desired["current_fence"] != false {
		t.Fatalf("returned actual state and stale central desired not distinguished: %+v", auth)
	}
	// Same resource must remain usable after the local/remote ID collision,
	// including a replay of the already rejected central operation.
	afterCollision := cmd("pg-after-collision", "inspect", v, 2)
	if err = s.Enqueue(ctx, afterCollision, afterCollision.Actor); err != nil {
		t.Fatal(err)
	}
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	afterJob, err := s.Job(ctx, afterCollision.ID)
	if err != nil || afterJob.State != "verified" || afterJob.Receipt.Observed != "present" || a.count != 1 {
		t.Fatalf("resource queue did not progress: %+v %v", afterJob, err)
	}
	// Real PostgreSQL accepts the update of an uncertain receipt only
	// after explicit local readback. The effect is not repeated.
	v2 := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	lost := cmd("pg-lost", "ensure", v2, 0)
	a.fail = true
	if err = s.Enqueue(ctx, lost, lost.Actor); err != nil {
		t.Fatal(err)
	}
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	uncertain, err := s.Job(ctx, lost.ID)
	if err != nil || uncertain.State != "uncertain" || uncertain.Receipt == nil || a.count != 2 {
		t.Fatalf("lost acknowledgment: %+v %v", uncertain, err)
	}
	observed := execute(t, j, cmd("pg-readback", "reconcile", v2, 0), "local", "verified")
	if observed.Observed != "present" {
		t.Fatal("missing reconciliation observation", observed)
	}
	a.fail = false
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	repaired, err := s.Job(ctx, lost.ID)
	if err != nil || repaired.State != "verified" || repaired.Receipt == nil || repaired.Receipt.Observed != "present" || a.count != 2 {
		t.Fatalf("reconciled acknowledgment: %+v %v", repaired, err)
	}
	inspect := cmd("pg-inspect", "inspect", v2, 0)
	if err = s.Enqueue(ctx, inspect, inspect.Actor); err != nil {
		t.Fatal(err)
	}
	if err = syncer.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	read, err := s.Job(ctx, inspect.ID)
	if err != nil || read.State != "verified" || read.Receipt == nil || read.Receipt.Observed != "present" {
		t.Fatalf("inspection readback: %+v %v", read, err)
	}
	// A forged authority transition or an unsolicited receipt for a
	// queued operation must not advance the controller view.
	c2 := cmd("pg-queued", "inspect", v, 2)
	if err = s.Enqueue(ctx, c2, c2.Actor); err != nil {
		t.Fatal(err)
	}
	forged := protocol.NewReceipt(c2, "verified", "not dispatched")
	forged.CurrentFence = 9
	if err = s.AcceptReceipt(ctx, "node-a", forged); err == nil {
		t.Fatal("forged queued receipt admitted")
	}
	if err = s.Revoke(ctx, "node-a"); err != nil {
		t.Fatal(err)
	}
	if err = s.Register(ctx, reg); !errors.Is(err, controller.ErrConflict) {
		t.Fatal("revoked registration replay must not reactivate", err)
	}
	if inv, err := s.Inventory(ctx, reg.Node); err != nil || !inv.Revoked || !inv.Enrolled {
		t.Fatal("registration replay changed revoked state", err)
	}
	t.Log("REGISTRATION_EXACT_REPLAY_PASS pending/enrolled, concurrent duplicate, changed node/certificate/digest/expiry conflict, no re-enrollment or revoked resurrection")
	if err = syncer.session(ctx); err == nil {
		t.Fatal("revoked node authenticated")
	}
	if err = s.AcceptReceipt(ctx, "node-a", *got.Receipt); err == nil {
		t.Fatal("revoked node receipt accepted")
	}
	local := cmd("revoked-evidence", "takeover", v, 2)
	evidence := protocol.NewReceipt(local, "verified", "synthetic")
	evidence.CurrentFence = 3
	evidence.LocalAuthority = true
	if err = s.AcceptLocal(ctx, "node-a", protocol.LocalEvidence{Command: local, Receipt: evidence}); err == nil {
		t.Fatal("revoked local evidence accepted")
	}

	t.Log("real PostgreSQL + SQLite + mTLS: generation-bound one-use enrollment, evidence-backed receipt, uncertain-effect reconciliation, idempotent effect, stale queued effect rejected, authority reconciliation, revoked node denied")

	for _, table := range []string{"jobs", "local_evidence"} {
		if _, err = conn.Exec(ctx, "ALTER TABLE "+table+" DROP CONSTRAINT fixture_effect_commit"); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close(ctx)
	t.Run("credential_transition", func(t *testing.T) { testCredentialPG(t, ctx, s, pool, serverCert, ca, caKey) })
	t.Run("alternate_management_paths", func(t *testing.T) {
		testAlternateManagementPaths(t, ctx, s, pool, serverCert, issue(t, 101, x509.ExtKeyUsageClientAuth))
	})
	t.Run("remote_update", func(t *testing.T) {
		testRemoteUpdatePostgresTLS(t, ctx, s, server.URL, pool, issue(t, 121, x509.ExtKeyUsageClientAuth), issue(t, 122, x509.ExtKeyUsageClientAuth))
	})
	t.Run("protected_handoff", func(t *testing.T) { testProtectedHandoffPG(t, ctx, s, server.URL, pool, issue) })
	t.Run("quick_pairing", func(t *testing.T) { testQuickPairingPG(t, ctx, s, server.URL, pool, issue) })
	t.Run("multi_node_fault_matrix", func(t *testing.T) {
		testMultiNodeFaultMatrix(t, ctx, s, server.URL, pool, now, issue, serverCert, caDER)
	})
	if os.Getenv("NODRIX_TEST_RECOVERY_HISTORY_SOURCE_DSN") != "" {
		t.Run("native_history_scope", func(t *testing.T) { testNativeBackupHistoryScope(t, ctx, serverCert, caDER) })
	}
	if restoreDSN := os.Getenv("NODRIX_TEST_RECOVERY_RESTORE_DSN"); restoreDSN != "" {
		t.Run("native_recovery_bundle", func(t *testing.T) {
			testRecoveryBundle(t, ctx, s, dsn, restoreDSN, serverCert, caDER)
		})
	}
}

func fixtureCommitCondition(t *testing.T, ctx context.Context, conn *pgx.Conn) string {
	t.Helper()
	var policy string
	if err := conn.QueryRow(ctx, "SHOW synchronous_commit").Scan(&policy); err != nil {
		t.Fatal(err)
	}
	condition := "current_setting('synchronous_commit') <> 'off'"
	switch policy {
	case "remote_apply":
		condition = "current_setting('synchronous_commit') = 'remote_apply'"
	case "on", "off":
		condition = "current_setting('synchronous_commit') = 'on'"
	}
	t.Log("effect durability", policy, "requires", condition)
	return condition
}
