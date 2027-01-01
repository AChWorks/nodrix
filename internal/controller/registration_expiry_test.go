package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestRegistrationExpiryAccessSchema(t *testing.T) {
	s := &Store{}
	reg, err := s.accessOperations(nil)
	if err != nil {
		t.Fatal(err)
	}
	op := reg["register"]
	if op.InputSchema == nil || slices.Contains(op.InputSchema.Required, "expires_at") ||
		op.InputSchema.Properties["expires_at"] == nil {
		t.Fatal("registration schema does not expose optional expiry")
	}
	for _, k := range []string{"node", "certificate_sha256", "join_sha256"} {
		if !slices.Contains(op.InputSchema.Required, k) {
			t.Fatal("missing required identity field", k)
		}
	}
}

// Actual PostgreSQL and native product backup/restore. Finite and absent
// deadlines coexist in the current schema,
// including retained pending/enrolled records and native recovery.
func TestNativeNodeRegistrationExpiry(t *testing.T) {
	source, dest := os.Getenv("NODRIX_TEST_REGISTRATION_SOURCE_DSN"), os.Getenv("NODRIX_TEST_REGISTRATION_RESTORE_DSN")
	if source == "" || dest == "" {
		t.Skip("requires dedicated empty private registration PostgreSQL databases")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var configs []*pgx.ConnConfig
	for i, dsn := range []string{source, dest} {
		cfg, err := pgx.ParseConfig(dsn)
		must(err)
		if cfg.Database != []string{"nodrix_stage_b_test_registration_source", "nodrix_stage_b_test_registration_restore"}[i] || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
			t.Fatal("select private socket fixture")
		}
		conn, err := pgx.ConnectConfig(ctx, cfg)
		must(err)
		var n int
		must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&n))
		must(conn.Close(ctx))
		if n != 0 {
			t.Fatal("fixture database not empty")
		}
		configs = append(configs, cfg)
	}
	const epoch = "registration-expiry-fixture"
	const secret = "synthetic-join-registration-fixture-only"
	s, err := Open(ctx, source, epoch)
	must(err)
	defer s.Close()
	newReg := func(node, expiry string) protocol.NodeRegistration {
		return protocol.NodeRegistration{Node: node, CertificateSHA256: protocol.Digest([]byte("fixture-cert-" + node)), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: expiry}
	}
	expired := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	finite := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	finitePending := newReg("finite-pending-expired", expired.Format(time.RFC3339))
	finiteEnrolled := newReg("finite-enrolled-expired", expired.Format(time.RFC3339))
	// Represent selected finite records after their deadlines pass,
	// including an enrolled node whose join was consumed.
	for _, v := range []struct {
		r        protocol.NodeRegistration
		enrolled bool
	}{{finitePending, false}, {finiteEnrolled, true}} {
		_, err = s.db.Exec(ctx, "INSERT INTO nodes(id,certificate,join_digest,join_expires,enrolled) VALUES($1,$2,$3,$4,$5)", v.r.Node, v.r.CertificateSHA256, v.r.JoinSHA256, expired, v.enrolled)
		must(err)
	}
	pending := newReg("no-expiry-pending", "")
	raw, err := json.Marshal(pending)
	must(err)
	if bytes.Contains(raw, []byte("expires_at")) {
		t.Fatal("omitted API expiry not exercised")
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/nodes/register", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	s.Local(time.Second).ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatal("omitted API expiry not admitted", w.Code)
	}
	must(s.Register(ctx, pending))
	changed := pending
	changed.ExpiresAt = finite.Format(time.RFC3339)
	if err = s.Register(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("never-expiry row changed to finite", err)
	}
	selected := newReg("explicit-finite", finite.Format(time.RFC3339))
	must(s.Register(ctx, selected))
	changed = selected
	changed.ExpiresAt = ""
	if err = s.Register(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("finite selection silently extended", err)
	}
	for _, value := range []string{"infinity", "never", "bad", expired.Format(time.RFC3339)} {
		if err = s.Register(ctx, newReg("invalid-selection", value)); err == nil {
			t.Fatal("malformed or expired new registration admitted", value)
		}
	}
	join := func(store *Store, r protocol.NodeRegistration) error {
		_, e := store.Join(ctx, r.CertificateSHA256, protocol.Join{Version: protocol.Version, Epoch: epoch, Node: r.Node, Secret: secret, WriterGeneration: store.writerGeneration})
		return e
	}
	observe := func(store *Store, r protocol.NodeRegistration, want string) {
		t.Helper()
		got, e := store.ObserveRegistration(ctx, epoch, r)
		if e != nil || got.State != want {
			t.Fatal("registration observation differs", r.Node, got, e)
		}
		selected, n, at, e := store.ObserveEnrollment(ctx, epoch, r)
		if e != nil || selected != got || at.IsZero() || n.Enrolled != (want == "enrolled") || n.LastRuntime != nil {
			t.Fatal("registration without poll supplied runtime evidence", r.Node, e)
		}
	}
	checkRows := func(store *Store) {
		t.Helper()
		for _, v := range []struct {
			r        protocol.NodeRegistration
			state    string
			deadline *time.Time
		}{
			{pending, "pending", nil},
			{finitePending, "pending_expired", &expired},
			{finiteEnrolled, "enrolled", &expired},
			{selected, "pending", &finite},
		} {
			observe(store, v.r, v.state)
			var got *time.Time
			must(store.db.QueryRow(ctx, "SELECT join_expires FROM nodes WHERE id=$1", v.r.Node).Scan(&got))
			if (got == nil) != (v.deadline == nil) || got != nil && !got.Equal(*v.deadline) {
				t.Fatal("retained deadline differs", v.r.Node, got)
			}
		}
	}
	checkRows(s)
	if err = join(s, finitePending); !errors.Is(err, ErrDenied) {
		t.Fatal("expired finite registration enrolled", err)
	}
	if node, e := s.Authenticate(ctx, finiteEnrolled.CertificateSHA256); e != nil || node != finiteEnrolled.Node {
		t.Fatal("existing enrolled node expired retroactively", e)
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "registration.zip")
	_, err = s.CreateRecoveryBundle(ctx, archive, catalogFixtureMaterial(t, epoch), BackupOptions{})
	must(err)
	preview, err := PreviewRecoveryTarget(ctx, archive, configs[1])
	must(err)
	result, err := RestoreRecoveryDatabase(ctx, archive, RestoreDatabaseInput{Expected: preview, Target: configs[1], ScratchParent: dir})
	must(err)
	if result.State != RestoreIdentityVerified || result.RestoredSchemaVersion != ControllerSchemaCurrent {
		t.Fatal("unexpected restore identity/schema", result)
	}
	restore, err := Open(ctx, dest, epoch)
	must(err)
	defer restore.Close()
	checkRows(restore)
	observe(restore, changed, "conflict")
	must(join(restore, pending))
	if err = join(restore, pending); !errors.Is(err, ErrDenied) {
		t.Fatal("one-use join reused", err)
	}
	observe(restore, pending, "enrolled")
	must(restore.Register(ctx, pending))
	if node, e := restore.Authenticate(ctx, pending.CertificateSHA256); e != nil || node != pending.Node {
		t.Fatal("enrolled indefinite identity not authenticated", e)
	}
	must(restore.Revoke(ctx, pending.Node))
	observe(restore, pending, "revoked")
	if err = join(restore, pending); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked node enrolled", err)
	}
	if _, err = restore.Authenticate(ctx, pending.CertificateSHA256); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked node authenticated", err)
	}
	if err = restore.Register(ctx, pending); !errors.Is(err, ErrConflict) {
		t.Fatal("revocation replaced by retry", err)
	}
	must(join(restore, selected))
	observe(restore, selected, "enrolled")
	checkRows(s)
	testInitialEnrollment(t, ctx, restore)
	testPendingHandover(t, ctx, restore)
	t.Log("NATIVE_REGISTRATION_EXPIRY_PASS omitted API expiry, SQL NULL, finite records unchanged, exact replay/conflict, backup/restore/reopen, one-use join and revocation")
}

// The registration fixture owns this disposable restored database. Model
// the selected writer only after the original ordinary-writer cases.
func testInitialEnrollment(t *testing.T, ctx context.Context, s *Store) {
	t.Helper()
	const secret = "synthetic-initial-enrollment-test-only"
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	generation := protocol.Digest([]byte("fixture-successor"))
	_, err := s.db.Exec(ctx, "UPDATE controller_identity SET schema_version=$2,writer_generation=$1", generation, ControllerSchemaRecovered)
	must(err)
	s.writerGeneration = generation
	q := protocol.Join{Version: protocol.Version, Epoch: s.epoch, Node: "fresh", Secret: secret, FreshEnrollment: true}
	cert := protocol.Digest([]byte("new-cert"))
	must(s.Register(ctx, protocol.NodeRegistration{Node: q.Node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret))}))
	denied := func(c string, v protocol.Join) {
		t.Helper()
		if out, err := s.Join(ctx, c, v); !errors.Is(err, ErrDenied) || out.InitialWriter != "" {
			t.Fatal("unexpected selection", err)
		}
	}
	bad := q
	bad.Secret += "wrong"
	denied(cert, bad)
	bad = q
	bad.FreshEnrollment = false
	denied(cert, bad)
	bad = q
	bad.WriterGeneration = protocol.Digest([]byte("unrelated"))
	denied(cert, bad)
	denied(protocol.Digest([]byte("different")), q)
	for _, state := range []string{"revoked=true", "revoked=false, join_expires=now()-interval '1 minute'", "join_expires=NULL,writer_generation=''"} {
		_, err = s.db.Exec(ctx, "UPDATE nodes SET "+state+" WHERE id='fresh'")
		must(err)
		denied(cert, q)
	}
	_, err = s.db.Exec(ctx, "UPDATE nodes SET writer_generation=$1 WHERE id='fresh'", generation)
	must(err)
	for i := 0; i < 2; i++ {
		out, e := s.Join(ctx, cert, q)
		must(e)
		if out.InitialWriter != generation || out.WriterGeneration != "" || out.Node != q.Node || out.Epoch != s.epoch || out.Version != q.Version {
			t.Fatal("missing initial selection")
		}
		if _, e = s.Authenticate(ctx, cert); !errors.Is(e, ErrDenied) {
			t.Fatal("selection granted a session")
		}
	}
	pinned := q
	pinned.FreshEnrollment = false
	pinned.WriterGeneration = generation
	_, err = s.Join(ctx, cert, pinned)
	must(err)
	denied(cert, q)
	denied(cert, pinned)
	if id, e := s.Authenticate(ctx, cert); e != nil || id != q.Node {
		t.Fatal("missing enrolled identity", e)
	}
}

// A pending registration is not a live Agent. Require independent
// handover of its real local history and leave the one-use Join intact.
func testPendingHandover(t *testing.T, ctx context.Context, s *Store) {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	_, err := s.db.Exec(ctx, "INSERT INTO writer_transitions(generation,predecessor_key,restore_operation) VALUES($1,'previous','fixture')", s.writerGeneration)
	must(err)
	const secret = "test-pending-enrollment-credential-only"
	for _, state := range []string{"pending", "revoked", "enrolled"} {
		node := "local-" + state
		reg := protocol.NodeRegistration{Node: node, CertificateSHA256: protocol.Digest([]byte(node)), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339)}
		must(s.Register(ctx, reg))
		q := protocol.Join{Version: protocol.Version, Epoch: s.epoch, Node: node, Secret: secret, WriterGeneration: s.writerGeneration}
		if state == "enrolled" {
			_, err = s.Join(ctx, reg.CertificateSHA256, q)
			must(err)
		}
		if state == "revoked" {
			must(s.Revoke(ctx, node))
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "journal.db")
		dest := filepath.Join(dir, "bound")
		a := &humanFixtureAdapter{present: map[string]bool{}}
		j, e := agent.Open(ctx, path, node, s.epoch, engine.Registry{"address": a})
		must(e)
		c := protocol.Command{Node: node, Epoch: s.epoch, Actor: "local-uid:0", ID: "local-claim", Action: "takeover", Resource: protocol.Resource{Engine: "address", Instance: "sample", Address: &protocol.LogicalAddress{IP: "192.0.2.17"}}}
		c.Version = c.WireVersion()
		receipt, e := j.Execute(ctx, c, "local", nil)
		j.Close()
		must(e)
		if receipt.State != "verified" {
			t.Fatal(receipt.State, receipt.Detail)
		}
		_, m, e := agent.BindAndBackupWriterGeneration(ctx, path, node, s.epoch, dest, "", s.writerGeneration)
		must(e)
		h, e := agent.StageWriterHandover(ctx, dest, dest+"-check", m)
		must(e)
		admit := func(v protocol.NodeRegistration) (WriterHandoverResult, error) {
			return s.AdmitWriterHandover(ctx, h, WriterHandoverSelection{CertificateSHA256: v.CertificateSHA256, Registration: &v})
		}
		if state != "pending" {
			if _, e = admit(reg); e == nil {
				t.Fatal("accepted", state)
			}
			continue
		}
		wrong := reg
		wrong.JoinSHA256 = protocol.Digest([]byte("changed"))
		if _, e = admit(wrong); e == nil {
			t.Fatal("changed Join allowed")
		}
		wrong = reg
		wrong.ExpiresAt = ""
		if _, e = admit(wrong); e == nil {
			t.Fatal("removed expiry")
		}
		for _, want := range []string{"admitted", "already_admitted"} {
			got, e := admit(reg)
			must(e)
			if got.State != want || got.Enrolled {
				t.Fatal(got.State, got.Enrolled)
			}
		}
		var local bool
		must(s.db.QueryRow(ctx, "SELECT local_authority FROM resource_authority WHERE node=$1 AND resource=$2", node, c.Resource.Key()).Scan(&local))
		if !local {
			t.Fatal("lost local authority")
		}
		fresh := q
		fresh.WriterGeneration = ""
		fresh.FreshEnrollment = true
		if _, e = s.Join(ctx, reg.CertificateSHA256, fresh); !errors.Is(e, ErrDenied) {
			t.Fatal("offered automatic binding on transferred Journal", e)
		}
		_, e = s.Join(ctx, reg.CertificateSHA256, q)
		must(e)
		if _, e = s.Join(ctx, reg.CertificateSHA256, q); !errors.Is(e, ErrDenied) {
			t.Fatal("second Join accepted", e)
		}
	}
}
