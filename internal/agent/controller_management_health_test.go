package agent

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual PostgreSQL and authenticated management cycles, in the existing
// disposable fixture, after other matrix tests. Never change installed nodes.
func testManagementHealth(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	const freshness = time.Minute
	check := func(node, want, reason string) evidence.ManagementHealth {
		t.Helper()
		v, err := s.ReadManagementHealth(ctx, node, freshness)
		if err != nil || v.Node != node || v.Epoch != "epoch-a" || v.State != want || v.Reason != reason || v.EvaluatedAt.IsZero() || v.MaxAge != freshness {
			t.Fatal(v, err)
		}
		return v
	}
	// Enrolled active B and revoked A were established by the existing
	// real management/telemetry matrix. Registration alone is not contact.
	reg := protocol.NodeRegistration{Node: "health-not-enrolled", CertificateSHA256: protocol.Digest([]byte("health-certificate-fixture")), JoinSHA256: protocol.Digest([]byte("health-join-fixture")), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	if err = s.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	check(reg.Node, "not_enrolled", "node_not_enrolled")
	check(a.id, "revoked", "node_revoked")
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	// Real poll updates the existing last_seen. Compare its exact stored
	// timestamp, not a new heartbeat or the client/telemetry wall clock.
	recent := check(b.id, "recent", "authenticated_contact_within_freshness_policy")
	inv, err := s.Inventory(ctx, b.id)
	if err != nil || inv.LastSeen == nil || recent.LastContact == nil || !recent.LastContact.Equal(*inv.LastSeen) || recent.Age == nil || *recent.Age < 0 || *recent.Age > freshness {
		t.Fatal("contact provenance", recent, inv, err)
	}
	// Read-only evidence must not acquire authority/writer row locks.
	lock, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(ctx)
	if _, err = lock.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", b.id); err != nil {
		t.Fatal(err)
	}
	budget, cancel := context.WithTimeout(ctx, time.Second)
	v, err := s.ReadManagementHealth(budget, b.id, freshness)
	cancel()
	if err != nil || v.State != "recent" {
		t.Fatal("health read blocked on node writer", v, err)
	}
	if err = lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// Deterministic clock/freshness cases without sleeping. These updates
	// target only a synthetic node in the disposable test database.
	for _, tc := range []struct{ expression, state, reason string }{
		{"clock_timestamp()-interval '2 minutes'", "stale", "last_contact_exceeds_freshness_policy"},
		{"clock_timestamp()+interval '1 hour'", "unknown", "controller_clock_regressed_or_inconsistent"},
		{"NULL", "unknown", "no_contact_evidence"},
	} {
		if _, err = db.Exec(ctx, "UPDATE nodes SET last_seen="+tc.expression+" WHERE id=$1", b.id); err != nil {
			t.Fatal(err)
		}
		got := check(b.id, tc.state, tc.reason)
		if tc.state == "unknown" && got.Age != nil {
			t.Fatal("unqualified age", got)
		}
		if tc.state == "stale" && (got.Age == nil || *got.Age <= freshness) {
			t.Fatal("incorrect stale age", got)
		}
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	check(b.id, "recent", "authenticated_contact_within_freshness_policy")
	if _, err = s.ReadManagementHealth(ctx, "health-absent-node", freshness); !errors.Is(err, pgx.ErrNoRows) || diagnostic.Describe(err).Stage != "management_health.read_contact" {
		t.Fatal("unknown node cause", err)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err = s.ReadManagementHealth(canceled, b.id, freshness); !errors.Is(err, context.Canceled) || diagnostic.Describe(err).Class != "canceled" {
		t.Fatal("cancellation cause lost", err)
	}
	if _, err = s.ReadManagementHealth(ctx, b.id, 0); err == nil || diagnostic.Describe(err).Class != "validation" {
		t.Fatal("invalid freshness policy", err)
	}
	t.Log("management health: actual authenticated poll, never enrolled/revoked, freshness/stale/future/missing evidence, row-lock independence, cancellation and recovery PASS")
}
