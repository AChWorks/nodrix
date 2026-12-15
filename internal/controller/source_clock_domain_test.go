package controller

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

const fixtureBootID = "21c05d4b-1111-4222-8333-0123456789ab"

func TestSourceClockDomainParsing(t *testing.T) {
	for _, tc := range []struct {
		name, boot, offsets string
		sec                 int64
		ns                  uint32
		valid               bool
	}{
		{"native", fixtureBootID + "\n", "monotonic 0 0\nboottime 0 0\n", 0, 0, true},
		{"offset", strings.ToUpper(fixtureBootID), "boottime   -13\t123456789\n", -13, 123456789, true},
		{"missing_boot", "", "boottime 0 0", 0, 0, false},
		{"zero_boot", "00000000-0000-0000-0000-000000000000", "boottime 0 0", 0, 0, false},
		{"invalid_boot", strings.Replace(fixtureBootID, "a", "z", 1), "boottime 0 0", 0, 0, false},
		{"missing_offset", fixtureBootID, "monotonic 0 0", 0, 0, false},
		{"duplicate", fixtureBootID, "boottime 0 0\nboottime 0 0", 0, 0, false},
		{"short", fixtureBootID, "boottime 0", 0, 0, false},
		{"extra", fixtureBootID, "boottime 0 0 x", 0, 0, false},
		{"negative_nanos", fixtureBootID, "boottime 0 -1", 0, 0, false},
		{"overflow_nanos", fixtureBootID, "boottime 0 1000000000", 0, 0, false},
		{"overflow_seconds", fixtureBootID, "boottime 9223372036854775808 0", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parseSourceClockDomain(tc.boot, tc.offsets)
			if (err == nil) != tc.valid {
				t.Fatal("domain qualification", err)
			}
			if tc.valid && (d.boot != fixtureBootID || d.seconds != tc.sec || d.nanos != tc.ns) {
				t.Fatal("noncanonical domain", d)
			}
		})
	}
}

func TestSourceClockDomainSeparation(t *testing.T) {
	seed := bytes.Repeat([]byte{0x42}, 32)
	d, err := parseSourceClockDomain(fixtureBootID, "boottime 0 0")
	if err != nil {
		t.Fatal(err)
	}
	c, err := domainSourceClock(seed, "epoch-a", d)
	if err != nil {
		t.Fatal(err)
	}
	c.now = func() (int64, bool) { return 42, true }
	scope := pollClockScope("node-a", "epoch-a")
	poll := c.stamp(scope...)
	receiptScope := receiptClockScope("node-a", "epoch-a", "node:resources", "stream-a", 1, strings.Repeat("a", 64))
	receipt := c.stamp(receiptScope...)
	reopened, err := domainSourceClock(seed, "epoch-a", d)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		token string
		scope []string
	}{{poll, scope}, {receipt, receiptScope}} {
		if v, ok := reopened.verify(entry.token, entry.scope...); !ok || v != 42 {
			t.Fatal("same-domain proof lost")
		}
	}
	for _, tc := range []struct {
		name, epoch string
		domain      sourceClockDomain
		seed        []byte
	}{
		{"another_epoch", "epoch-b", d, seed},
		{"another_boot", "epoch-a", sourceClockDomain{boot: "21c05d4b-1111-4222-8333-0123456789ac"}, seed},
		{"seconds_offset", "epoch-a", sourceClockDomain{boot: d.boot, seconds: -1}, seed},
		{"nanos_offset", "epoch-a", sourceClockDomain{boot: d.boot, nanos: 1}, seed},
		{"different_database_seed", "epoch-a", d, bytes.Repeat([]byte{0x43}, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other, err := domainSourceClock(tc.seed, tc.epoch, tc.domain)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := other.verify(poll, scope...); ok {
				t.Fatal("foreign domain verified poll")
			}
			if _, ok := other.verify(receipt, receiptScope...); ok {
				t.Fatal("foreign domain verified receipt")
			}
		})
	}
	if _, err := domainSourceClock(seed[:31], "epoch-a", d); err == nil {
		t.Fatal("invalid seed admitted")
	}
	legacy := newSourceClock()
	legacy.now = c.now
	if _, ok := reopened.verify(legacy.stamp(scope...), scope...); ok {
		t.Fatal("legacy proof relabeled")
	}
	if _, ok := legacy.verify(poll, scope...); ok {
		t.Fatal("old Store verified new domain proof")
	}
}

// Uses the existing opt-in disposable database convention, in a separate
// empty database from TestControllerAgentPostgresTLS. No seed is logged.
func TestSourceClockStoreLifecycle(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL integration database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test" && !strings.HasPrefix(cfg.Database, "nodrix_stage_b_test_") {
		t.Fatal("use dedicated empty nodrix_stage_b_test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	var count int
	if err = db.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); err != nil || count != 0 {
		t.Fatal("integration database must be empty")
	}
	if _, err = localSourceClockDomain(); err != nil {
		t.Fatalf("native clock domain prerequisite for this qualification: %v", err)
	}
	// A superseded Preview is not upgraded, modified, or silently adopted.
	if _, err = db.Exec(ctx, `CREATE TABLE controller_identity(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),epoch text NOT NULL,schema_version integer NOT NULL CHECK(schema_version=1));
INSERT INTO controller_identity(epoch,schema_version) VALUES('epoch-a',1)`); err != nil {
		t.Fatal(err)
	}
	if legacy, err := Open(ctx, dsn, "epoch-a"); err == nil {
		legacy.Close()
		t.Fatal("superseded Preview schema accepted")
	}
	var priorVersion, tableCount int
	if err = db.QueryRow(ctx, "SELECT schema_version,(SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public') FROM controller_identity WHERE singleton").Scan(&priorVersion, &tableCount); err != nil || priorVersion != 1 || tableCount != 1 {
		t.Fatal("unsupported source was modified", priorVersion, tableCount, err)
	}
	// This table exists only in the explicitly empty disposable fixture.
	if _, err = db.Exec(ctx, "DROP TABLE controller_identity"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		s   *Store
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() { s, e := Open(ctx, dsn, "epoch-a"); results <- result{s, e} }()
	}
	a, b := <-results, <-results
	if a.s != nil {
		defer a.s.Close()
	}
	if b.s != nil {
		defer b.s.Close()
	}
	if a.err != nil || b.err != nil {
		t.Fatal(a.err, b.err)
	}
	scope := pollClockScope("node-a", "epoch-a")
	token := a.s.sourceClock.stamp(scope...)
	if _, ok := b.s.sourceClock.verify(token, scope...); !ok {
		t.Fatal("concurrent initializers diverged")
	}
	var size int
	if err = db.QueryRow(ctx, "SELECT octet_length(source_clock_seed) FROM controller_identity WHERE singleton").Scan(&size); err != nil || size != 32 {
		t.Fatal("invalid seed storage", size, err)
	}
	// Corrupt optional seed in this disposable fixture. Open must preserve
	// it and fall back to an independent Store-local proof, not fail
	// management or silently initialize a different durable key.
	if _, err = db.Exec(ctx, "UPDATE controller_identity SET source_clock_seed=''::bytea WHERE singleton"); err != nil {
		t.Fatal(err)
	}
	fallback, err := Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal("optional seed disabled management", err)
	}
	defer fallback.Close()
	if _, ok := fallback.sourceClock.verify(token, scope...); ok {
		t.Fatal("invalid durable seed reused")
	}
	f := fallback.sourceClock.stamp(scope...)
	if _, ok := fallback.sourceClock.verify(f, scope...); !ok {
		t.Fatal("local fallback proof unavailable")
	}
	if err = db.QueryRow(ctx, "SELECT octet_length(source_clock_seed) FROM controller_identity WHERE singleton").Scan(&size); err != nil || size != 0 {
		t.Fatal("corrupt seed silently replaced", size, err)
	}
	if err = fallback.Register(ctx, protocol.NodeRegistration{Node: "source-clock-fallback", CertificateSHA256: protocol.Digest([]byte("fixture-cert")), JoinSHA256: protocol.Digest([]byte("fixture-join")), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal("management did not survive optional failure", err)
	}
	t.Log("non-mutating unsupported schema rejection, concurrent fresh initialization, durable seed, same-domain cross-Store proof, corrupt-seed preservation and local management fallback PASS")
}
