package controller

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestAutomaticSchedule(t *testing.T) {
	v := AutomaticChange{Enabled: true, ConfirmPublic: true, IntervalSeconds: 1}
	if err := v.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []int64{-1, 0, math.MaxInt64/int64(time.Second) + 1} {
		v.IntervalSeconds = seconds
		if v.Validate() == nil {
			t.Fatal("unrepresentable interval accepted", seconds)
		}
	}
	v.IntervalSeconds = 300
	v.ConfirmPublic = false
	if v.Validate() == nil {
		t.Fatal("missing confirmation")
	}
	v.Enabled = false
	if err := v.Validate(); err != nil {
		t.Fatal(err)
	}
	at := time.Now()
	a := automaticState{AutomaticPolicy: AutomaticPolicy{Revision: 1, IntervalSeconds: 300}, timeout: externalBudget}
	var cache automaticInventory
	one := AutomaticTarget{Node: "one", Method: "ping", Address: "1.1.1.1"}
	two := AutomaticTarget{Node: "two", Method: "ping", Address: "1.1.1.1"}
	tcp := AutomaticTarget{Service: "service", Endpoint: "entry", Method: "tcp", Address: "1.1.1.1", Port: 443}
	cache.refresh([]AutomaticTarget{one, two, tcp}, at, a.Revision)
	if len(cache.targets) != 2 {
		t.Fatal("deduplication changed non-equivalent targets")
	}
	reports := map[automaticEndpoint]*ExternalReport{endpointOf(one): {StartedAt: at.Add(-time.Hour)}}
	next, _ := cache.selectNext(a, at, reports)
	if next.Port != 443 {
		t.Fatal("unobserved target skipped")
	}
	reports[endpointOf(tcp)] = &ExternalReport{StartedAt: at.Add(-time.Minute)}
	next, _ = cache.selectNext(a, at, reports)
	if next.Method != "ping" {
		t.Fatal("earliest due not selected")
	}
	a.IntervalSeconds = 1
	if !a.due(&ExternalReport{StartedAt: at}).Equal(at.Add(externalBudget)) {
		t.Fatal("interrupted reservation replayed before timeout")
	}
	a.IntervalSeconds = math.MaxInt64 / int64(time.Second)
	if a.freshness() != time.Duration(math.MaxInt64) {
		t.Fatal("freshness overflow")
	}
	if automaticBackoff(2, time.Minute, externalBudget, time.Hour) != 4*time.Minute || automaticBackoff(63, time.Minute, externalBudget, time.Hour) != time.Hour || automaticBackoff(1, 2*time.Hour, externalBudget, time.Hour) < 2*time.Hour {
		t.Fatal("backoff or saturation")
	}
}

// Only a dedicated empty socket database is accepted. Every provider
// call uses syntheticObserver, including both negative and partial evidence.
func TestAutomaticSchedulePostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_AUTOMATIC_SCHEDULE_DSN")
	if dsn == "" {
		t.Skip("requires private automatic schedule database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_automatic_schedule" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var tables int
	err = c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	c.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("fixture not empty", err)
	}
	s, err := Open(ctx, dsn, "automatic-test")
	must(err)
	defer s.Close()
	fake := &syntheticObserver{}
	s.publicObserver = fake
	read := func() AutomaticOverview { t.Helper(); v, e := s.ReadAutomaticChecks(ctx); must(e); return v }
	if p := read().Policy; !p.Enabled || p.IntervalSeconds != 300 || p.Revision != 1 {
		t.Fatal("ordinary defaults", p)
	}
	change := ServiceChange{ID: "test", Name: "Test", Bindings: []ServiceBindingSelection{}, PathRunIDs: []string{},
		Endpoints: []ServiceEndpoint{{ID: "one", Address: "1.1.1.1", Role: "ingress", Protocol: "tcp", Port: 443}, {ID: "two", Address: "1.1.1.1", Role: "ingress", Protocol: "tcp", Port: 443}}}
	_, err = s.SaveService(ctx, change, "owner")
	must(err)
	var cache automaticInventory
	reserve := func() *ExternalReport { t.Helper(); r, _, e := s.reserveAutomatic(ctx, &cache); must(e); return r }
	r := reserve()
	if r == nil || r.Method != "tcp" || len(read().Targets) != 2 || fake.calls.Load() != 0 {
		t.Fatal("reservation or read side effect")
	}
	cache = automaticInventory{}
	if reserve() != nil {
		t.Fatal("restart admitted duplicate")
	}
	must(s.measureAutomatic(ctx, r))
	got := read()
	for _, entry := range got.Targets {
		if entry.Report == nil || entry.Report.Iran != "mixed" || entry.Report.RequestID != r.RequestID || entry.NextAt.Before(r.StartedAt.Add(5*time.Minute)) {
			t.Fatal("shared receipt", entry.Report)
		}
	}
	v := AutomaticChange{ExpectedRevision: 1, IntervalSeconds: 120}
	p, err := s.SetAutomaticChecks(ctx, v, "owner")
	must(err)
	retry, err := s.SetAutomaticChecks(ctx, v, "owner")
	must(err)
	if p.Revision != 2 || p.Enabled || p != retry || reserve() != nil {
		t.Fatal("pause or idempotent retry")
	}
	if _, err = s.SetAutomaticChecks(ctx, v, "other"); !errors.Is(err, ErrConflict) {
		t.Fatal("stale actor replay", err)
	}
	v.ExpectedRevision, v.Enabled, v.ConfirmPublic = 2, true, true
	_, err = s.SetAutomaticChecks(ctx, v, "owner")
	must(err)
	age := func() {
		t.Helper()
		_, e := s.db.Exec(ctx, "UPDATE automatic_checks SET started_at=clock_timestamp()-interval '1 hour';UPDATE automatic_policy SET next_slot=NULL,retry_at=NULL")
		must(e)
	}
	age()
	r = reserve()
	if r == nil {
		t.Fatal("resume did not schedule")
	}
	cache = automaticInventory{}
	if reserve() != nil {
		t.Fatal("duplicate pending observation after restart")
	}
	during := read().Targets[0]
	if during.Report == nil || during.Report.RequestID != got.Targets[0].Report.RequestID || during.Pending == nil || during.Pending.RequestID != r.RequestID || during.Pending.State != "running" {
		t.Fatal("previous measurement lost during recheck")
	}
	must(s.completeAutomatic(ctx, r, evidence.ExternalMeasurement{State: "rate_limited"}))
	if !read().Targets[0].NextAt.After(r.StartedAt.Add(3*time.Minute)) || reserve() != nil {
		t.Fatal("provider backoff")
	}
	age()
	change.ExpectedRevision, change.Retired = 1, true
	_, err = s.SaveService(ctx, change, "owner")
	must(err)
	if reserve() != nil || len(read().Targets) != 0 {
		t.Fatal("retired ingress selected from cache")
	}
	if reserve() != nil {
		t.Fatal("retired target rediscovered")
	}
	var kept int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM automatic_checks").Scan(&kept))
	if kept != 0 {
		t.Fatal("obsolete receipts retained", kept)
	}
	generation := protocol.Digest([]byte("test-writer"))
	_, err = s.db.Exec(ctx, "UPDATE controller_identity SET writer_generation=$1", generation)
	must(err)
	if _, e := s.ReadAutomaticChecks(ctx); !errors.Is(e, ErrDenied) {
		t.Fatal("stale read", e)
	}
	if _, e := s.SetAutomaticChecks(ctx, v, "owner"); !errors.Is(e, ErrDenied) {
		t.Fatal("stale write", e)
	}
	s.writerGeneration = generation
	if p = read().Policy; p.Enabled || p.Revision != 0 || reserve() != nil {
		t.Fatal("recovered writer inherited disclosure", p)
	}
	if fake.calls.Load() != 1 {
		t.Fatal("unexpected provider calls")
	}
}
