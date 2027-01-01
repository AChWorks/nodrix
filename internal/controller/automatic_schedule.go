package controller

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/jackc/pgx/v5"
)

const (
	automaticDomain  = "automatic_checks"
	automaticRefresh = time.Minute
)

type automaticState struct {
	AutomaticPolicy
	digest      string
	slot, retry time.Time
	failures    int
	timeout     time.Duration
}

// Read only this generation's selection. A missing policy also
// covers restored controllers that have not authorized public submissions.
func (s *Store) automaticState(ctx context.Context, tx pgx.Tx) (automaticState, error) {
	var state automaticState
	var slot, retry *time.Time
	state.WriterGeneration = s.writerGeneration
	state.timeout = s.externalTimeout()
	err := tx.QueryRow(ctx, `SELECT revision,enabled,interval_seconds,actor,updated_at,change_sha256,next_slot,retry_at,failures
 FROM automatic_policy WHERE writer_generation=$1 AND provider=$2`, s.writerGeneration, s.publicSource.id).Scan(
		&state.Revision, &state.Enabled, &state.IntervalSeconds, &state.UpdatedBy, &state.UpdatedAt, &state.digest, &slot, &retry, &state.failures)
	if errors.Is(err, pgx.ErrNoRows) {
		state.IntervalSeconds = 300
		return state, nil
	}
	if slot != nil {
		state.slot = *slot
	}
	if retry != nil {
		state.retry = *retry
	}
	return state, diagnostic.Wrap("automatic_checks.policy", err)
}

func (v AutomaticChange) Validate() error {
	if !(CatalogEdit{v.WriterGeneration, v.ExpectedRevision}).valid() || (v.Enabled && !v.ConfirmPublic) || v.IntervalSeconds < 1 || v.IntervalSeconds > math.MaxInt64/int64(time.Second) {
		return catalogInvalid(automaticDomain)
	}
	return nil
}

func (s *Store) SetAutomaticChecks(ctx context.Context, v AutomaticChange, actor string) (out AutomaticPolicy, err error) {
	return s.setAutomaticChecks(ctx, v, actor, nil)
}
func (s *Store) setAutomaticChecks(ctx context.Context, v AutomaticChange, actor string, caller *accessPrincipal) (out AutomaticPolicy, err error) {
	if v.Validate() != nil || actor == "" {
		return out, catalogInvalid(automaticDomain)
	}
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return out, err
	}
	err = s.catalogWrite(ctx, automaticDomain, s.publicSource.id, v.WriterGeneration, func(tx pgx.Tx) error {
		if err := s.checkPublicCaller(ctx, tx, caller); err != nil {
			return err
		}
		old, e := s.automaticState(ctx, tx)
		if e != nil {
			return e
		}
		edit := CatalogEdit{v.WriterGeneration, v.ExpectedRevision}
		retry, e := edit.next(automaticDomain, old.Revision, old.digest, digest)
		if e != nil {
			return e
		}
		if retry {
			out = old.AutomaticPolicy
			return nil
		}
		out = AutomaticPolicy{WriterGeneration: v.WriterGeneration, Revision: old.Revision + 1, IntervalSeconds: v.IntervalSeconds, Enabled: v.Enabled, UpdatedBy: actor}
		// A cadence change may advance the next slot, but must not erase a
		// provider-imposed cooldown or an in-flight reservation.
		return tx.QueryRow(ctx, `INSERT INTO automatic_policy(writer_generation,provider,revision,enabled,interval_seconds,actor,change_sha256,updated_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp()) ON CONFLICT(writer_generation,provider) DO UPDATE SET
 revision=excluded.revision,enabled=excluded.enabled,interval_seconds=excluded.interval_seconds,actor=excluded.actor,
 change_sha256=excluded.change_sha256,updated_at=excluded.updated_at,next_slot=NULL RETURNING updated_at`,
			out.WriterGeneration, s.publicSource.id, out.Revision, out.Enabled, out.IntervalSeconds, actor, digest).Scan(&out.UpdatedAt)
	})
	return out, err
}

type automaticEndpoint struct {
	provider, method, address string
	port                      uint16
}

func endpointOf(provider string, t AutomaticTarget) automaticEndpoint {
	return automaticEndpoint{provider, t.Method, t.Address, t.Port}
}

func (a automaticState) interval() time.Duration {
	return time.Duration(a.IntervalSeconds) * time.Second
}
func (a automaticState) freshness() time.Duration {
	interval := a.interval()
	return max(a.timeout, interval+min(interval, time.Duration(math.MaxInt64)-interval))
}

func (s *Store) automaticReports(ctx context.Context, tx pgx.Tx, previous map[automaticEndpoint]*ExternalReport) (map[automaticEndpoint]*ExternalReport, error) {
	rows, err := tx.Query(ctx, `SELECT provider,method,address,port,request_id,started_at,completed_at,
 CASE WHEN $2 THEN coalesce(measurement,'{}'::jsonb) ELSE '{}'::jsonb END,
 CASE WHEN $2 THEN last_request_id END, CASE WHEN $2 THEN last_started_at END,
 CASE WHEN $2 THEN last_completed_at END, CASE WHEN $2 THEN coalesce(last_measurement,'{}'::jsonb) ELSE '{}'::jsonb END
 FROM automatic_checks WHERE writer_generation=$1 AND provider=$3`, s.writerGeneration, previous != nil, s.publicSource.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	reports := make(map[automaticEndpoint]*ExternalReport)
	for rows.Next() {
		r := &ExternalReport{}
		var completed, priorStart, priorEnd *time.Time
		var priorID *string
		var prior evidence.ExternalMeasurement
		if err = rows.Scan(&r.Provider, &r.Method, &r.Address, &r.Port, &r.RequestID, &r.StartedAt, &completed, &r.ExternalMeasurement, &priorID, &priorStart, &priorEnd, &prior); err != nil {
			return nil, err
		}
		if completed != nil {
			r.CompletedAt = *completed
		}
		key := automaticEndpoint{r.Provider, r.Method, r.Address, r.Port}
		reports[key] = r
		if previous != nil && priorID != nil && priorStart != nil && priorEnd != nil {
			previous[key] = &ExternalReport{Provider: r.Provider, Method: r.Method, Address: r.Address, Port: r.Port, RequestID: *priorID, StartedAt: *priorStart, CompletedAt: *priorEnd, ExternalMeasurement: prior}
		}
	}
	return reports, rows.Err()
}

func (a automaticState) due(r *ExternalReport) time.Time {
	due := a.slot
	if a.retry.After(due) {
		due = a.retry
	}
	if r != nil {
		interval := a.interval()
		if r.CompletedAt.IsZero() {
			interval = max(interval, a.timeout)
		}
		if next := r.StartedAt.Add(interval); next.After(due) {
			due = next
		}
	}
	return due
}

func (s *Store) ReadAutomaticChecks(ctx context.Context) (out AutomaticOverview, err error) {
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	var current bool
	if err = tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton", s.writerGeneration).Scan(&current); err != nil {
		return out, err
	}
	if !current {
		return out, ErrDenied
	}
	state, err := s.automaticState(ctx, tx)
	if err != nil {
		return out, err
	}
	out.Policy, out.AsOf = state.AutomaticPolicy, at
	out.Targets, err = s.automaticTargets(ctx, tx, at)
	if err != nil {
		return out, err
	}
	previous := make(map[automaticEndpoint]*ExternalReport)
	reports, err := s.automaticReports(ctx, tx, previous)
	if err != nil {
		return out, err
	}
	for _, r := range reports {
		r.assessWithin(at, state.freshness(), s.externalTimeout())
	}
	for i := range out.Targets {
		t := &out.Targets[i]
		key := endpointOf(s.publicSource.id, *t)
		latest := reports[key]
		t.Report = latest
		if latest != nil && latest.CompletedAt.IsZero() && previous[key] != nil {
			t.Pending = latest
			t.Report = previous[key]
			t.Report.assessWithin(at, state.freshness(), s.externalTimeout())
		}
		if state.Enabled {
			t.NextAt = state.due(latest)
			if t.NextAt.Before(at) {
				t.NextAt = at
			}
		}
	}
	return out, tx.Commit(ctx)
}

// Cache discovery only. A target is requalified against its own source in
// the admission transaction before it is allowed to leave the Controller.
type automaticInventory struct {
	provider  string
	revision  int64
	refreshed time.Time
	targets   map[automaticEndpoint]AutomaticTarget
}

func (cache *automaticInventory) refresh(provider string, targets []AutomaticTarget, at time.Time, rev int64) {
	cache.targets = make(map[automaticEndpoint]AutomaticTarget, len(targets))
	for _, t := range targets {
		cache.targets[endpointOf(provider, t)] = t
	}
	cache.provider, cache.refreshed, cache.revision = provider, at, rev
}

func (cache *automaticInventory) selectNext(a automaticState, at time.Time, reports map[automaticEndpoint]*ExternalReport) (AutomaticTarget, time.Duration) {
	var chosen AutomaticTarget
	var oldest time.Time
	for k, t := range cache.targets {
		r := reports[k]
		if a.due(r).After(at) {
			continue
		}
		if r == nil {
			return t, 0
		}
		if oldest.IsZero() || r.StartedAt.Before(oldest) {
			chosen, oldest = t, r.StartedAt
		}
	}
	if chosen.Address != "" {
		return chosen, 0
	}
	wait := cache.refreshed.Add(min(automaticRefresh, a.interval())).Sub(at)
	for k := range cache.targets {
		wait = min(wait, a.due(reports[k]).Sub(at))
	}
	return chosen, wait
}

// Re-evaluate edits at least every few seconds, but avoid an inventory
// traversal on idle ticks. Concurrent runtimes contend on the same durable
// slot: a serialization conflict aborts admission before any provider IO.
func (s *Store) reserveAutomatic(ctx context.Context, cache *automaticInventory) (*ExternalReport, time.Duration, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx)
	a, err := s.automaticState(ctx, tx)
	if err != nil || !a.Enabled {
		return nil, 0, err
	}
	var at time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		return nil, 0, err
	}
	if delay := a.due(nil).Sub(at); delay > 0 {
		return nil, delay, nil
	}
	fresh := cache.provider != s.publicSource.id || a.Revision != cache.revision || at.Before(cache.refreshed) || at.Sub(cache.refreshed) >= min(automaticRefresh, a.interval())
	if !fresh && len(cache.targets) == 0 {
		return nil, cache.refreshed.Add(min(automaticRefresh, a.interval())).Sub(at), nil
	}
	if err = s.lockCurrentWriter(ctx, tx); err != nil {
		return nil, 0, err
	}
	if fresh {
		targets, e := s.automaticTargets(ctx, tx, at)
		if e != nil {
			return nil, 0, e
		}
		cache.refresh(s.publicSource.id, targets, at, a.Revision)
	}
	reports, err := s.automaticReports(ctx, tx, nil)
	if err != nil {
		return nil, 0, err
	}
	var obsolete []string
	active := 0
	for key, r := range reports {
		if r.CompletedAt.IsZero() && at.Sub(r.StartedAt) < a.timeout {
			active++
			continue
		}
		if _, ok := cache.targets[key]; fresh && !ok {
			obsolete = append(obsolete, r.RequestID)
		}
	}
	if len(obsolete) > 0 {
		if _, err = tx.Exec(ctx, "DELETE FROM automatic_checks WHERE writer_generation=$1 AND provider=$2 AND request_id=ANY($3)", s.writerGeneration, s.publicSource.id, obsolete); err != nil {
			return nil, 0, err
		}
	}
	if active >= s.automaticConcurrency() {
		return nil, time.Second, nil
	}
	t, wait := cache.selectNext(a, at, reports)
	if t.Address == "" {
		return nil, wait, tx.Commit(ctx)
	}
	ip, ok := publicEndpoint(t.Method, t.Address, t.Port)
	if !ok || ip.String() != t.Address {
		return nil, 0, catalogInvalid(automaticDomain)
	}
	if !fresh {
		valid, e := s.automaticTargetCurrent(ctx, tx, at, t)
		if e != nil {
			return nil, 0, e
		}
		if !valid {
			cache.refreshed = time.Time{}
			return nil, time.Second, nil
		}
	}
	if err = s.lockAutomaticSource(ctx, tx, t); err != nil {
		return nil, 0, err
	}
	if err = requireReplicatedCommit(ctx, tx); err != nil {
		return nil, 0, err
	}
	r := &ExternalReport{Address: t.Address, Method: t.Method, Port: t.Port, Provider: s.publicSource.id, RequestID: diagnostic.NewRequestID()}
	err = tx.QueryRow(ctx, `INSERT INTO automatic_checks(writer_generation,provider,method,address,port,request_id,started_at)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()) ON CONFLICT(writer_generation,provider,method,address,port)
 DO UPDATE SET
 last_request_id=CASE WHEN automatic_checks.completed_at IS NULL THEN automatic_checks.last_request_id ELSE automatic_checks.request_id END,
 last_started_at=CASE WHEN automatic_checks.completed_at IS NULL THEN automatic_checks.last_started_at ELSE automatic_checks.started_at END,
 last_completed_at=coalesce(automatic_checks.completed_at,automatic_checks.last_completed_at),
 last_measurement=coalesce(automatic_checks.measurement,automatic_checks.last_measurement),
 request_id=excluded.request_id,started_at=excluded.started_at,completed_at=NULL,measurement=NULL RETURNING started_at`,
		s.writerGeneration, r.Provider, r.Method, r.Address, r.Port, r.RequestID).Scan(&r.StartedAt)
	if err != nil {
		return nil, 0, err
	}
	wait = max(time.Microsecond, a.interval()/time.Duration(len(cache.targets)))
	_, err = tx.Exec(ctx, `UPDATE automatic_policy SET next_slot=$3 WHERE writer_generation=$1 AND provider=$2`, s.writerGeneration, r.Provider, r.StartedAt.Add(wait))
	if err != nil {
		return nil, 0, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, 0, err
	}
	return r, wait, nil
}

func automaticBackoff(failures int, spacing, timeout, ceiling time.Duration) time.Duration {
	// Delay the whole provider on API failures. Negative measurements from
	// valid observers are endpoint evidence, not an API outage.
	delay := max(spacing, timeout)
	for range failures {
		delay += min(delay, time.Duration(math.MaxInt64)-delay)
	}
	return max(spacing, min(delay, ceiling))
}

func (s *Store) completeAutomatic(ctx context.Context, r *ExternalReport, result evidence.ExternalMeasurement) error {
	if r.Provider != s.publicSource.id {
		return catalogConflict(automaticDomain)
	}
	return s.catalogWrite(ctx, automaticDomain, s.publicSource.id, s.writerGeneration, func(tx pgx.Tx) error {
		var done time.Time
		err := tx.QueryRow(ctx, `UPDATE automatic_checks SET measurement=$7,completed_at=clock_timestamp(),
 last_request_id=NULL,last_started_at=NULL,last_completed_at=NULL,last_measurement=NULL
 WHERE writer_generation=$1 AND provider=$2 AND method=$3 AND address=$4 AND port=$5 AND request_id=$6 AND completed_at IS NULL
 RETURNING completed_at`, s.writerGeneration, r.Provider, r.Method, r.Address, r.Port, r.RequestID, result).Scan(&done)
		if err != nil {
			return err
		}
		a, err := s.automaticState(ctx, tx)
		if err != nil {
			return err
		}
		// A late success must not lift a cooldown imposed by a concurrent call.
		if a.retry.After(done) {
			return nil
		}
		var retry *time.Time
		failures := 0
		switch result.State {
		case "rate_limited", "unavailable", "timeout":
			failures = min(a.failures+1, 63)
			next := done.Add(automaticBackoff(failures, a.slot.Sub(r.StartedAt), a.timeout, s.automaticMaxBackoff()))
			retry = &next
		default:
			if a.failures == 0 {
				return nil
			}
		}
		_, err = tx.Exec(ctx, "UPDATE automatic_policy SET failures=$3,retry_at=$4 WHERE writer_generation=$1 AND provider=$2", s.writerGeneration, r.Provider, failures, retry)
		return err
	})
}

func (s *Store) measureAutomatic(ctx context.Context, r *ExternalReport) error {
	source := s.publicSource
	if r.Provider != source.id {
		return catalogConflict(automaticDomain)
	}
	call, cancel := context.WithTimeout(ctx, s.externalTimeout())
	result := source.observer.Measure(call, r.Method, netip.MustParseAddr(r.Address), r.Port)
	cancel()
	save, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer stop()
	return s.completeAutomatic(save, r, result)
}

func (s *Store) RunAutomaticChecks(ctx context.Context) {
	const poll = 5 * time.Second
	var active atomic.Int64
	var workers sync.WaitGroup
	defer workers.Wait()
	var wait time.Duration
	var cache automaticInventory
	for ctx.Err() == nil {
		if !backupScheduleWait(ctx, wait) {
			return
		}
		if active.Load() >= int64(s.automaticConcurrency()) {
			wait = time.Second
			continue
		}
		tick, cancel := context.WithTimeout(ctx, s.externalTimeout())
		r, delay, err := s.reserveAutomatic(tick, &cache)
		cancel()
		wait = poll
		if err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "automatic public check unavailable", diagnostic.Describe(err).Attrs()...)
		} else if delay > 0 {
			wait = min(delay, poll)
		}
		if err != nil || r == nil {
			continue
		}
		workers.Add(1)
		active.Add(1)
		go func() {
			defer workers.Done()
			defer active.Add(-1)
			if err := s.measureAutomatic(ctx, r); err != nil {
				slog.WarnContext(ctx, "automatic public check receipt unavailable", diagnostic.Describe(err).Attrs()...)
			}
		}()
	}
}

// Reserve against the same source revision that was read. Under repeatable
// read, a concurrent revocation or service edit that won the race aborts
// this transaction. Release the row before contacting the provider.
func (s *Store) lockAutomaticSource(ctx context.Context, tx pgx.Tx, t AutomaticTarget) error {
	if t.Node != "" {
		return s.lockActiveNodeFor(ctx, tx, t.Node, "FOR KEY SHARE")
	}
	var revision int64
	return tx.QueryRow(ctx, "SELECT revision FROM services WHERE id=$1 FOR SHARE", t.Service).Scan(&revision)
}
