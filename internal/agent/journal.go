package agent

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

type held struct {
	mu   sync.RWMutex
	refs int
}
type Journal struct {
	db            *sql.DB
	lock          *os.File
	node, epoch   string
	adapters      engine.Registry
	locksMu       sync.Mutex
	locks         map[string]*held
	counterSeries sync.Map // sampled managed STL resource -> *linkCounterLineage
}
type resourceState struct {
	Fence          int64
	Local, Managed bool
	Spec           []byte
	Pending        sql.NullString
}
type Evidence struct {
	Source  string
	Command protocol.Command
	Receipt protocol.Receipt
	raw     []byte
}

func Open(ctx context.Context, path, node, epoch string, adapters engine.Registry) (*Journal, error) {
	if !filepath.IsAbs(path) || !protocol.ValidID(node) || !protocol.ValidID(epoch) {
		return nil, errors.New("absolute journal path, node and epoch required")
	}
	// The journal and lock are in a private daemon-owned directory; no
	// untrusted process can replace the DB or lock during acquisition.
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	if !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("journal directory is not private and owned")
	}
	for _, p := range []string{path, path + ".lock", path + "-wal", path + "-shm"} {
		if st, e := os.Lstat(p); e == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return nil, errors.New("foreign journal path")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	fd, e := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		return nil, fmt.Errorf("node executor already active: %w", e)
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		lock.Close()
		return nil, e
	}
	db.SetMaxOpenConns(1)
	j := &Journal{db: db, lock: lock, node: node, epoch: epoch, adapters: adapters, locks: map[string]*held{}}
	if e = j.init(ctx); e != nil {
		j.Close()
		return nil, e
	}
	return j, nil
}
func (j *Journal) Close() { j.db.Close(); j.lock.Close() }
func (j *Journal) init(ctx context.Context) error {
	tx, e := j.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var version int
	if e = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil {
		return e
	}
	if version != 0 && version != 1 && version != 2 {
		return errors.New("unsupported journal schema; explicit migration required")
	}
	if version == 0 {
		var count int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").Scan(&count); e != nil {
			return e
		}
		if count != 0 {
			return errors.New("unowned existing database schema")
		}
	}
	if _, e = tx.ExecContext(ctx, schema); e != nil {
		return e
	}
	// Version 1 used one flat identifier namespace. Migrate the existing
	// keys and pending references together without touching wire IDs, receipt
	// bytes, outbox order, claims, fingerprints or ownership.
	if version == 1 {
		var missing int
		if e = tx.QueryRowContext(ctx, "SELECT count(*) FROM resources r LEFT JOIN operations o ON o.id=r.pending WHERE r.pending IS NOT NULL AND o.id IS NULL").Scan(&missing); e != nil {
			return e
		}
		if missing != 0 {
			return errors.New("inconsistent pending operation during journal migration")
		}
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET pending=(SELECT source||':'||id FROM operations WHERE id=resources.pending) WHERE pending IS NOT NULL"); e != nil {
			return e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE operations SET id=source||':'||id"); e != nil {
			return e
		}
	}
	if _, e = tx.ExecContext(ctx, "PRAGMA user_version=2"); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO identity(singleton,node,epoch) VALUES(1,?,?) ON CONFLICT DO NOTHING", j.node, j.epoch); e != nil {
		return e
	}
	var node, epoch string
	if e = tx.QueryRowContext(ctx, "SELECT node,epoch FROM identity WHERE singleton=1").Scan(&node, &epoch); e != nil {
		return e
	}
	if node != j.node || epoch != j.epoch {
		return errors.New("node journal identity mismatch; explicit recovery required")
	}
	rows, e := tx.QueryContext(ctx, "SELECT source,command FROM operations WHERE state='pending'")
	if e != nil {
		return e
	}
	type pendingOperation struct {
		source  string
		command protocol.Command
	}
	var pending []pendingOperation
	for rows.Next() {
		var b []byte
		var c protocol.Command
		var source string
		if e = rows.Scan(&source, &b); e != nil {
			rows.Close()
			return e
		}
		if e = json.Unmarshal(b, &c); e != nil {
			rows.Close()
			return e
		}
		pending = append(pending, pendingOperation{source, c})
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	for _, op := range pending {
		c := op.command
		state, e := readState(ctx, tx, c.Resource.Key())
		if e != nil {
			return e
		}
		if state.Pending.String != operationKey(op.source, c.ID) {
			return errors.New("inconsistent pending resource journal")
		}
		r := receipt(c, state, "uncertain", "executor interrupted before terminal receipt; inspect/reconcile, do not replay")
		if e = updateReceipt(ctx, tx, op.source, r); e != nil {
			return e
		}
	}
	return tx.Commit()
}
func (j *Journal) retainResourceLock(key string) *held {
	j.locksMu.Lock()
	defer j.locksMu.Unlock()
	h := j.locks[key]
	if h == nil {
		h = &held{}
		j.locks[key] = h
	}
	h.refs++
	return h
}

func (j *Journal) releaseResourceLock(key string, h *held) {
	j.locksMu.Lock()
	defer j.locksMu.Unlock()
	h.refs--
	if h.refs == 0 {
		delete(j.locks, key)
	}
}

func (j *Journal) lockResource(key string, exclusive bool) func() {
	h := j.retainResourceLock(key)
	if exclusive {
		h.mu.Lock()
	} else {
		h.mu.RLock()
	}
	return func() {
		if exclusive {
			h.mu.Unlock()
		} else {
			h.mu.RUnlock()
		}
		j.releaseResourceLock(key, h)
	}
}

// Optional telemetry never queues behind an admitted resource mutation.
func (j *Journal) tryReadResource(key string) (func(), bool) {
	h := j.retainResourceLock(key)
	if !h.mu.TryRLock() {
		j.releaseResourceLock(key, h)
		return nil, false
	}
	return func() {
		h.mu.RUnlock()
		j.releaseResourceLock(key, h)
	}, true
}

// Acquire resource and shared network dependencies in a single deterministic
// order. Readers of a common link/address can run concurrently; removal or
// allocation of the dependency itself needs its exclusive lock.
func operationLockRequests(v protocol.Resource) map[string]bool {
	requests := map[string]bool{v.Key(): true}
	if v.Route != nil {
		requests["stl:"+v.Route.LinkID] = false
		// Coordinate destination use with logical address allocation.
		requests[engine.LocalAddressClaim(v.Route.Destination)] = false
	}
	for _, ip := range localAddressUses(v) {
		requests[engine.LocalAddressClaim(ip)] = false
	}
	if ip := allocatedAddress(v); ip != "" {
		requests[engine.LocalAddressClaim(ip)] = true
	}
	return requests
}

func orderedResourceKeys(requests map[string]bool) []string {
	keys := make([]string, 0, len(requests))
	for key := range requests {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func unlockResources(unlocks []func()) {
	for i := len(unlocks) - 1; i >= 0; i-- {
		unlocks[i]()
	}
}

func (j *Journal) lockOperation(v protocol.Resource) func() {
	requests := operationLockRequests(v)
	keys := orderedResourceKeys(requests)
	unlocks := make([]func(), 0, len(keys))
	for _, key := range keys {
		unlocks = append(unlocks, j.lockResource(key, requests[key]))
	}
	return func() { unlockResources(unlocks) }
}

// Take the same dependency set as an operation, all shared and nonblocking.
// Release partial acquisitions immediately; observation never owns effects.
func (j *Journal) tryReadOperation(v protocol.Resource) (func(), bool) {
	keys := orderedResourceKeys(operationLockRequests(v))
	unlocks := make([]func(), 0, len(keys))
	for _, key := range keys {
		unlock, ok := j.tryReadResource(key)
		if !ok {
			unlockResources(unlocks)
			return nil, false
		}
		unlocks = append(unlocks, unlock)
	}
	return func() { unlockResources(unlocks) }, true
}

func readState(ctx context.Context, tx *sql.Tx, key string) (resourceState, error) {
	var s resourceState
	e := tx.QueryRowContext(ctx, "SELECT fence,local_authority,managed,spec,pending FROM resources WHERE key=?", key).Scan(&s.Fence, &s.Local, &s.Managed, &s.Spec, &s.Pending)
	return s, e
}
func receipt(c protocol.Command, s resourceState, state, detail string) protocol.Receipt {
	r := protocol.NewReceipt(c, state, detail)
	r.CurrentFence = s.Fence
	r.LocalAuthority = s.Local
	return r
}

// The Controller job namespace and node-local evidence namespace are
// independent. A valid wire ID contains no colon; the persisted key cannot
// collide across sources. Never derive source from an untrusted command.
func operationKey(source, id string) string { return source + ":" + id }

func insertOperation(ctx context.Context, tx *sql.Tx, c protocol.Command, source, state string) error {
	b, e := json.Marshal(c)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, "INSERT INTO operations(id,source,fingerprint,command,state) VALUES(?,?,?,?,?)", operationKey(source, c.ID), source, c.Fingerprint(), b, state)
	return e
}
func updateReceipt(ctx context.Context, tx *sql.Tx, source string, r protocol.Receipt) error {
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	tag, e := tx.ExecContext(ctx, "UPDATE operations SET state=?,receipt=?,sent=0 WHERE id=?", r.State, b, operationKey(source, r.ID))
	if e != nil {
		return e
	}
	n, e := tag.RowsAffected()
	if e != nil {
		return e
	}
	if n != 1 {
		return errors.New("operation missing")
	}
	return nil
}
func terminal(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, state, detail string) (protocol.Receipt, error) {
	return commitTerminal(ctx, tx, c, source, receipt(c, s, state, detail))
}

func commitTerminal(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, r protocol.Receipt) (protocol.Receipt, error) {
	if e := insertOperation(ctx, tx, c, source, r.State); e != nil {
		return r, e
	}
	if e := updateReceipt(ctx, tx, source, r); e != nil {
		return r, e
	}
	return r, tx.Commit()
}
func sameSpec(raw []byte, v protocol.Resource) bool {
	var old protocol.Resource
	if json.Unmarshal(raw, &old) != nil {
		return false
	}
	a, _ := json.Marshal(old)
	b, _ := json.Marshal(v)
	return string(a) == string(b)
}
func (j *Journal) Execute(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	return j.execute(ctx, c, source, authorize, false)
}

// Boot restoration is an internal, explicitly enabled local policy. It can
// repair the exact verified managed network specification at its current
// fence without taking over central authority. No API caller can set it.
func (j *Journal) execute(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error, bootRestore bool) (protocol.Receipt, error) {
	var empty protocol.Receipt
	if c.Node != j.node || c.Epoch != j.epoch || c.Validate() != nil || (source != "local" && source != "remote") {
		return empty, errors.New("invalid or foreign command envelope")
	}
	a, adapterErr := j.adapters.For(c.Resource)
	unlock := j.lockOperation(c.Resource)
	defer unlock()
	if authorize != nil {
		if e := authorize(c); e != nil {
			return empty, e
		}
	}
	tx, e := j.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	var fp, origin string
	var old []byte
	e = tx.QueryRowContext(ctx, "SELECT fingerprint,source,receipt FROM operations WHERE id=?", operationKey(source, c.ID)).Scan(&fp, &origin, &old)
	if e == nil {
		if fp != c.Fingerprint() || origin != source {
			return empty, errors.New("operation ID reused with different fingerprint or authority")
		}
		if len(old) == 0 {
			return empty, errors.New("operation pending; explicit reconcile required")
		}
		var r protocol.Receipt
		if e = json.Unmarshal(old, &r); e != nil {
			return empty, e
		}
		return r, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO resources(key) VALUES(?) ON CONFLICT DO NOTHING", c.Resource.Key()); e != nil {
		return empty, e
	}
	s, e := readState(ctx, tx, c.Resource.Key())
	if e != nil {
		return empty, e
	}
	reject := func(detail string) (protocol.Receipt, error) {
		return terminal(ctx, tx, c, source, s, "rejected", detail)
	}
	if c.Fence != s.Fence {
		return reject("stale resource fence")
	}
	if adapterErr != nil {
		return reject(adapterErr.Error())
	}
	if source == "remote" && (c.Action == "takeover" || c.Action == "release" || (s.Local && c.Action != "inspect")) {
		return reject("resource under local authority or local-only operation")
	}
	if s.Pending.Valid && c.Action != "inspect" && c.Action != "reconcile" {
		return reject("unresolved prior effect; reconcile before mutation")
	}
	if bootRestore {
		if source != "local" || c.Actor != bootRecoveryActor || c.Action != "ensure" ||
			!recoverableNetworkResource(c.Resource) || !s.Managed || !sameSpec(s.Spec, c.Resource) {
			return reject("boot restoration requires the exact verified owned network resource")
		}
	} else if source == "local" && !s.Local && c.Action != "takeover" && c.Action != "inspect" && c.Action != "reconcile" {
		return reject("explicit local takeover required before mutation")
	}
	if c.Action == "takeover" {
		if s.Local {
			return reject("already under local authority")
		}
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET fence=fence+1,local_authority=1 WHERE key=?", c.Resource.Key()); e != nil {
			return empty, e
		}
		s.Fence++
		s.Local = true
		return terminal(ctx, tx, c, source, s, "verified", "local authority admitted; prior remote fence invalid")
	}
	if c.Action == "reconcile" {
		if !s.Pending.Valid {
			return reject("no unresolved effect")
		}
		return j.reconcile(ctx, tx, c, source, s, a, authorize)
	}
	if (c.Action == "ensure" || c.Action == "adopt" || c.Action == "remove") && s.Managed && !sameSpec(s.Spec, c.Resource) {
		return reject("resource spec differs from owned revision; explicit replan required")
	}
	if c.Action == "remove" && !s.Managed {
		return reject("resource is not NODRIX-owned; explicit adopt required")
	}
	if c.Resource.Route != nil && (c.Action == "ensure" || c.Action == "adopt") {
		pending, err := pendingLinkDependency(ctx, tx, c.Resource.Route.LinkID)
		if err != nil {
			return empty, err
		}
		if pending {
			return reject("STL dependency has unresolved effect; reconcile it before route admission")
		}
	}
	if c.Resource.Engine == "stl" && c.Action == "remove" {
		var dependent string
		e = tx.QueryRowContext(ctx, `SELECT r.key FROM resources r
			LEFT JOIN operations o ON o.id=r.pending
			WHERE r.key LIKE 'route:%' AND (
				(r.managed=1 AND json_extract(CAST(r.spec AS TEXT),'$.route.link_id')=?) OR
				(r.pending IS NOT NULL AND json_extract(CAST(o.command AS TEXT),'$.resource.route.link_id')=?)
			) LIMIT 1`, c.Resource.Instance, c.Resource.Instance).Scan(&dependent)
		if e == nil {
			return reject("dependent managed or unresolved route: " + dependent)
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return empty, e
		}
	}
	if c.Action == "ensure" || c.Action == "adopt" || c.Action == "remove" {
		conflict, err := checkAddressDependencies(ctx, tx, c)
		if err != nil {
			return empty, err
		}
		if conflict != "" {
			return reject(conflict)
		}
	}
	if c.Action == "release" && len(s.Spec) > 0 && !sameSpec(s.Spec, c.Resource) {
		return reject("release must inspect owned revision")
	}
	// Commit a resource row but do not hold an SQL transaction during OS IO.
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	o, observeErr := a.Inspect(ctx, c.Resource)
	j.noteLinkReadback(c.Resource, s, o, observeErr)
	tx, e = j.db.BeginTx(ctx, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	s, e = readState(ctx, tx, c.Resource.Key())
	if e != nil {
		return empty, e
	}
	if authorize != nil {
		if e := authorize(c); e != nil {
			return reject("local grant no longer permits operation")
		}
	}
	if observeErr != nil {
		return reject("local observation unavailable: " + observeErr.Error())
	}
	if c.Action == "inspect" {
		if !o.Exact {
			return reject("present but desired identity/state does not match: " + o.Detail)
		}
		r := receipt(c, s, "verified", o.Detail)
		r.Observed = observed(o)
		return commitTerminal(ctx, tx, c, source, r)
	}
	if c.Action == "release" {
		if s.Managed && (!o.Present || !o.Exact) {
			return reject("owned effect not verified; reconcile before release")
		}
		if !s.Managed && (o.Present || !o.Exact) {
			return reject("unowned present effect; explicit adopt before release")
		}
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET fence=fence+1,local_authority=0 WHERE key=?", c.Resource.Key()); e != nil {
			return empty, e
		}
		s.Fence++
		s.Local = false
		r := receipt(c, s, "verified", "returned central authority after local readback")
		r.Observed = observed(o)
		return commitTerminal(ctx, tx, c, source, r)
	}
	if !o.Exact && !(o.Present && o.Owned && s.Managed && (c.Action == "ensure" || c.Action == "remove")) {
		return reject("resource identity or absence not independently verified; reconcile before mutation")
	}
	if c.Action == "adopt" && (!o.Present || !o.Exact) {
		return reject("adoption requires exact independently observed effect")
	}
	if c.Action == "ensure" && o.Present && !s.Managed {
		return reject("present resource is unowned by NODRIX; explicitly adopt before mutation")
	}
	// Reserve additional engine-specific resources before admitting any host
	// effect. Claims survive uncertain results and are freed only on verified
	// absence. STL independently validates native kernel claims.
	if c.Action != "remove" {
		claims := a.Claims(c.Resource)
		for _, claim := range claims {
			conflict, err := overlappingBindClaim(ctx, tx, claim, c.Resource.Key())
			if err != nil {
				return empty, err
			}
			if conflict != "" {
				return reject("conflicting local bind claim: " + conflict)
			}
			var owner string
			e = tx.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", claim).Scan(&owner)
			if e == nil && owner != c.Resource.Key() {
				return reject("conflicting local resource claim: " + claim)
			}
			if e != nil && !errors.Is(e, sql.ErrNoRows) {
				return empty, e
			}
			if bootRestore && errors.Is(e, sql.ErrNoRows) {
				return reject("owned network claim missing; explicit reconciliation required: " + claim)
			}
		}
		for _, claim := range claims {
			if _, e = tx.ExecContext(ctx, "INSERT INTO claims(key,resource) VALUES(?,?) ON CONFLICT DO NOTHING", claim, c.Resource.Key()); e != nil {
				return empty, e
			}
		}
	}
	if e = insertOperation(ctx, tx, c, source, "pending"); e != nil {
		return empty, e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE resources SET pending=? WHERE key=?", operationKey(source, c.ID), c.Resource.Key()); e != nil {
		return empty, e
	}
	if e = tx.Commit(); e != nil {
		return empty, e
	}
	// No SQL lock is held across engine IO. If the daemon dies here the
	// journal retains the operation, claims and fence for explicit readback.
	// Retire advisory counter lineage while holding the existing operation
	// writer lock, before a possible native mutation or ownership transition.
	// An exact already-owned ensure does not execute a native effect.
	if c.Resource.Engine == "stl" && (c.Action == "remove" || c.Action == "adopt" ||
		c.Action == "ensure" && (!o.Present || !o.Exact)) {
		j.counterSeries.Delete(c.Resource.Key())
	}
	switch c.Action {
	case "ensure":
		// Exact already-owned state needs no second external effect. This
		// also prevents a route add from being interpreted as an adoption.
		if !o.Present || !o.Exact {
			e = a.Ensure(ctx, c.Resource)
		}
	case "remove":
		if o.Present {
			e = a.Remove(ctx, c.Resource)
		}
	case "adopt": // no mutation
	}
	var post engine.Observation
	var readErr error
	if e == nil {
		post, readErr = a.Inspect(ctx, c.Resource)
		j.noteLinkReadback(c.Resource, s, post, readErr)
	}
	result, detail := "verified", "local effect verified: "+post.Detail
	if engine.IsNoEffect(e) {
		result, detail = "rejected", "no native mutation attempted: "+e.Error()
	} else if e != nil {
		result, detail = "uncertain", "engine effect did not complete: "+e.Error()
	} else if readErr != nil {
		result, detail = "uncertain", "readback unavailable: "+readErr.Error()
	} else if !post.Exact || (c.Action == "remove" && post.Present) || (c.Action != "remove" && !post.Present) {
		result, detail = "uncertain", "actual state not confirmed: "+post.Detail
	}
	// If an HTTP client disconnects/cancels, still persist outcome using
	// the daemon-owned database. A hard crash is reconciled during startup.
	done := context.WithoutCancel(ctx)
	tx, e = j.db.BeginTx(done, nil)
	if e != nil {
		return empty, e
	}
	defer tx.Rollback()
	r := receipt(c, s, result, detail)
	if result == "verified" {
		r.Observed = observed(post)
		if e = finishResource(done, tx, c, true); e != nil {
			return empty, e
		}
	}
	if result == "rejected" {
		// The adapter explicitly proves no mutation was attempted. Keep
		// existing managed claims, release only the reservation for a
		// new unowned resource, and permit a fresh authorized attempt.
		if e = finishResource(done, tx, c, false); e != nil {
			return empty, e
		}
		if !s.Managed {
			if _, e = tx.ExecContext(done, "DELETE FROM claims WHERE resource=?", c.Resource.Key()); e != nil {
				return empty, e
			}
		}
	}
	if e = updateReceipt(done, tx, source, r); e != nil {
		return empty, e
	}
	return r, tx.Commit()
}
func finishResource(ctx context.Context, tx *sql.Tx, c protocol.Command, verified bool) error {
	key := c.Resource.Key()
	if verified {
		raw, e := json.Marshal(c.Resource)
		if e != nil {
			return e
		}
		managed := c.Action != "remove"
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET managed=?,spec=?,pending=NULL WHERE key=?", managed, raw, key); e != nil {
			return e
		}
		if !managed {
			_, e = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", key)
			return e
		}
		return nil
	}
	_, e := tx.ExecContext(ctx, "UPDATE resources SET pending=NULL WHERE key=?", key)
	return e
}
func observed(o engine.Observation) string {
	if !o.Exact {
		return ""
	}
	if o.Present {
		return "present"
	}
	return "absent"
}
func (j *Journal) reconcile(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error) (protocol.Receipt, error) {
	var old protocol.Command
	var oldSource string
	var b []byte
	if e := tx.QueryRowContext(ctx, "SELECT source,command FROM operations WHERE id=?", s.Pending.String).Scan(&oldSource, &b); e != nil {
		return protocol.Receipt{}, e
	}
	if e := json.Unmarshal(b, &old); e != nil {
		return protocol.Receipt{}, e
	}
	if old.Resource.Key() != c.Resource.Key() || !sameSpec(mustJSON(old.Resource), c.Resource) {
		return terminal(ctx, tx, c, source, s, "rejected", "reconcile must reference exact pending desired effect")
	}
	if e := tx.Commit(); e != nil {
		return protocol.Receipt{}, e
	}
	// Reconciliation crosses an unresolved effect boundary, even if
	// the resource is exact again. No sample may bridge that interval.
	if old.Resource.Engine == "stl" {
		j.counterSeries.Delete(old.Resource.Key())
	}
	o, e := a.Inspect(ctx, old.Resource)
	tx, e2 := j.db.BeginTx(ctx, nil)
	if e2 != nil {
		return protocol.Receipt{}, e2
	}
	defer tx.Rollback()
	if authorize != nil && authorize(c) != nil {
		return terminal(ctx, tx, c, source, s, "rejected", "local grant no longer permits reconciliation")
	}
	if e != nil || (!o.Exact && !(o.Present && o.Owned)) {
		return terminal(ctx, tx, c, source, s, "rejected", "pending effect still unknown or drifted; claims retained")
	}
	// Native route/address metadata has no NODRIX-specific creation receipt. An
	// exact native effect after an interrupted first add could be a concurrent
	// identical native writer. Preserve the effect, but do not infer
	// ownership from its attributes. Explicit adoption resolves this.
	if (old.Resource.Engine == "route" || old.Resource.Engine == "address") && old.Action == "ensure" && !s.Managed && o.Present {
		if e = finishResource(ctx, tx, old, false); e != nil {
			return protocol.Receipt{}, e
		}
		if _, e = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", old.Resource.Key()); e != nil {
			return protocol.Receipt{}, e
		}
		prior := receipt(old, s, "rejected", "native resource exists but first creation ownership unproven; explicitly adopt after exact readback")
		prior.Observed = observed(o)
		if e = updateReceipt(ctx, tx, oldSource, prior); e != nil {
			return protocol.Receipt{}, e
		}
		r := receipt(c, s, "verified", "ambiguous native creation resolved without claiming or removing the resource")
		r.Observed = observed(o)
		return commitTerminal(ctx, tx, c, source, r)
	}
	if o.Present && o.Owned && !o.Exact {
		// The adapter proves the partial artifacts are ours, not that the
		// desired service effect succeeded. Keep their claims and permit
		// an explicit repair/removal rather than deadlocking the resource.
		raw, e := json.Marshal(old.Resource)
		if e != nil {
			return protocol.Receipt{}, e
		}
		if _, e = tx.ExecContext(ctx, "UPDATE resources SET managed=1,spec=?,pending=NULL WHERE key=?", raw, old.Resource.Key()); e != nil {
			return protocol.Receipt{}, e
		}
		prior := receipt(old, s, "rejected", "owned partial effect reconciled; explicit ensure or remove required")
		if e = updateReceipt(ctx, tx, oldSource, prior); e != nil {
			return protocol.Receipt{}, e
		}
		return terminal(ctx, tx, c, source, s, "verified", "owned partial state established; prior operation did not succeed")
	}
	success := (o.Present && old.Action != "remove") || (!o.Present && old.Action == "remove")
	result := "verified"
	detail := "explicit readback reconciled previously uncertain local effect"
	if success {
		if e = finishResource(ctx, tx, old, true); e != nil {
			return protocol.Receipt{}, e
		}
	} else {
		// Exact opposite state is not a successful original effect. Retain
		// pre-existing ownership; free new claims only when the adapter
		// proves the resource (including its owned artifacts) absent.
		result = "rejected"
		detail = "explicit readback proves original desired effect not present"
		if e = finishResource(ctx, tx, old, false); e != nil {
			return protocol.Receipt{}, e
		}
		if !s.Managed && !o.Present {
			if _, e = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", old.Resource.Key()); e != nil {
				return protocol.Receipt{}, e
			}
		}
	}
	original := receipt(old, s, result, detail)
	original.Observed = observed(o)
	if e = updateReceipt(ctx, tx, oldSource, original); e != nil {
		return protocol.Receipt{}, e
	}
	r := receipt(c, s, "verified", "pending outcome reconciled by exact readback: "+result)
	r.Observed = observed(o)
	return commitTerminal(ctx, tx, c, source, r)
}
func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
func (j *Journal) Outbox(ctx context.Context) ([]Evidence, error) {
	rows, e := j.db.QueryContext(ctx, "SELECT source,command,receipt FROM operations WHERE sent=0 AND receipt IS NOT NULL ORDER BY seq")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Evidence{}
	for rows.Next() {
		var v Evidence
		var c []byte
		if e = rows.Scan(&v.Source, &c, &v.raw); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(c, &v.Command); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(v.raw, &v.Receipt); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
func (j *Journal) MarkSent(ctx context.Context, v Evidence) error {
	_, e := j.db.ExecContext(ctx, "UPDATE operations SET sent=1 WHERE id=? AND receipt=?", operationKey(v.Source, v.Command.ID), v.raw)
	return e
}
func (j *Journal) Status(ctx context.Context, key string) (map[string]any, error) {
	tx, e := j.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback()
	s, e := readState(ctx, tx, key)
	if e != nil {
		return nil, e
	}
	out := map[string]any{"fence": s.Fence, "local_authority": s.Local, "managed": s.Managed, "pending": ""}
	// Authorized operators can reconstruct the exact managed or pending
	// specification after an outage without guessing it from kernel names.
	// Resource payloads contain credential references, not credential values.
	if len(s.Spec) > 0 {
		var spec protocol.Resource
		if e = json.Unmarshal(s.Spec, &spec); e != nil {
			return nil, e
		}
		out["spec"] = spec
	}
	if s.Pending.Valid {
		var raw []byte
		var source string
		if e = tx.QueryRowContext(ctx, "SELECT source,command FROM operations WHERE id=?", s.Pending.String).Scan(&source, &raw); e != nil {
			return nil, e
		}
		var command protocol.Command
		if e = json.Unmarshal(raw, &command); e != nil {
			return nil, e
		}
		out["pending"] = command.ID
		out["pending_source"] = source
		out["pending_command"] = command
	}
	return out, tx.Commit()
}
