package agent

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

//go:embed schema.sql
var schema string

//go:embed probe_schema.sql
var probeSchema string

//go:embed update_schema.sql
var updateSchema string

//go:embed update_resolution_schema.sql
var updateResolutionSchema string

//go:embed native_migration_schema.sql
var nativeMigrationSchema string

type held struct {
	mu   sync.RWMutex
	refs int
}
type Journal struct {
	path             string
	handoffMu        sync.Mutex
	db               *sql.DB
	lock             *os.File
	node, epoch      string
	writerGeneration string
	adapters         atomic.Pointer[engine.Registry]
	provisionMu      sync.Mutex
	provisionEngine  EngineProvisioner
	handoffPreview   HandoffPreviewer
	preparedModes    sync.Map
	locksMu          sync.Mutex
	locks            map[string]*held
	counterSeries    sync.Map // sampled managed STL resource -> *linkCounterLineage
	probeControl     atomic.Pointer[probeControlConfig]
	probeChange      atomic.Uint64
	sourceAnchor     atomic.Pointer[protocol.SourceAnchor] // last authenticated poll, sampled before acquisition
}
type resourceState struct {
	Fence          int64
	Local, Managed bool
	Spec           []byte
	Pending        sql.NullString
	Lifecycle      string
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
	db, lock, e := openOwnedSQLite(path, "journal")
	if e != nil {
		return nil, e
	}
	j := &Journal{path: path, db: db, lock: lock, node: node, epoch: epoch, locks: map[string]*held{}}
	j.publishAdapters(adapters)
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
	if version != 0 && !journalSchemaSupported(version) {
		return unsupportedSQLiteSchema("journal.schema", version)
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
	if _, e = nativeMigrationNamespace(ctx, tx, version); e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, schema+probeSchema+updateSchema+updateResolutionSchema+nativeMigrationSchema); e != nil {
		return e
	}
	if version == 1 {
		if e = migrateJournalKeys(ctx, tx); e != nil {
			return e
		}
	}
	if version == 0 || version == 1 {
		if _, e = tx.ExecContext(ctx, "PRAGMA user_version=2"); e != nil {
			return e
		}
	}

	if _, e = tx.ExecContext(ctx, "INSERT INTO identity(singleton,node,epoch) VALUES(1,?,?) ON CONFLICT DO NOTHING", j.node, j.epoch); e != nil {
		return e
	}
	if e = validateJournalIdentity(ctx, tx, j.node, j.epoch); e != nil {
		return e
	}
	binding, e := readWriterBinding(ctx, tx, version)
	if e != nil {
		return e
	}
	j.writerGeneration = binding.Generation
	if e = validateNativeMigrationState(ctx, tx, version); e != nil {
		return e
	}
	if e = validateVersionedCommandStorage(ctx, tx, version); e != nil {
		return e
	}
	pending, e := readUnresolvedOperations(ctx, tx, false)
	if e != nil {
		return e
	}
	for _, op := range pending {
		c := op.command
		if c.IsPathWorkload() {
			if c.Validate() != nil || op.source != "remote" || c.Node != j.node || c.Epoch != j.epoch {
				return errors.New("inconsistent interrupted workload admission")
			}
			r := protocol.NewReceipt(c, "uncertain", "workload interrupted; native cleanup or result not independently verified; use a new explicit run")
			if e = updateReceipt(ctx, tx, op.source, r); e != nil {
				return e
			}
			continue
		}
		if c.SnapshotRecovery() != nil {
			if e = validateCertificateRecoveryAttempt(ctx, tx, c); e != nil {
				return e
			}
			state, e := readState(ctx, tx, c.Resource.Key())
			if e != nil {
				return e
			}
			r := receipt(c, state, "uncertain", "certificate recovery attempt interrupted; reconcile the original pending effect")
			if e = updateReceipt(ctx, tx, op.source, r); e != nil {
				return e
			}
			continue
		}
		if c.Action == "measure" {
			// An interrupted read-only attempt must not be replayed or
			// create a pending native mutation/reconcile requirement.
			state, e := readState(ctx, tx, c.Resource.Key())
			if e != nil {
				return e
			}
			r := receipt(c, state, "uncertain", "measurement interrupted before verified result; submit a new explicit attempt")
			r.ProbeRevision = c.PreviousProbeRevision
			if e = updateReceipt(ctx, tx, op.source, r); e != nil {
				return e
			}
			continue
		}
		state, e := unresolvedResourceState(ctx, tx, op, 2)
		if e != nil {
			return e
		}
		if c.QuickPairing != nil && c.Action == "ensure" && op.source == "remote" &&
			c.WriterGeneration == j.writerGeneration && c.Node == j.node && c.Epoch == j.epoch {
			// Existing Controller redelivery can reconcile this exact
			// original; never rerun the creator after interruption.
			continue
		}
		r := receipt(c, state, "uncertain", "executor interrupted before terminal receipt; inspect/reconcile, do not replay")
		if e = updateReceipt(ctx, tx, op.source, r); e != nil {
			return e
		}
	}
	return tx.Commit()
}

// Version 1 used one flat identifier namespace. Preserve wire IDs,
// commands, receipts, claims and pending references when moving to V2+.
func migrateJournalKeys(ctx context.Context, tx *sql.Tx) error {
	var missing int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM resources r LEFT JOIN operations o ON o.id=r.pending WHERE r.pending IS NOT NULL AND o.id IS NULL").Scan(&missing); err != nil {
		return err
	}
	if missing != 0 {
		return errors.New("inconsistent pending operation during journal migration")
	}
	if _, err := tx.ExecContext(ctx, "UPDATE resources SET pending=(SELECT source||':'||id FROM operations WHERE id=resources.pending) WHERE pending IS NOT NULL"); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "UPDATE operations SET id=source||':'||id")
	return err
}

// Shared read-only checks for the existing restart reconciliation path.
func validateJournalIdentity(ctx context.Context, tx *sql.Tx, node, epoch string) error {
	var actualNode, actualEpoch string
	if err := tx.QueryRowContext(ctx, "SELECT node,epoch FROM identity WHERE singleton=1").Scan(&actualNode, &actualEpoch); err != nil {
		return err
	}
	if actualNode != node || actualEpoch != epoch {
		return diagnostic.Known("journal.identity", "conflict", errors.New("node journal identity mismatch; explicit recovery required"))
	}
	return nil
}

type unresolvedOperation struct {
	id, source string
	command    protocol.Command
}

// Startup reclassifies interrupted operations only; offline recovery also
// verifies retained uncertain operations, without changing either state.
func readUnresolvedOperations(ctx context.Context, tx *sql.Tx, includeUncertain bool) ([]unresolvedOperation, error) {
	query := "SELECT id,source,command FROM operations WHERE state='pending'"
	if includeUncertain {
		query += " OR state='uncertain'"
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []unresolvedOperation
	for rows.Next() {
		var raw []byte
		var op unresolvedOperation
		if err := rows.Scan(&op.id, &op.source, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &op.command); err != nil {
			return nil, err
		}
		pending = append(pending, op)
	}
	return pending, rows.Err()
}

func unresolvedResourceState(ctx context.Context, tx *sql.Tx, op unresolvedOperation, version int) (resourceState, error) {
	state, err := readState(ctx, tx, op.command.Resource.Key())
	if err != nil {
		return state, err
	}
	key := op.command.ID
	if version != 1 {
		key = operationKey(op.source, key)
	}
	if state.Pending.String != key {
		return state, diagnostic.Known("journal.pending_resource", "validation", errors.New("inconsistent pending resource journal"))
	}
	return state, nil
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
		requests[v.Route.Attachment().Key()] = false
		// Independent metric slots share this lock; a coordinated FIB
		// transition takes it exclusively.
		requests["route-destination:"+v.Route.Destination] = false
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
	if e == nil && len(s.Spec) > 0 && (strings.HasPrefix(key, "stl:") || strings.HasPrefix(key, "frp:") || strings.HasPrefix(key, "backhaul:")) {
		s.Lifecycle, e = instanceIntent(ctx, tx, key, s.Managed)
	}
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
	if c.Version == protocol.CommandCreationMaterialVersion {
		if e = requireCreationMaterialJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandCreationCleanupVersion {
		if e = requireCreationCleanupJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion {
		if e = requireSTLQuickPairingJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLProtectedVersion {
		if e = requireSTLProtectedJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLTuningVersion {
		if e = requireSTLTuningJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLPlainVersion {
		if e = requireSTLPlainJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandCertificateApplicationVersion {
		if e = requireCertificateApplicationJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandNativeBackhaulVersion {
		if e = requireNativeBackhaulJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandInstanceLifecycleVersion {
		if e = requireInstanceLifecycleJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandFRPRegistrationVersion {
		if e = requireVersionedCommandJournal(ctx, tx); e != nil {
			return e
		}
	}
	if c.Action == protocol.EngineMigrateAction {
		if e = requireNativeMigrationJournal(ctx, tx); e != nil {
			return e
		}
	} else if c.RequiresExtendedStorage() {
		if e = requireTypedJournal(ctx, tx); e != nil {
			return e
		}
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
	return j.execute(ctx, c, source, authorize, false, false, false, false)
}

// Boot restoration is an internal, explicitly enabled local policy. It can
// repair the exact verified managed network specification at its current
// fence without taking over central authority. No API caller can set it.
func (j *Journal) execute(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error, bootRestore, cancelRoute, creationProof, continuityProof bool) (protocol.Receipt, error) {
	return j.executeWithPreparation(ctx, c, source, authorize, bootRestore, cancelRoute, creationProof, continuityProof, prepareInline)
}

func (j *Journal) executeWithPreparation(ctx context.Context, c protocol.Command, source string, authorize func(protocol.Command) error, bootRestore, cancelRoute, creationProof, continuityProof bool, preparation preparationMode, delivery ...protocol.MaterialBundle) (protocol.Receipt, error) {
	var empty protocol.Receipt
	if c.Node != j.node || c.Epoch != j.epoch || c.Validate() != nil || (source != "local" && source != "remote") {
		return empty, errors.New("invalid or foreign command envelope")
	}
	// Historical commands may remain in the journal indefinitely. An
	// explicitly rebound node accepts new remote effects only from its
	// selected writer generation. Local authority is independent.
	if (source == "remote" && c.WriterGeneration != j.writerGeneration) ||
		c.ValidateSource(source) != nil {
		return empty, diagnostic.Known("journal.writer_generation", "conflict", errors.New("command belongs to a different writer generation"))
	}
	if c.IsPathWorkload() {
		return empty, errors.New("coordinated workload requires authenticated run dispatch")
	}
	reuseProvider := c.Action == "adopt" && c.Resource.Engine == "stl"
	if preparation == prepareOnly && (source != "remote" || (c.Action != "ensure" && !reuseProvider) || bootRestore || cancelRoute) {
		return empty, errors.New("provider preparation requires an admitted remote ensure or explicit STL adoption")
	}
	if c.Action == "measure" && !bootRestore {
		return j.executeMeasurement(ctx, c, source, authorize, false)
	}
	if cancelRoute && source == "remote" && c.IsRouteTransition() {
		ctx = context.WithoutCancel(ctx)
	}
	unlock := j.lockCommand(c)
	defer unlock()
	if authorize != nil {
		if e := authorize(c); e != nil {
			return empty, e
		}
		if c.IsRouteTransition() {
			if e := authorize(routeGuardInspection(c)); e != nil {
				return empty, e
			}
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
			if preparation != prepareOnly && c.QuickPairing != nil && c.Action == "ensure" && source == "remote" {
				a, err := j.adapterForSelection(ctx, tx, c.Resource)
				if err == nil {
					return j.resumePendingQuickPairing(ctx, tx, c, source, a)
				}
			}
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
	if cancelRoute && source == "remote" && c.IsRouteTransition() {
		return reject("route transition canceled before local admission; no native effect attempted")
	}
	if c.Fence != s.Fence {
		return reject("stale resource fence")
	}
	if source == "remote" && (c.Action == "takeover" || c.Action == "release" || (s.Local && !c.ReadOnlyOperation())) {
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
	} else if source == "local" && !s.Local && c.Action != "takeover" && !c.ReadOnlyOperation() && c.Action != "reconcile" {
		return reject("explicit local takeover required before mutation")
	}
	// The selected provider may be missing on a freshly enrolled node.
	// Provision only for a new authorized creation, or bind an existing
	// STL provider for explicit adoption without preparing its host.
	// Never do either on inspection, stale/replayed commands, removal
	// or reconciliation.
	// No SQL transaction is held across native prerequisite work.
	req := requirementFor(c.Resource)
	req.ReuseOnly = reuseProvider
	if !bootRestore && !s.Managed && !s.Pending.Valid && s.Lifecycle != protocol.InstanceStopped && s.Lifecycle != protocol.InstanceDetached && (c.Action == "ensure" || reuseProvider) && j.needsEnginePreparation(req) {
		if reason, err := checkAddressDependencies(ctx, tx, c); err != nil {
			return empty, err
		} else if reason != "" {
			return reject(reason)
		}
		if preparation == prepareDeferred {
			// The ordinary poll must not wait on acquisition. The exact
			// same command is readmitted by the separate preparation worker.
			return empty, errEnginePreparationDeferred
		}
		if e = tx.Commit(); e != nil {
			return empty, e
		}
		provisionErr := j.ensureEngine(ctx, req)
		// Cancellation does not prove a failed native package transaction.
		// Keep the dispatched job eligible for exact readmission. The
		// provider's durable local selections and native ownership govern
		// reuse; no managed resource effect has been attempted here.
		if preparation == prepareOnly && ctx.Err() != nil {
			return empty, ctx.Err()
		}
		tx, e = j.db.BeginTx(ctx, nil)
		if e != nil {
			return empty, e
		}
		defer tx.Rollback()
		s, e = readState(ctx, tx, c.Resource.Key())
		if e != nil {
			return empty, e
		}
		if c.Fence != s.Fence || s.Managed || s.Pending.Valid || (source == "remote" && s.Local) {
			return reject("resource authority or ownership changed during provider preparation")
		}
		if authorize != nil && authorize(c) != nil {
			return reject("local grant no longer permits operation")
		}
		if provisionErr != nil {
			return reject("selected engine preparation failed: " + provisionErr.Error())
		}
	}
	if preparation == prepareOnly {
		// No claims, pending native effect, success receipt or tunnel
		// mutation are published by preparation. The next authenticated
		// dispatch owns ordinary effect admission and its own deadline.
		return empty, tx.Commit()
	}
	// Resolve the effective adapter only after the readiness decision.
	// An independent preparation may publish a complete registry during
	// admission, including a missing role of an already configured FRP
	// adapter. Never carry the earlier partial adapter into native IO.
	// Read any retained instance selection through the admitted transaction.
	a, adapterErr := j.adapterForSelection(ctx, tx, c.Resource)
	if adapterErr != nil && c.Resource.Engine != "probe" {
		return reject(adapterErr.Error())
	}
	if c.QuickPairing != nil && c.Action == "ensure" {
		return j.executeQuickPairing(ctx, tx, c, source, s, a, authorize)
	}
	if c.InstanceLifecycle != nil && c.Action != "remove" {
		return j.executeInstanceLifecycle(ctx, tx, c, source, s, a, authorize)
	}
	if s.Lifecycle == protocol.InstanceStopped && (c.Action == "ensure" || c.Action == "repair" || c.Action == protocol.EngineMigrateAction || c.Action == "adopt") {
		return reject("instance intentionally stopped; select explicit start or restart before activating it")
	}
	if (s.Lifecycle == protocol.InstanceStopped || s.Lifecycle == protocol.InstanceDetached) && c.Action == "release" {
		return reject("return authority using exact lifecycle-aware inspection and release")
	}
	var transition engine.RouteTransitionObserver
	var transitionResult protocol.RouteTransitionResult
	if c.IsRouteTransition() {
		var supported bool
		transition, supported = a.(engine.RouteTransitionObserver)
		if !supported {
			return reject("native adapter has no qualified route transition capability")
		}
		var reason string
		transitionResult, reason, e = j.routeTransitionRevisions(ctx, tx, c, s, source)
		if e != nil {
			return empty, e
		}
		if reason != "" {
			return reject(reason)
		}
		if c.Action == protocol.RoutePrepareAction {
			return j.prepareRouteTransition(ctx, tx, c, source, s, transition, transitionResult, authorize)
		}
	}
	var repair engine.RepairAdapter
	if c.Action == "repair" {
		var supported bool
		repair, supported = a.(engine.RepairAdapter)
		if !supported {
			return reject("native adapter has no qualified repair capability")
		}
		if !s.Managed || !sameSpec(s.Spec, c.Resource) {
			return reject("repair requires exact existing managed intent")
		}
		revision, err := j.repairRevision(ctx, tx, c.Resource.Key(), s)
		if err != nil {
			return empty, err
		}
		if revision == "" || revision != c.RepairRevision {
			return reject("managed repair revision changed; inspect current intent")
		}
	}
	if c.Resource.Engine == "probe" {
		return j.executeProbeConfiguration(ctx, tx, c, source, s)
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
	if c.Action == protocol.STLTuneAction {
		return j.executeSTLTuning(ctx, tx, c, source, s, a, authorize)
	}
	if c.IsSnapshotApplication() {
		return j.executeCertificateApplication(ctx, tx, c, source, s, a, authorize)
	}
	if c.Action == protocol.EngineMigrateAction {
		return j.executeNativeMigration(ctx, tx, c, source, s, a, authorize)
	}
	if c.Action == "reconcile" {
		if !s.Pending.Valid {
			return reject("no unresolved effect")
		}
		return j.reconcile(ctx, tx, c, source, s, a, authorize, continuityProof)
	}
	if (c.Action == "ensure" || c.Action == "adopt" || c.Action == "remove") && s.Managed && !sameSpec(s.Spec, c.Resource) {
		return reject("resource spec differs from owned revision; explicit replan required")
	}
	if c.CreationCleanup != nil {
		if reason, err := j.checkCreationCleanupOrigin(ctx, tx, c, s); err != nil {
			return empty, err
		} else if reason != "" {
			return reject(reason)
		}
	}
	if c.Action == "remove" && !s.Managed {
		return reject("resource is not NODRIX-owned; explicit adopt required")
	}
	if c.Action == "remove" && c.InstanceLifecycle != nil {
		revision, err := j.ownershipRevision(ctx, tx, c.Resource.Key(), s)
		if err != nil {
			return empty, err
		}
		if revision == "" || revision != c.InstanceLifecycle.Revision {
			return reject("instance ownership revision changed; inspect before removal")
		}
	}
	if c.Resource.Route != nil && (c.Action == "ensure" || c.Action == "adopt") {
		pending, err := pendingResourceDependency(ctx, tx, c.Resource.Route.Attachment().Key())
		if err != nil {
			return empty, err
		}
		if pending {
			return reject("attachment dependency has unresolved effect; reconcile it before route admission")
		}
	}
	if c.Action == "remove" {
		dependent, err := routeAttachmentDependent(ctx, tx, c.Resource)
		if err != nil {
			return empty, err
		}
		if dependent != "" {
			return reject("dependent managed or unresolved route: " + dependent)
		}
	}
	if c.Action == "ensure" || c.Action == "adopt" || c.Action == "remove" || c.Action == "repair" {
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
	var selectedNative engine.InstanceObservation
	var selectionErr error
	if c.CreationCleanup != nil || c.Action == "remove" && c.InstanceLifecycle != nil {
		selectedNative, selectionErr = observeCreationNative(ctx, a, c.Resource)
	}
	// A paused native configuration may not satisfy an active inspection.
	// Its exact saved ownership still permits explicit removal.
	if c.Action == "remove" && s.Lifecycle == protocol.InstanceStopped {
		if lifecycle, ok := a.(engine.InstanceLifecycleAdapter); ok {
			native, err := selectedNative, selectionErr
			if c.InstanceLifecycle == nil {
				native, err = lifecycle.ObserveInstance(ctx, c.Resource)
			}
			if err == nil && native.Owned && native.State == protocol.InstanceStopped {
				o, observeErr = engine.Observation{Present: true, Owned: true, Detail: "exact stopped native configuration"}, nil
			}
		}
	}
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
		if c.IsRouteTransition() && authorize(routeGuardInspection(c)) != nil {
			return reject("local grant no longer permits standby inspection")
		}
	}
	if observeErr != nil {
		return reject("local observation unavailable: " + observeErr.Error())
	}
	if guard := c.CreationCleanup; guard != nil && (selectionErr != nil || !o.Exact || !o.Present || !o.Owned || !selectedNative.Owned || selectedNative.State != protocol.InstanceActive || selectedNative.Identity != guard.NativeIdentity || selectedNative.Revision != guard.NativeRevision) {
		return reject("automatic cleanup skipped: exact native creation identity or activation changed; inspect and choose ordinary removal if still appropriate")
	}
	if guard := c.InstanceLifecycle; c.Action == "remove" && guard != nil {
		matches := selectionErr == nil && exactLifecycleObservation(selectedNative)
		if guard.NativeState == protocol.InstanceAbsent {
			matches = matches && selectedNative.State == protocol.InstanceAbsent && o.Exact && !o.Present
		} else {
			matches = matches && selectedNative.Owned && selectedNative.Identity == guard.NativeIdentity && selectedNative.Revision == guard.NativeRevision && o.Present && o.Owned
		}
		if !matches {
			return reject("native instance identity or revision changed; inspect before removal")
		}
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
	if c.Action == "repair" && (!s.Managed || !o.Present || !o.Owned) {
		return reject("repair requires independently observed existing native ownership")
	}
	if !o.Exact && !(o.Present && o.Owned && s.Managed && (c.Action == "ensure" || c.Action == "remove" || c.Action == "repair")) {
		return reject("resource identity or absence not independently verified; reconcile before mutation")
	}
	if c.Action == "adopt" && (!o.Present || !o.Exact) {
		return reject("adoption requires exact independently observed effect")
	}
	if c.CreatesResource() && o.Present && !s.Managed {
		return reject("present resource is unowned by NODRIX; explicitly adopt before mutation")
	}
	// Reserve additional engine-specific resources before admitting any host
	// effect. Claims survive uncertain results and are freed only on verified
	// absence. STL independently validates native kernel claims.
	if !c.RemovesResource() {
		reason, err := reserveInstanceClaims(ctx, tx, c.Resource, a, bootRestore)
		if err != nil {
			return empty, err
		}
		if reason != "" {
			return reject(reason)
		}
	}
	// Capture continuity only in the exact already-managed no-effect
	// branch. An actual provider Ensure (including repair/recreation) is
	// not evidence that the preceding incarnation was retained.
	continuity := ""
	var originWitness protocol.Receipt
	if continuityProof && source == "remote" && c.Action == "ensure" && c.Resource.IsEngineInstance() {
		continuity = protocol.EnsureContinuityUnqualified
		if s.Managed && o.Present && o.Exact {
			var origin string
			origin, originWitness, e = retainedEnsureOrigin(ctx, tx, c)
			if e != nil {
				return empty, e
			}
			if origin != "" {
				continuity = origin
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
	if c.Resource.Engine == "stl" && (c.Action == "remove" || c.Action == "adopt" || c.Action == "repair" ||
		c.Action == "ensure" && (!o.Present || !o.Exact)) {
		j.counterSeries.Delete(c.Resource.Key())
	}
	var fresh engine.InstanceObservation
	switch c.Action {
	case "ensure":
		// Exact already-owned state needs no second external effect. This
		// also prevents a route add from being interpreted as an adoption.
		if !o.Present || !o.Exact {
			if c.CreationMaterial != nil {
				provider, ok := a.(engine.NativeMaterialProvisioner)
				if !ok || len(delivery) != 1 {
					e = engine.NoEffect(errors.New("generated native material delivery or provider unavailable"))
					break
				}
				if err := provider.ProvisionCreationMaterial(c, delivery[0]); err != nil {
					e = engine.NoEffect(err)
					break
				}
			}
			if provider, ok := a.(engine.FreshCreationAdapter); ok && creationProof && c.Resource.EligibleForCreationCleanup() && source == "remote" && !s.Managed && o.Exact && !o.Present {
				fresh, e = provider.EnsureCreated(ctx, c.Resource)
			} else {
				e = a.Ensure(ctx, c.Resource)
			}
		}
	case "repair":
		e = repair.Repair(ctx, c.Resource)
	case protocol.RouteSwitchAction:
		// The durable pending intent is now recorded. Recheck native
		// selection immediately before the exact existing slot effect.
		present, selected, device, err := transition.CheckRouteTransition(ctx, c.Resource, *c.RouteTransition)
		if err == nil && c.RouteTransition.RecoverySHA256 != "" {
			observer, ok := transition.(engine.RouteAttachmentObserver)
			if !ok {
				err = errors.New("native recovery attachment capability unavailable")
			} else {
				target, guard, observeErr := observer.ObserveRouteAttachments(ctx, c.Resource, *c.RouteTransition)
				if observeErr != nil {
					err = observeErr
				} else if !protocol.SameRouteAttachment(guard, transitionResult.GuardAttachment) || (present || c.RouteTransition.Mode == "restore" || transitionResult.TargetAttachment != nil && target != nil) && !protocol.SameRouteAttachment(target, transitionResult.TargetAttachment) || selected == "guard" && (guard == nil || guard.Name != device) || selected == "target" && (target == nil || target.Name != device) {
					err = errors.New("native recovery attachment changed after exact preparation")
				}
			}
			// Preparation provenance is already retained in its own receipt.
			transitionResult.TargetAttachment, transitionResult.GuardAttachment = nil, nil
		}
		if err != nil {
			e = engine.NoEffect(err)
			break
		}
		if c.RemovesResource() {
			if present {
				e = a.Remove(ctx, c.Resource)
			}
		} else {
			e = a.Ensure(ctx, c.Resource)
		}
	case "remove":
		if o.Present {
			if c.CreationCleanup != nil {
				if provider, ok := a.(engine.FreshCreationAdapter); ok {
					e = provider.RemoveCreated(ctx, c.Resource, selectedNative)
				} else {
					e = engine.NoEffect(errors.New("exact native cleanup capability unavailable; inspect and select ordinary removal"))
				}
			} else if c.InstanceLifecycle != nil {
				if provider, ok := a.(engine.SelectedRemovalAdapter); ok {
					e = provider.RemoveInstance(ctx, c.Resource, selectedNative)
				} else {
					e = engine.NoEffect(errors.New("exact native removal capability unavailable"))
				}
			} else {
				e = a.Remove(ctx, c.Resource)
			}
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
	} else if !post.Exact || ((c.Action == "repair" || c.Action == protocol.RouteSwitchAction && !c.RemovesResource()) && !post.Owned) || (c.RemovesResource() && post.Present) || (!c.RemovesResource() && !post.Present) {
		result, detail = "uncertain", "actual state not confirmed: "+post.Detail
	}
	if c.Action == protocol.RouteSwitchAction && result == "verified" {
		device, err := transition.VerifyRouteTransition(ctx, c.Resource, *c.RouteTransition)
		want := "target"
		if c.RemovesResource() {
			want = "guard"
		}
		if err != nil || device == "" || strings.ContainsAny(device, "\x00\r\n") {
			transitionResult.Selected, transitionResult.SelectedDevice = "unverified", ""
			detail = "local route effect verified; expected FIB selection unqualified; verify current route and payload before committing service selection"
		} else {
			transitionResult.Selected, transitionResult.SelectedDevice = want, device
			detail = "local route effect and scoped FIB selection verified; independent payload verification required"
		}
	}
	if fresh.Owned && (result != "verified" || !post.Owned || !post.Exact || !post.Present || fresh.State != protocol.InstanceActive || !exactLifecycleObservation(fresh)) {
		fresh = engine.InstanceObservation{}
	}
	// The selected provider's known incarnation is an additional
	// witness when the origin had fresh native proof. Do not manufacture
	// that proof for legacy providers which never reported it.
	if result == "verified" && protocol.ValidDigest(continuity) && originWitness.CreationNativeIdentity != "" {
		native, err := observeCreationNative(ctx, a, c.Resource)
		if err != nil || !native.Owned || native.State != protocol.InstanceActive || native.Identity != originWitness.CreationNativeIdentity || native.Revision != originWitness.CreationNativeRevision {
			continuity = protocol.EnsureContinuityUnqualified
		}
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
		r.EnsureContinuity = continuity
		if fresh.Owned {
			r.CreationNativeIdentity, r.CreationNativeRevision = fresh.Identity, fresh.Revision
		}
		if c.Action == protocol.RouteSwitchAction {
			r.RouteTransition = &transitionResult
		}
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
		v, e := c.VerifiedResource()
		if e != nil {
			return e
		}
		return finishVerifiedResource(ctx, tx, key, v, !c.RemovesResource())
	}
	_, e := tx.ExecContext(ctx, "UPDATE resources SET pending=NULL WHERE key=?", key)
	return e
}

func finishVerifiedResource(ctx context.Context, tx *sql.Tx, key string, v protocol.Resource, managed bool) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, "UPDATE resources SET managed=?,spec=?,pending=NULL WHERE key=?", managed, raw, key); e != nil {
		return e
	}
	if !managed {
		if _, e = tx.ExecContext(ctx, "DELETE FROM native_engine_selections WHERE resource=?", key); e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=?", key)
		return e
	}
	return nil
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
func (j *Journal) reconcile(ctx context.Context, tx *sql.Tx, c protocol.Command, source string, s resourceState, a engine.Adapter, authorize func(protocol.Command) error, continuityProof bool) (protocol.Receipt, error) {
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
	if old.QuickPairing != nil || c.QuickPairing != nil {
		return j.reconcileQuickPairing(ctx, tx, c, source, s, old, oldSource, a, authorize)
	}
	if old.Action == protocol.STLTuneAction {
		return j.reconcileSTLTuning(ctx, tx, c, source, s, old, oldSource, a, authorize)
	}
	if old.IsSnapshotApplication() {
		return j.reconcileCertificateApplication(ctx, tx, c, source, s, old, oldSource, a, authorize)
	}
	if c.SnapshotRecovery() != nil {
		return terminal(ctx, tx, c, source, s, "rejected", "pending effect is not a certificate application")
	}
	if old.Action == protocol.EngineMigrateAction {
		return j.reconcileNativeMigration(ctx, tx, c, source, s, old, oldSource, authorize)
	}
	if old.IsInstanceLifecycleMutation() {
		return j.reconcileInstanceLifecycle(ctx, tx, c, source, s, old, oldSource, a, authorize)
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
	if old.Action == "remove" && s.Lifecycle == protocol.InstanceStopped {
		if lifecycle, ok := a.(engine.InstanceLifecycleAdapter); ok {
			native, err := lifecycle.ObserveInstance(ctx, old.Resource)
			if err == nil && exactLifecycleObservation(native) && native.Owned && native.State == protocol.InstanceStopped {
				o, e = engine.Observation{Present: true, Exact: true, Owned: true}, nil
			}
		}
	}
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
	if (old.Resource.Engine == "route" || old.Resource.Engine == "address") && old.CreatesResource() && !s.Managed && o.Present {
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
	success := (o.Present && !old.RemovesResource()) || (!o.Present && old.RemovesResource())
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
	// A protected STL resource can be absent after a committed native
	// removal while receipt-bound credential cleanup remains unresolved.
	// Preserve the exact readback scope in both reconciled receipts.
	reconciledDetail := "pending outcome reconciled by exact readback: " + result
	if old.Action == "remove" && old.Resource.Engine == "stl" && old.Resource.Link != nil &&
		old.Resource.Link.IsProtectedSTL() && o.Exact && !o.Present && o.Detail != "" {
		detail += "; " + o.Detail
		reconciledDetail += "; " + o.Detail
	}
	original := receipt(old, s, result, detail)
	original.Observed = observed(o)
	if continuityProof && oldSource == "remote" && old.Action == "ensure" && old.QuickPairing == nil && old.Resource.IsEngineInstance() && result == "verified" && original.Observed == "present" && !original.LocalAuthority && original.CurrentFence == old.Fence {
		original.EnsureContinuity = protocol.EnsureContinuityUnqualified
	}
	if e = updateReceipt(ctx, tx, oldSource, original); e != nil {
		return protocol.Receipt{}, e
	}
	r := receipt(c, s, "verified", reconciledDetail)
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
	if s.Lifecycle != "" {
		out["desired_lifecycle"] = s.Lifecycle
	}
	// Authorized operators can reconstruct the exact managed or pending
	// specification after an outage without guessing it from kernel names.
	// Resource payloads contain credential references, not credential values.
	if len(s.Spec) > 0 {
		var spec protocol.Resource
		if e = json.Unmarshal(s.Spec, &spec); e != nil {
			return nil, e
		}
		out["spec"] = spec
		if spec.IsEngineInstance() {
			revision, err := j.ownershipRevision(ctx, tx, key, s)
			if err != nil {
				return nil, err
			}
			if revision != "" {
				out["lifecycle_revision"] = revision
			}
		}
		if a, err := j.adapterRegistry().For(spec); err == nil {
			if native, ok := a.(engine.NativeVersionAdapter); ok && (s.Managed || s.Lifecycle == protocol.InstanceDetached) {
				if err := j.nativeSelectionStatus(ctx, tx, s, spec, native, out); err != nil {
					return nil, err
				}
			}
			if _, ok := a.(engine.RepairAdapter); ok {
				revision, err := j.repairRevision(ctx, tx, key, s)
				if err != nil {
					return nil, err
				}
				if revision != "" {
					out["repair_revision"] = revision
				}
			}
		}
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
