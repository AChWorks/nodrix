package controller

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync/atomic"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

//go:embed writer_schema.sql
var writerSchema string

const schemaMigrationLock int64 = 481044219

var ErrDenied = errors.New("not authorized")
var ErrConflict = errors.New("operation identity or resource authority conflict")

type Store struct {
	db                           *pgxpool.Pool
	alertDB                      *pgxpool.Pool
	alertSlots                   chan struct{}
	epoch                        string
	writerGeneration             string
	sourceClock                  *sourceClock
	instanceLifecycleSchema      atomic.Bool
	nativeBackhaulSchema         atomic.Bool
	certificateApplicationSchema atomic.Bool
	stlPlainSchema               atomic.Bool
	stlTuningSchema              atomic.Bool
	stlProtectedSchema           atomic.Bool
	stlQuickPairingSchema        atomic.Bool
	creationCleanupSchema        atomic.Bool
	creationMaterialSchema       atomic.Bool
	connectionNameSchema         atomic.Bool
	humanAccessSchema            atomic.Bool
	creationCleanupAuthority     atomic.Pointer[creationCleanupAuthority]
}

func Open(ctx context.Context, dsn, epoch string) (*Store, error) {
	return OpenWithWriterKey(ctx, dsn, epoch, "")
}

// The existing ordinary database needs no key binding. An explicitly
// recovered database must be opened with its selected loaded TLS key.
func OpenWithWriterKey(ctx context.Context, dsn, epoch, key string) (*Store, error) {
	if !protocol.ValidID(epoch) || !protocol.ValidWriterGeneration(key) {
		return nil, diagnostic.Known("controller.database.validate", "configuration", errors.New("controller epoch required"))
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return nil, diagnostic.Wrap("controller.database.parse_config", e)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "public,pg_catalog"
	p, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, diagnostic.Wrap("controller.database.open_pool", e)
	}
	s := &Store{db: p, epoch: epoch}
	if e = s.migrate(ctx, key); e != nil {
		p.Close()
		return nil, diagnostic.Wrap("controller.database.migrate", e)
	}
	s.sourceClock = s.openSourceClock(ctx)
	// Provider IO holds a transaction to fence external effects. Budget
	// these invocations against actual pool capacity, leaving management
	// headroom even when all notification workers are busy. A single-
	// connection management pool needs a separate lazy connection for
	// provider IO; failure to acquire it leaves delivery unclaimed.
	s.alertDB = p
	s.alertSlots = make(chan struct{}, max(1, int(cfg.MaxConns)-1))
	if cfg.MaxConns == 1 {
		delivery := cfg.Copy()
		delivery.MinConns, delivery.MinIdleConns = 0, 0
		s.alertDB, e = pgxpool.NewWithConfig(ctx, delivery)
		if e != nil {
			p.Close()
			return nil, diagnostic.Wrap("controller.database.open_alert_pool", e)
		}
	}
	return s, nil
}

// SupportsControllerSchema is the runtime and writer preparation capability,
// not an archive-format or native data-only restore restriction.
func SupportsControllerSchema(version int) bool {
	return version >= 1 && version <= 30
}

func (s *Store) Close() {
	if s.alertDB != nil && s.alertDB != s.db {
		s.alertDB.Close()
	}
	s.db.Close()
}
func (s *Store) migrate(ctx context.Context, key string) error {
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return diagnostic.Wrap("controller.migrate.begin", e)
	}
	defer tx.Rollback(ctx)
	// Migration lock is local to this database; no shared service ownership.
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", schemaMigrationLock); e != nil {
		return diagnostic.Wrap("controller.migrate.lock", e)
	}
	var identityExists bool
	if e = tx.QueryRow(ctx, "SELECT to_regclass('public.controller_identity') IS NOT NULL").Scan(&identityExists); e != nil {
		return diagnostic.Wrap("controller.migrate.inspect_identity", e)
	}
	if !identityExists {
		var count int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); e != nil {
			return diagnostic.Wrap("controller.migrate.inspect_tables", e)
		}
		if count != 0 {
			return diagnostic.Known("controller.migrate.check_empty", "configuration", errors.New("use a dedicated empty NODRIX database; existing foreign tables preserved"))
		}
	} else {
		var version int
		if e = tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton").Scan(&version); e != nil {
			return diagnostic.Wrap("controller.migrate.read_schema_version", e)
		}
		if !SupportsControllerSchema(version) {
			return diagnostic.Known("controller.migrate.schema_version", "configuration", errors.New("unsupported Controller schema"))
		}
	}
	if _, e = tx.Exec(ctx, schema); e != nil {
		return diagnostic.Wrap("controller.migrate.apply_schema", e)
	}
	if _, e = tx.Exec(ctx, writerSchema); e != nil {
		return diagnostic.Wrap("controller.migrate.writer_schema", e)
	}
	if _, e = tx.Exec(ctx, "INSERT INTO controller_identity(epoch,schema_version) VALUES($1,1) ON CONFLICT(singleton) DO NOTHING", s.epoch); e != nil {
		return diagnostic.Wrap("controller.migrate.initialize_identity", e)
	}
	var actual, generation string
	var version int
	if e = tx.QueryRow(ctx, "SELECT epoch,schema_version,writer_generation FROM controller_identity WHERE singleton").Scan(&actual, &version, &generation); e != nil {
		return diagnostic.Wrap("controller.migrate.read_epoch", e)
	}
	if actual != s.epoch {
		return diagnostic.Known("controller.migrate.verify_epoch", "conflict", errors.New("controller identity does not match durable database; explicit recovery required"))
	}
	if controllerSchemaBound(version) {
		var exists bool
		if generation == "" || generation != key || !protocol.ValidWriterGeneration(generation) {
			return diagnostic.Known("controller.migrate.writer_generation", "conflict", errors.New("recovered Controller requires its independently selected writer TLS key"))
		}
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM public.writer_transitions WHERE generation=$1)", generation).Scan(&exists); e != nil {
			return diagnostic.Wrap("controller.migrate.writer_transition", e)
		}
		if !exists {
			return diagnostic.Known("controller.migrate.writer_transition", "conflict", errors.New("recovered writer transition evidence missing"))
		}
	} else if generation != "" {
		return diagnostic.Known("controller.migrate.writer_generation", "conflict", errors.New("legacy database has unexpected writer binding"))
	}
	if e = tx.Commit(ctx); e != nil {
		return diagnostic.Wrap("controller.migrate.commit", e)
	}
	s.writerGeneration = generation
	s.instanceLifecycleSchema.Store(version >= 3)
	s.nativeBackhaulSchema.Store(version >= 5)
	s.certificateApplicationSchema.Store(version >= 7)
	s.stlPlainSchema.Store(version >= 9)
	s.stlTuningSchema.Store(version >= 11)
	s.stlProtectedSchema.Store(version >= 13)
	s.humanAccessSchema.Store(version >= 15)
	s.stlQuickPairingSchema.Store(version >= 17)
	s.creationCleanupSchema.Store(version >= 19)
	s.creationMaterialSchema.Store(version >= 21)
	s.connectionNameSchema.Store(version >= 29)
	return nil
}

// A nullable deadline is the ordinary registration model. Node identity
// and the single-use credential remain independent of whether a deadline
// was selected. SQL comparisons must distinguish a real deadline from
// its absence without changing the exact selected registration.
func registrationIdentity(r protocol.NodeRegistration) (protocol.RegistrationExpiry, error) {
	expiry, e := protocol.ParseRegistrationExpiry(r.ExpiresAt)
	if e != nil || !protocol.ValidID(r.Node) || !protocol.ValidDigest(r.CertificateSHA256) || !protocol.ValidDigest(r.JoinSHA256) {
		return protocol.RegistrationExpiry{}, diagnostic.Known("register.validate", "validation", errors.New("invalid registration or join expiry"))
	}
	return expiry, nil
}

func registrationExpiry(r protocol.NodeRegistration) (*time.Time, error) {
	expiry, err := registrationIdentity(r)
	if err != nil {
		return nil, err
	}
	if expiry.ExpiredAt(time.Now()) {
		return nil, diagnostic.Known("register.validate", "validation", errors.New("invalid registration or join expiry"))
	}
	return expiry.Deadline(), nil
}

type accessSQLWriter interface {
	rowReader
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}

func (s *Store) Register(ctx context.Context, r protocol.NodeRegistration) error {
	if !hasHumanRequest(ctx) {
		return s.registerFrom(ctx, s.db, r)
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = s.registerFrom(ctx, tx, r); e != nil {
		return e
	}
	if e = s.checkHumanRequest(ctx, tx); e != nil {
		return e
	}
	return diagnostic.Wrap("register.commit", tx.Commit(ctx))
}
func (s *Store) registerFrom(ctx context.Context, q accessSQLWriter, r protocol.NodeRegistration) error {
	expiry, e := registrationExpiry(r)
	if e != nil {
		return e
	}
	// Never update an existing registration. A lost response can be
	// reconciled by the exact same admission, including after enrollment,
	// without renewing the credential, changing contact or reviving a node.
	tag, e := q.Exec(ctx, `INSERT INTO nodes(id,certificate,join_digest,join_expires,writer_generation)
 SELECT $1,$2,$3,$4,$5 FROM controller_identity WHERE singleton AND writer_generation=$5
 ON CONFLICT DO NOTHING`, r.Node, r.CertificateSHA256, r.JoinSHA256, expiry, s.writerGeneration)
	if e != nil {
		return diagnostic.Wrap("register.insert_node", e)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	// Use a new statement snapshot: a concurrent conflicting INSERT may
	// have committed after the first statement's snapshot was acquired.
	// Both the active writer and the complete immutable request must match.
	var active, exact bool
	e = q.QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$5),
 EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND certificate=$2 AND join_digest=$3 AND join_expires IS NOT DISTINCT FROM $4
 AND writer_generation=$5 AND NOT revoked)`, r.Node, r.CertificateSHA256, r.JoinSHA256, expiry, s.writerGeneration).Scan(&active, &exact)
	if e != nil {
		return diagnostic.Wrap("register.read_existing", e)
	}
	if !active {
		return diagnostic.Known("register.writer_generation", "denied", ErrDenied)
	}
	if !exact {
		return diagnostic.Known("register.identity_conflict", "conflict", ErrConflict)
	}
	return nil
}
func (s *Store) Join(ctx context.Context, cert string, j protocol.Join) (protocol.JoinResult, error) {
	if j.Version != protocol.Version || j.Epoch != s.epoch || j.WriterGeneration != s.writerGeneration || !protocol.ValidID(j.Node) || !protocol.ValidJoinSecret(j.Secret) {
		return protocol.JoinResult{}, diagnostic.Known("join.validate", "denied", ErrDenied)
	}
	tag, e := s.db.Exec(ctx, "UPDATE nodes SET enrolled=true,last_seen=now(),contact_generation=$4 WHERE id=$1 AND certificate=$2 AND join_digest=$3 AND (join_expires IS NULL OR join_expires>now()) AND NOT enrolled AND NOT revoked AND writer_generation=$4 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$4)", j.Node, cert, protocol.Digest([]byte(j.Secret)), s.writerGeneration)
	if e != nil {
		return protocol.JoinResult{}, diagnostic.Wrap("join.enroll_node", e)
	}
	if tag.RowsAffected() != 1 {
		return protocol.JoinResult{}, diagnostic.Known("join.admit", "denied", ErrDenied)
	}
	return protocol.JoinResult{Version: protocol.Version, Node: j.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ProbeControl: true, ProbeCatalog: true, LinkDiagnosis: true, PathWorkload: true, PathService: true, PathSTLNativeReport: true, NativeRepair: true, RouteTransition: true, RouteCancellation: true, RouteRecovery: true, TypedRouteAttachment: true, ResourceFeatures: protocol.ResourceFeatures(), AgentRuntime: true, TelemetryRuntime: true, TelemetryChanges: true, ManagementPaths: true, ManagementChanges: true, AgentUpdate: true, AgentUpdateResolution: true, ProtectedHandoff: true}, nil
}
func (s *Store) Authenticate(ctx context.Context, cert string) (string, error) {
	var node string
	e := s.db.QueryRow(ctx, "SELECT id FROM nodes WHERE certificate=$1 AND enrolled AND NOT revoked AND writer_generation=$2 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2)", cert, s.writerGeneration).Scan(&node)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", diagnostic.Known("authenticate.node", "denied", ErrDenied)
	}
	return node, diagnostic.Wrap("authenticate.read_node", e)
}
func (s *Store) Revoke(ctx context.Context, node string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("revoke.begin", err)
	}
	defer tx.Rollback(ctx)
	// Revocation is the exclusive identity transition. Ordinary
	// management changes non-key fields only and uses NO KEY UPDATE;
	// telemetry holds KEY SHARE until its durable commit.
	var id string
	if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2) FOR UPDATE", node, s.writerGeneration).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return diagnostic.Known("revoke.lock_node", "not_found", errors.New("unknown node"))
		}
		return diagnostic.Wrap("revoke.lock_node", err)
	}
	if _, err = tx.Exec(ctx, "UPDATE nodes SET revoked=true WHERE id=$1", node); err != nil {
		return diagnostic.Wrap("revoke.update_node", err)
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	return diagnostic.Wrap("revoke.commit", tx.Commit(ctx))
}

// Management retains one exclusive writer per node (NO KEY UPDATE is
// self-conflicting and conflicts with Poll's non-key UPDATE). It is
// compatible with telemetry's identity-only KEY SHARE. Revocation
// explicitly takes FOR UPDATE, conflicting with both kinds of admission.
func (s *Store) lockActiveNode(ctx context.Context, tx pgx.Tx, node string) error {
	return s.lockActiveNodeFor(ctx, tx, node, "FOR NO KEY UPDATE")
}

// Only internal callers select the lock clause; never request data.
func (s *Store) lockActiveNodeFor(ctx context.Context, tx pgx.Tx, node, lock string) error {
	var active bool
	e := tx.QueryRow(ctx, "SELECT enrolled AND NOT revoked AND writer_generation=$2 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2) FROM nodes WHERE id=$1 "+lock, node, s.writerGeneration).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && !active {
		return diagnostic.Known("active_node.verify", "denied", ErrDenied)
	}
	return e
}
func (s *Store) Enqueue(ctx context.Context, c protocol.Command, actor string) error {
	c, err := s.prepareEnqueue(c, actor)
	if err != nil {
		return err
	}
	return s.enqueueCommands(ctx, []protocol.Command{c}, nil)
}

func (s *Store) prepareEnqueue(c protocol.Command, actor string) (protocol.Command, error) {
	if c.CreationCleanup != nil {
		return c, diagnostic.Known("creation.cleanup.internal", "validation", errors.New("select ordinary removal; automatic cleanup is derived from retained creation history"))
	}
	if exactNativeSelection(c) && c.Epoch != "" && (c.Epoch != s.epoch || c.WriterGeneration != s.writerGeneration) {
		return c, diagnostic.Known("lifecycle.selection.writer", "conflict", ErrConflict)
	}
	c.Actor = actor
	c.Epoch = s.epoch
	c.WriterGeneration = s.writerGeneration
	if c.Version > protocol.Version && c.WireVersion() != c.Version {
		return c, diagnostic.Known("enqueue.codec", "validation", errors.New("incomplete versioned resource command"))
	}
	c.Version = c.WireVersion()
	if e := c.Validate(); e != nil {
		return c, diagnostic.Known("enqueue.validate", "validation", e)
	}
	if c.IsPathWorkload() {
		return c, diagnostic.Known("enqueue.path_workload", "validation", errors.New("submit the complete coordinated path run"))
	}
	if c.RouteTransition != nil && c.RouteTransition.PlanID != "" {
		return c, diagnostic.Known("route.plan.submit", "validation", errors.New("submit the complete selected route transition plan"))
	}
	if c.Action == "takeover" || c.Action == "release" {
		return c, diagnostic.Known("enqueue.validate_action", "validation", errors.New("local authority operation requires local peer"))
	}
	return c, nil
}

func (s *Store) requireCommandSchema(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	if c.Version == protocol.CommandCreationMaterialVersion {
		if e := s.requireCreationMaterialSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandCreationCleanupVersion {
		if e := s.requireCreationCleanupSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion {
		if e := s.requireSTLQuickPairingSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLProtectedVersion {
		if e := s.requireSTLProtectedSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLTuningVersion {
		if e := s.requireSTLTuningSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandSTLPlainVersion {
		if e := s.requireSTLPlainSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandCertificateApplicationVersion {
		if e := s.requireCertificateApplicationSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.Version == protocol.CommandNativeBackhaulVersion {
		if e := s.requireNativeBackhaulSchema(ctx, tx); e != nil {
			return e
		}
	} else if c.InstanceLifecycle != nil {
		if e := s.requireInstanceLifecycleSchema(ctx, tx); e != nil {
			return e
		}
	}
	return nil
}

// enqueueCommands admits a complete set of already normalized operations in
// one Controller transaction. Native effects and receipts remain independent.
// Lock nodes in a stable order (including reversed/overlapping submissions),
// but enqueue in the caller's order to preserve per-resource FIFO. Schema
// admission precedes all node locks, as in ordinary single-job submission.
func (s *Store) enqueueCommands(ctx context.Context, commands []protocol.Command, dependencies []InspectSelection) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("enqueue.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = s.enqueueCommandsTx(ctx, tx, commands, dependencies); err != nil {
		return err
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return err
	}
	err = tx.Commit(ctx)
	if err == nil {
		s.recordEnqueuedSchemas(commands)
	}
	return diagnostic.Wrap("enqueue.commit", err)
}

func (s *Store) recordEnqueuedSchemas(commands []protocol.Command) {
	for _, c := range commands {
		s.recordCommandSchema(c)
	}
}

// The caller owns commit and post-commit schema cache publication. This
// permits durable stage membership and ordinary jobs to commit atomically.
func (s *Store) enqueueCommandsTx(ctx context.Context, tx pgx.Tx, commands []protocol.Command, dependencies []InspectSelection, workflow ...string) error {
	type encoded struct {
		command protocol.Command
		raw     []byte
	}
	items := make([]encoded, 0, len(commands))
	nodes := make([]string, 0, len(commands))
	seen := make(map[string]bool, len(commands))
	hasPairing := false
	active := map[string]bool{}
	for _, c := range commands {
		if c.CreationMaterial != nil && (len(workflow) != 1 || c.CreationMaterial.WorkflowID != workflow[0]) {
			return diagnostic.Known("creation.material.scope", "validation", ErrDenied)
		}
		active[c.Node] = true
		for _, p := range commandCleanupUses(c) {
			if !seen[p.Node] {
				seen[p.Node] = true
				nodes = append(nodes, p.Node)
			}
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return diagnostic.Wrap("enqueue.marshal_command", err)
		}
		items = append(items, encoded{c, raw})
		if !seen[c.Node] {
			seen[c.Node] = true
			nodes = append(nodes, c.Node)
		}
		if c.QuickPairing != nil && c.Action == "ensure" {
			hasPairing = true
			for _, node := range []string{c.QuickPairing.Selection.Handoff.Sender, c.QuickPairing.Selection.Handoff.Recipient} {
				active[node] = true
				if !seen[node] {
					seen[node] = true
					nodes = append(nodes, node)
				}
			}
		}
	}
	for _, dep := range dependencies {
		active[dep.Node] = true
		if err := s.validateStageDependency(dep); err != nil {
			return err
		}
		if !seen[dep.Node] {
			seen[dep.Node] = true
			nodes = append(nodes, dep.Node)
		}
	}
	sort.Strings(nodes)
	var err error
	for _, item := range items {
		if err = s.requireCommandSchema(ctx, tx, item.command); err != nil {
			return err
		}
	}
	if hasPairing {
		if err = s.lockHandoffWriter(ctx, tx); err != nil {
			return err
		}
	}
	for _, node := range nodes {
		if active[node] {
			err = s.lockActiveNode(ctx, tx, node)
		} else {
			_, err = tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR NO KEY UPDATE", node)
		}
		if err != nil {
			return diagnostic.Wrap("enqueue.lock_node", err)
		}
	}
	// Existing exact retries reconcile retained jobs, not re-admit effects.
	// Check the chosen dependencies only if this stage has new admissions.
	// All participating nodes are locked, as they are for receipt publication.
	if len(dependencies) != 0 {
		replay, err := exactStageReplay(ctx, tx, commands)
		if err != nil {
			return err
		}
		if !replay {
			for _, dep := range dependencies {
				if err = checkStageDependency(ctx, tx, dep); err != nil {
					return err
				}
			}
		}
	}
	for _, item := range items {
		if item.command.CreationMaterial != nil {
			if err = retainCreationMaterial(ctx, tx, item.command); err != nil {
				return err
			}
		}
		if err = s.enqueueCommandTx(ctx, tx, item.command, item.raw); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) enqueueCommandTx(ctx context.Context, tx pgx.Tx, c protocol.Command, raw []byte) error {
	exists, e := exactRetainedJob(ctx, tx, c)
	if e != nil || exists {
		return e
	}
	for _, use := range commandCleanupUses(c) {
		if e = checkCreationCleanupInFlight(ctx, tx, use.Node, use.Resource); e != nil {
			return e
		}
	}
	var existing string
	if _, e = tx.Exec(ctx, "INSERT INTO resource_authority(node,resource,fence,local_authority) VALUES($1,$2,0,false) ON CONFLICT DO NOTHING", c.Node, c.Resource.Key()); e != nil {
		return diagnostic.Wrap("enqueue.initialize_authority", e)
	}
	var fence int64
	var local bool
	if e = tx.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2 FOR UPDATE", c.Node, c.Resource.Key()).Scan(&fence, &local); e != nil {
		return diagnostic.Wrap("enqueue.lock_authority", e)
	}
	if c.Fence != fence || (local && !c.ReadOnlyOperation()) {
		return diagnostic.Known("enqueue.verify_authority", "conflict", ErrConflict)
	}
	if needsCurrentManagedIntent(c) {
		if e = checkCurrentResourceIntent(ctx, tx, c.Node, c.Resource, c.Fence, true); e != nil {
			return e
		}
	}
	if c.Action == "repair" {
		if e = checkRepairIntent(ctx, tx, c); e != nil {
			return e
		}
	}
	if c.Resource.Route != nil && !c.ReadOnlyOperation() && c.Action != "reconcile" {
		if e = checkCompetingRouteEffects(ctx, tx, c); e != nil {
			return e
		}
	}
	if c.IsRouteTransition() {
		if e = checkRouteTransitionIntent(ctx, tx, c); e != nil {
			return e
		}
	}
	if e = s.checkQuickPairingAdmission(ctx, tx, c); e != nil {
		return e
	}
	// Unique operation ID handles concurrent replay; no duplicate job.
	tag, e := tx.Exec(ctx, "INSERT INTO jobs(id,node,resource,command,fingerprint,state) VALUES($1,$2,$3,$4,$5,'queued') ON CONFLICT(id) DO NOTHING", c.ID, c.Node, c.Resource.Key(), raw, c.Fingerprint())
	if e != nil {
		return diagnostic.Wrap("enqueue.insert_job", e)
	}
	if tag.RowsAffected() == 0 {
		if e = tx.QueryRow(ctx, "SELECT fingerprint FROM jobs WHERE id=$1", c.ID).Scan(&existing); e != nil {
			return diagnostic.Wrap("enqueue.read_replayed_job", e)
		}
		if existing != c.Fingerprint() {
			return diagnostic.Known("enqueue.replay_fingerprint", "conflict", ErrConflict)
		}
	}
	return nil
}
func (s *Store) Poll(ctx context.Context, node string, report protocol.PollRequest) (protocol.PollResult, error) {
	result := protocol.PollResult{Version: protocol.Version, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Commands: []protocol.Command{}, TelemetryKinds: protocol.TelemetryKinds(), TelemetryFeatures: protocol.TelemetryFeatures()}
	if report.Validate() != nil || report.Node != node || report.Epoch != s.epoch || report.WriterGeneration != s.writerGeneration {
		return result, diagnostic.Known("poll.validate", "denied", ErrDenied)
	}
	// A compatible authenticated poll is the opportunity to admit
	// compensation. Failure to qualify optional cleanup cannot prevent
	// the ordinary management contact or independent commands.
	if e := s.admitDeleteForPoll(ctx, node, report.ResourceFeatures); e != nil {
		slog.WarnContext(ctx, "reviewed connection delete unavailable", append([]any{"node", node}, diagnostic.Describe(e).Attrs()...)...)
	}
	if e := s.admitCleanupForPoll(ctx, node, report.ResourceFeatures); e != nil {
		slog.WarnContext(ctx, "automatic creation cleanup unavailable", append([]any{"node", node}, diagnostic.Describe(e).Attrs()...)...)
	}
	adapters := append([]string{}, report.ConfiguredAdapters...)
	sort.Strings(adapters)
	raw, e := json.Marshal(adapters)
	if e != nil {
		return result, diagnostic.Wrap("poll.marshal_inventory", e)
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return result, diagnostic.Wrap("poll.begin", e)
	}
	defer tx.Rollback(ctx)
	// Bind advisory evidence to this authenticated contact in the same
	// statement. A compatible old Agent can omit it; a malformed optional
	// report is not a reason to block independent ordinary management.
	runtimeReport := report.Runtime
	if runtimeReport != nil && runtimeReport.ManagementPaths != nil &&
		(runtimeReport.ManagementPaths.Node != node || runtimeReport.ManagementPaths.Epoch != s.epoch) {
		// A foreign optional selection is not this authenticated contact's
		// route evidence. Ordinary management remains independent.
		sanitized := *runtimeReport
		sanitized.ManagementPaths = nil
		runtimeReport = &sanitized
	}
	if runtimeReport != nil && runtimeReport.Telemetry != nil && runtimeReport.Telemetry.Selection != nil {
		t := runtimeReport.Telemetry.Selection
		if t.Node != node || t.Epoch != s.epoch {
			sanitized := *runtimeReport
			report := runtimeReport.Telemetry.Clone()
			report.Selection = nil
			sanitized.Telemetry = &report
			runtimeReport = &sanitized
		}
	}
	runtimeRaw := encodeAgentRuntime(runtimeReport)
	tag, e := tx.Exec(ctx, "UPDATE nodes SET last_seen=now(),configured_adapters=$2,contact_generation=$3,agent_runtime=CASE WHEN $4::jsonb IS NULL THEN NULL ELSE jsonb_build_object('report',$4::jsonb,'received_at',now(),'writer_generation',$3) END WHERE id=$1 AND enrolled AND NOT revoked AND writer_generation=$3 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$3)", node, raw, s.writerGeneration, runtimeRaw)
	if e != nil {
		return result, diagnostic.Wrap("poll.update_contact", e)
	}
	if tag.RowsAffected() != 1 {
		return result, diagnostic.Known("poll.admit", "denied", ErrDenied)
	}
	if report.AgentUpdate || report.AgentUpdateResolution {
		result.AgentUpdate, e = s.pollAgentUpdate(ctx, tx, node, report.ManagementChanges, report.TelemetryChanges)
		if e != nil {
			return result, e
		}
	}
	if report.ProbeCatalog {
		// Issue an ordered snapshot ticket without waiting for optional catalog
		// acquisition. A small digest confirmation refreshes unchanged reports.
		e = tx.QueryRow(ctx, `UPDATE nodes SET probe_catalog_poll=probe_catalog_poll+1,
  probe_catalog_at=CASE WHEN probe_catalog_digest=$2 AND $2<>'' AND coalesce(probe_catalog->>'writer_generation','')=$3 THEN clock_timestamp() ELSE probe_catalog_at END,
  probe_catalog_seq=CASE WHEN probe_catalog_digest=$2 AND $2<>'' AND coalesce(probe_catalog->>'writer_generation','')=$3 THEN probe_catalog_poll+1 ELSE probe_catalog_seq END
  WHERE id=$1 RETURNING probe_catalog_poll,CASE WHEN probe_catalog_digest=$2 AND $2<>'' AND coalesce(probe_catalog->>'writer_generation','')=$3 THEN probe_catalog_digest ELSE '' END`, node, report.ProbeCatalogDigest, s.writerGeneration).Scan(&result.ProbeCatalogSequence, &result.ProbeCatalogDigest)
		if e != nil {
			return result, diagnostic.Wrap("poll.probe_catalog_ticket", e)
		}
	}
	rows, e := tx.Query(ctx, `SELECT command,cancel_requested FROM jobs WHERE id IN (
 SELECT DISTINCT ON(resource) j.id FROM jobs j WHERE node=$1 AND state IN ('queued','dispatched') AND command->>'action' NOT IN ('path_measure','path_service_measure') AND coalesce(command->>'writer_generation','')=$2 AND (resource NOT LIKE 'probe:%' OR $3) AND (command->>'action'<>'measure' OR resource LIKE 'probe:%' OR $4) AND (command->>'action'<>'repair' OR $5) AND (command->>'action' NOT IN ('route_prepare','route_switch') OR $6) AND (coalesce(command->'route_transition'->>'recovery_sha256','')='' OR $8)
 AND (($9 AND $11=ANY($12::text[]) AND $13=ANY($12::text[]) AND $15=ANY($12::text[]) AND $16=ANY($12::text[]) AND $18=ANY($12::text[]) AND $19=ANY($12::text[]) AND $20=ANY($12::text[]) AND $21=ANY($12::text[]) AND $22=ANY($12::text[]) AND $23=ANY($12::text[]) AND $24=ANY($12::text[]) AND $25=ANY($12::text[])) OR NOT EXISTS (SELECT 1 FROM jobs earlier WHERE earlier.node=j.node AND earlier.resource=j.resource AND earlier.seq<j.seq
   AND earlier.state IN ('queued','dispatched') AND coalesce(earlier.command->>'writer_generation','')=$2
   AND ((NOT $9 AND (earlier.command#>'{resource,route,attachment}' IS NOT NULL OR earlier.command#>'{route_transition,guard,route,attachment}' IS NOT NULL))
     OR (earlier.command#>>'{resource,link,backend}'=$10 AND NOT ($11=ANY($12::text[])))
     OR (earlier.command#>>'{resource,engine}'='frp' AND NOT ($13=ANY($12::text[])))
     OR (earlier.command#>>'{resource,link,backend}'=$14 AND NOT ($15=ANY($12::text[])))
     OR (earlier.command->>'version'=$17 AND NOT ($16=ANY($12::text[])))
 OR (earlier.command->>'version'='3' AND NOT ($18=ANY($12::text[])))
 OR (earlier.command->>'version'='4' AND (NOT ($19=ANY($12::text[])) OR (earlier.command#>'{instance_lifecycle}' IS NOT NULL AND NOT ($18=ANY($12::text[])))))
 OR (earlier.command->>'version'='9' AND (NOT ($25=ANY($12::text[])) OR (earlier.command#>>'{resource,link,backend}'=$14 AND NOT ($15=ANY($12::text[]))) OR (earlier.command#>>'{resource,link,backend}' IN ('ipsec-esp','ipsec-nat-t') AND NOT ($23=ANY($12::text[])))))
 OR (earlier.command->>'version'='8' AND (NOT ($23=ANY($12::text[])) OR (earlier.command#>'{resource,link,carrier}' IS NOT NULL AND NOT ($24=ANY($12::text[]))) OR (earlier.command#>'{stl_tuning}' IS NOT NULL AND NOT ($22=ANY($12::text[]))) OR (earlier.command#>'{instance_lifecycle}' IS NOT NULL AND NOT ($18=ANY($12::text[])))))
 OR (earlier.command->>'version'='7' AND (NOT ($22=ANY($12::text[])) OR NOT ($21=ANY($12::text[])) OR (earlier.command#>'{instance_lifecycle}' IS NOT NULL AND NOT ($18=ANY($12::text[])))))
 OR (earlier.command->>'version'='6' AND (NOT ($21=ANY($12::text[])) OR (earlier.command#>'{instance_lifecycle}' IS NOT NULL AND NOT ($18=ANY($12::text[])))))
 OR (earlier.command->>'version'='5' AND (NOT ($20=ANY($12::text[]))
   OR (earlier.command#>>'{resource,engine}'='backhaul' AND NOT ($19=ANY($12::text[])))
   OR (earlier.command#>>'{resource,engine}'='frp' AND NOT ($16=ANY($12::text[]))
      AND (earlier.command#>'{resource,frp,server,registration}' IS NOT NULL
        OR coalesce(earlier.command#>>'{resource,frp,client,client_id}','')<>''
        OR coalesce(earlier.command#>>'{resource,frp,client,user}','')<>'')))))))
 ORDER BY resource,seq
 ) AND (NOT cancel_requested OR command->>'action'<>'route_switch' OR $7) ORDER BY seq`, node, s.writerGeneration, report.ProbeControl, report.LinkDiagnosis, report.NativeRepair, report.RouteTransition, report.RouteCancellation, report.RouteRecovery, report.TypedRouteAttachment, protocol.STLModeGREFou, protocol.ResourceFeatureGREFou, append([]string{}, report.ResourceFeatures...), protocol.ResourceFeatureFRP, protocol.STLModeWireGuard, protocol.ResourceFeatureSTLWireGuard, protocol.ResourceFeatureFRPRegistration, "2", protocol.ResourceFeatureInstanceLifecycle, protocol.ResourceFeatureBackhaulTransports, protocol.ResourceFeatureCertificateApplication, protocol.ResourceFeatureSTLPlain, protocol.ResourceFeatureSTLTuning, protocol.ResourceFeatureSTLProtected, protocol.ResourceFeatureSTLCarrier, protocol.ResourceFeatureSTLQuickPairing)
	if e != nil {
		return result, diagnostic.Wrap("poll.read_commands", e)
	}
	for rows.Next() {
		var c protocol.Command
		var canceled bool
		if e = rows.Scan(&c, &canceled); e != nil {
			rows.Close()
			return result, diagnostic.Wrap("poll.decode_command", e)
		}
		// Filter after selecting the head of each resource queue: an
		// incompatible typed command must not be overtaken on that resource.
		if (c.UsesTypedAttachment() && !report.TypedRouteAttachment) || !c.ResourceFeatureSupported(report.ResourceFeatures) {
			continue
		}
		result.Commands = append(result.Commands, c)
		if canceled && c.Action == "measure" {
			result.CancelMeasurements = append(result.CancelMeasurements, c.ID)
		}
		if canceled && c.IsRouteTransition() && report.RouteCancellation {
			result.CancelRouteTransitions = append(result.CancelRouteTransitions, c.ID)
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return result, diagnostic.Wrap("poll.iterate_commands", e)
	}
	ready := result.Commands[:0]
	for _, c := range result.Commands {
		if c.CreationMaterial != nil {
			bundle, err := loadCreationMaterial(ctx, tx, c)
			if err != nil {
				// Missing retained material must not rotate the identity
				// or prevent unrelated admitted work from progressing.
				slog.WarnContext(ctx, "selected creation material unavailable", "node", node, "operation", c.ID)
				continue
			}
			if result.CreationMaterials == nil {
				result.CreationMaterials = map[string]protocol.MaterialBundle{}
			}
			result.CreationMaterials[c.ID] = bundle
		}
		ready = append(ready, c)
	}
	result.Commands = ready
	if e = s.pollPathJobs(ctx, tx, node, report, &result); e != nil {
		return result, diagnostic.Wrap("poll.path_workloads", e)
	}
	for _, c := range result.Commands {
		if _, e = tx.Exec(ctx, "UPDATE jobs SET state='dispatched' WHERE id=$1 AND state='queued'", c.ID); e != nil {
			return result, diagnostic.Wrap("poll.dispatch_job", e)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return result, diagnostic.Wrap("poll.commit", err)
	}
	// Advertise only a lightweight opportunity; no idle payload poll,
	// key generation or optional file IO in ordinary management. Failure
	// of this advisory read must not invalidate already committed Jobs.
	if report.ProtectedHandoff {
		e = s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM protected_handoffs WHERE writer_generation=$1 AND sender=$2 AND published_at IS NULL AND canceled_at IS NULL)
         OR EXISTS(SELECT 1 FROM protected_handoffs WHERE writer_generation=$1 AND recipient=$2 AND received_at IS NULL AND canceled_at IS NULL)`, s.writerGeneration, node).Scan(&result.ProtectedHandoffPending)
		if e != nil {
			result.ProtectedHandoffPending = false
		}
	}
	result.SourceAnchor = protocol.SourceAnchor(s.sourceClock.stamp(pollClockScope(node, s.epoch)...))
	return result, nil
}

// Inventory is a historical, authenticated node report, not an admission
// policy. A missing/stale report must not block authorized operations.
func (s *Store) Inventory(ctx context.Context, node string) (protocol.NodeInventory, error) {
	return s.inventoryFrom(ctx, s.db, node)
}

func (s *Store) inventoryFrom(ctx context.Context, reader rowReader, node string) (protocol.NodeInventory, error) {
	out := protocol.NodeInventory{Node: node, ControllerWriterGeneration: s.writerGeneration}
	var raw, runtimeRaw, metadataRaw []byte
	e := reader.QueryRow(ctx, "SELECT enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN configured_adapters END,writer_generation,agent_runtime,"+nodeMetadataJSON+" FROM nodes LEFT JOIN node_metadata m ON m.node=nodes.id WHERE id=$1", node, s.writerGeneration).Scan(&out.Enrolled, &out.Revoked, &out.LastSeen, &raw, &out.WriterGeneration, &runtimeRaw, &metadataRaw)
	if e != nil {
		return out, diagnostic.Wrap("inventory.read_node", e)
	}
	if raw != nil {
		if e = json.Unmarshal(raw, &out.ConfiguredAdapters); e != nil {
			return out, diagnostic.Wrap("inventory.decode_adapters", e)
		}
	}
	out.LastRuntime = decodeAgentRuntime(out, runtimeRaw)
	out.Metadata, e = decodeNodeMetadata(metadataRaw)
	return out, e
}

func updateFence(ctx context.Context, tx pgx.Tx, r protocol.Receipt) error {
	var fence int64
	var local bool
	e := tx.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2", r.Node, r.Resource).Scan(&fence, &local)
	if e == nil && fence == r.CurrentFence && local != r.LocalAuthority {
		return diagnostic.Known("authority.conflicting_fence", "conflict", ErrConflict)
	}
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return diagnostic.Wrap("authority.read_fence", e)
	}
	_, e = tx.Exec(ctx, `INSERT INTO resource_authority(node,resource,fence,local_authority) VALUES($1,$2,$3,$4)
 ON CONFLICT(node,resource) DO UPDATE SET fence=excluded.fence,local_authority=excluded.local_authority
 WHERE resource_authority.fence<excluded.fence`, r.Node, r.Resource, r.CurrentFence, r.LocalAuthority)
	return diagnostic.Wrap("authority.update_fence", e)
}

// Shared normal and recovery progression: only explicit reconciliation
// of an uncertain receipt may replace its historical outcome.
func canAdvanceReceipt(previous, next protocol.Receipt) bool {
	return previous.State == "uncertain" && next.State != "uncertain" &&
		next.CurrentFence == previous.CurrentFence && next.LocalAuthority == previous.LocalAuthority
}

func (s *Store) AcceptReceipt(ctx context.Context, node string, r protocol.Receipt) error {
	if node != r.Node || r.Epoch != s.epoch || r.Validate() != nil {
		return diagnostic.Known("receipt.validate", "denied", ErrDenied)
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return diagnostic.Wrap("receipt.begin", e)
	}
	defer tx.Rollback(ctx)
	if e = s.lockActiveNode(ctx, tx, node); e != nil {
		return diagnostic.Wrap("receipt.lock_node", e)
	}
	var c protocol.Command
	var state string
	var old []byte
	var readyProcess string
	e = tx.QueryRow(ctx, "SELECT command,state,receipt,path_ready_process FROM jobs WHERE id=$1 AND node=$2 FOR UPDATE", r.ID, node).Scan(&c, &state, &old, &readyProcess)
	if errors.Is(e, pgx.ErrNoRows) {
		return diagnostic.Known("receipt.unknown_job", "denied", ErrDenied)
	}
	if e != nil {
		return diagnostic.Wrap("receipt.read_job", e)
	}
	if !r.Match(c) || state == "queued" || r.ValidateFor(c, "remote") != nil {
		return diagnostic.Known("receipt.match_job", "conflict", ErrConflict)
	}
	if len(old) > 0 {
		var previous protocol.Receipt
		if e = json.Unmarshal(old, &previous); e != nil {
			return diagnostic.Wrap("receipt.decode_previous", e)
		}
		if previous.Equal(r) {
			return diagnostic.Wrap("receipt.commit", tx.Commit(ctx))
		}
		// An explicitly reconciled uncertain result may become terminal; no
		// arbitrary rewriting of a verified or rejected receipt is admitted.
		if c.IsPathWorkload() || state != "uncertain" || !canAdvanceReceipt(previous, r) {
			return diagnostic.Known("receipt.conflicting_terminal", "conflict", ErrConflict)
		}
	}
	if c.IsPathWorkload() && r.PathResult != nil && r.PathResult.Outcome == "completed" {
		if !c.Path.IsConnector() {
			if readyProcess != "" && r.PathResult.Process != readyProcess {
				return diagnostic.Known("receipt.path_process", "conflict", ErrConflict)
			}
		} else {
			var peerProcess string
			if err := tx.QueryRow(ctx, "SELECT path_ready_process FROM jobs WHERE id=$1", c.Path.PeerOperationID()).Scan(&peerProcess); err != nil {
				return diagnostic.Wrap("receipt.path_peer", err)
			}
			if !protocol.ValidDigest(peerProcess) || r.PathResult.ReceiverProcess != peerProcess {
				return diagnostic.Known("receipt.path_peer", "conflict", ErrConflict)
			}
		}
		if _, err := evidence.DecodePathReport(*c.Path, c.Epoch, *r.PathResult); err != nil {
			return diagnostic.Known("receipt.path_report", "conflict", ErrConflict)
		}
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return diagnostic.Wrap("receipt.marshal", e)
	}
	if _, e = tx.Exec(ctx, "UPDATE jobs SET state=$2,receipt=$3,finished_at=now() WHERE id=$1", r.ID, r.State, raw); e != nil {
		return diagnostic.Wrap("receipt.update_job", e)
	}
	if c.IsPathWorkload() {
		if _, e = tx.Exec(ctx, "UPDATE jobs SET path_ready_until=NULL WHERE id=$1", r.ID); e != nil {
			return e
		}
		return diagnostic.Wrap("receipt.commit", tx.Commit(ctx))
	}
	if e = updateFence(ctx, tx, r); e != nil {
		return diagnostic.Wrap("receipt.update_authority", e)
	}
	if c.WriterGeneration == s.writerGeneration && r.State == "verified" && r.CurrentFence == c.Fence && !r.LocalAuthority && c.UpdatesDesiredResource() {
		v, e := r.VerifiedResource(c)
		if e != nil {
			return diagnostic.Wrap("receipt.verified_resource", e)
		}
		spec, e := json.Marshal(v)
		if e != nil {
			return diagnostic.Wrap("receipt.marshal_spec", e)
		}
		// Keep newer verified intent if a delayed receipt arrives out of order.
		_, e = tx.Exec(ctx, `INSERT INTO desired(node,resource,spec,present,operation_id,verified_fence) VALUES($1,$2,$3,$4,$5,$6)
  ON CONFLICT(node,resource) DO UPDATE SET spec=excluded.spec,present=excluded.present,operation_id=excluded.operation_id,verified_fence=excluded.verified_fence
  WHERE (SELECT seq FROM jobs WHERE id=desired.operation_id)<(SELECT seq FROM jobs WHERE id=excluded.operation_id)`, node, c.Resource.Key(), spec, r.ManagedConfigurationPresent(c), c.ID, r.CurrentFence)
		if e != nil {
			return diagnostic.Wrap("receipt.update_desired", e)
		}
	}
	return diagnostic.Wrap("receipt.commit", tx.Commit(ctx))
}
func (s *Store) AcceptLocal(ctx context.Context, node string, v protocol.LocalEvidence) error {
	c, r := v.Command, v.Receipt
	if node != c.Node || c.Epoch != s.epoch || c.Validate() != nil || r.ValidateFor(c, "local") != nil || !r.Match(c) {
		return diagnostic.Known("local_evidence.validate", "denied", ErrDenied)
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return diagnostic.Wrap("local_evidence.marshal_command", e)
	}
	receipt, e := json.Marshal(r)
	if e != nil {
		return diagnostic.Wrap("local_evidence.marshal_receipt", e)
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return diagnostic.Wrap("local_evidence.begin", e)
	}
	defer tx.Rollback(ctx)
	if e = s.requireCommandSchema(ctx, tx, c); e != nil {
		return e
	}
	if e = s.lockActiveNode(ctx, tx, node); e != nil {
		return diagnostic.Wrap("local_evidence.lock_node", e)
	}
	var priorC protocol.Command
	var priorR protocol.Receipt
	e = tx.QueryRow(ctx, "SELECT command,receipt FROM local_evidence WHERE node=$1 AND id=$2 FOR UPDATE", node, c.ID).Scan(&priorC, &priorR)
	if e == nil {
		if priorC.Fingerprint() != c.Fingerprint() {
			return diagnostic.Known("local_evidence.fingerprint", "conflict", ErrConflict)
		}
		if priorR.Equal(r) {
			e = tx.Commit(ctx)
			if e == nil {
				s.recordCommandSchema(c)
			}
			return diagnostic.Wrap("local_evidence.commit", e)
		}
		if !canAdvanceReceipt(priorR, r) {
			return diagnostic.Known("local_evidence.conflicting_terminal", "conflict", ErrConflict)
		}
		if _, e = tx.Exec(ctx, "UPDATE local_evidence SET receipt=$3,received_at=now() WHERE node=$1 AND id=$2", node, c.ID, receipt); e != nil {
			return diagnostic.Wrap("local_evidence.update_receipt", e)
		}
	} else if errors.Is(e, pgx.ErrNoRows) {
		if _, e = tx.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) VALUES($1,$2,$3,$4)", node, c.ID, raw, receipt); e != nil {
			return diagnostic.Wrap("local_evidence.insert_receipt", e)
		}
	} else {
		return diagnostic.Wrap("local_evidence.read_existing", e)
	}
	if e = updateFence(ctx, tx, r); e != nil {
		return diagnostic.Wrap("local_evidence.update_authority", e)
	}
	if r.State == "verified" && c.Action == "release" {
		spec, e := json.Marshal(c.Resource)
		if e != nil {
			return diagnostic.Wrap("local_evidence.marshal_spec", e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) VALUES($1,$2,$3,$4,$5,$6)
	  ON CONFLICT(node,resource) DO UPDATE SET fence=excluded.fence,spec=excluded.spec,present=excluded.present,operation_id=excluded.operation_id,received_at=now()
	  WHERE returned_state.fence<excluded.fence`, node, c.Resource.Key(), r.CurrentFence, spec, r.ManagedConfigurationPresent(c), c.ID)
		if e != nil {
			return diagnostic.Wrap("local_evidence.return_authority", e)
		}
	}
	e = tx.Commit(ctx)
	if e == nil {
		s.recordCommandSchema(c)
	}
	return diagnostic.Wrap("local_evidence.commit", e)
}

type Job struct {
	Command         protocol.Command  `json:"command"`
	State           string            `json:"state"`
	Receipt         *protocol.Receipt `json:"receipt,omitempty"`
	CancelRequested bool              `json:"cancel_requested,omitempty"`
}

func (s *Store) Job(ctx context.Context, id string) (Job, error) {
	return readJob(ctx, s.db, id)
}

func readJob(ctx context.Context, reader rowReader, id string) (Job, error) {
	var j Job
	var b []byte
	e := reader.QueryRow(ctx, "SELECT command,state,receipt,cancel_requested FROM jobs WHERE id=$1", id).Scan(&j.Command, &j.State, &b, &j.CancelRequested)
	if e != nil {
		return j, diagnostic.Wrap("job.read", e)
	}
	if len(b) > 0 {
		j.Receipt = &protocol.Receipt{}
		e = json.Unmarshal(b, j.Receipt)
	}
	return j, diagnostic.Wrap("job.decode_receipt", e)
}
func (s *Store) Authority(ctx context.Context, node, resource string) (map[string]any, error) {
	var fence int64
	var local bool
	var returned, desired []byte
	e := s.db.QueryRow(ctx, `SELECT a.fence,a.local_authority,
 (SELECT jsonb_build_object('fence',r.fence,'spec',r.spec,'present',r.present,'operation_id',r.operation_id,'probe_revision',le.receipt->>'probe_revision','desired_lifecycle',le.receipt->>'desired_lifecycle','native_lifecycle',le.receipt->>'native_lifecycle') FROM returned_state r JOIN local_evidence le ON le.node=r.node AND le.id=r.operation_id WHERE r.node=a.node AND r.resource=a.resource),
 (SELECT jsonb_build_object('fence',d.verified_fence,'spec',d.spec,'present',d.present,'operation_id',d.operation_id,'probe_revision',j.receipt->>'probe_revision','desired_lifecycle',j.receipt->>'desired_lifecycle','native_lifecycle',j.receipt->>'native_lifecycle') FROM desired d JOIN jobs j ON j.id=d.operation_id WHERE d.node=a.node AND d.resource=a.resource)
 FROM resource_authority a WHERE a.node=$1 AND a.resource=$2`, node, resource).Scan(&fence, &local, &returned, &desired)
	if e != nil {
		return nil, diagnostic.Wrap("authority.read_state", e)
	}
	out := map[string]any{"node": node, "resource": resource, "fence": fence, "local_authority": local, "epoch": s.epoch, "writer_generation": s.writerGeneration}
	for _, v := range []struct {
		key  string
		data []byte
	}{{"returned_state", returned}, {"central_desired", desired}} {
		if len(v.data) == 0 {
			continue
		}
		var snapshot struct {
			Fence            int64             `json:"fence"`
			Spec             protocol.Resource `json:"spec"`
			Present          bool              `json:"present"`
			Operation        string            `json:"operation_id"`
			ProbeRevision    string            `json:"probe_revision"`
			DesiredLifecycle string            `json:"desired_lifecycle"`
			NativeLifecycle  string            `json:"native_lifecycle"`
		}
		if e = json.Unmarshal(v.data, &snapshot); e != nil {
			return nil, diagnostic.Wrap("authority.decode_state", e)
		}
		state := map[string]any{"fence": snapshot.Fence, "spec": snapshot.Spec, "present": snapshot.Present, "operation_id": snapshot.Operation, "current_fence": snapshot.Fence == fence}
		if snapshot.ProbeRevision != "" {
			state["probe_revision"] = snapshot.ProbeRevision
		}
		if snapshot.DesiredLifecycle != "" {
			state["desired_lifecycle"], state["native_lifecycle"] = snapshot.DesiredLifecycle, snapshot.NativeLifecycle
		}
		out[v.key] = state
	}
	return out, nil
}
func (s *Store) String() string { return fmt.Sprintf("controller %s", s.epoch) }

// Only a committed admission changes the cached durable reader capability.
func (s *Store) recordCommandSchema(c protocol.Command) {
	if c.Version == protocol.CommandCreationMaterialVersion {
		s.creationMaterialSchema.Store(true)
	}
	if c.Version == protocol.CommandCreationCleanupVersion || c.Version == protocol.CommandCreationMaterialVersion {
		s.creationCleanupSchema.Store(true)
	}
	if c.Version == protocol.CommandSTLQuickPairingVersion || c.Version == protocol.CommandNativeConfigurationVersion || c.Version == protocol.CommandCreationCleanupVersion || c.Version == protocol.CommandCreationMaterialVersion {
		s.stlQuickPairingSchema.Store(true)
		s.humanAccessSchema.Store(true)
		s.stlProtectedSchema.Store(true)
		s.stlTuningSchema.Store(true)
		s.stlPlainSchema.Store(true)
		s.certificateApplicationSchema.Store(true)
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.Version == protocol.CommandSTLProtectedVersion {
		s.stlProtectedSchema.Store(true)
		s.stlTuningSchema.Store(true)
		s.stlPlainSchema.Store(true)
		s.certificateApplicationSchema.Store(true)
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.Version == protocol.CommandSTLTuningVersion {
		s.stlTuningSchema.Store(true)
		s.stlPlainSchema.Store(true)
		s.certificateApplicationSchema.Store(true)
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.Version == protocol.CommandSTLPlainVersion {
		s.stlPlainSchema.Store(true)
		s.certificateApplicationSchema.Store(true)
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.Version == protocol.CommandCertificateApplicationVersion {
		s.certificateApplicationSchema.Store(true)
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.Version == protocol.CommandNativeBackhaulVersion {
		s.nativeBackhaulSchema.Store(true)
		s.instanceLifecycleSchema.Store(true)
	} else if c.InstanceLifecycle != nil {
		s.instanceLifecycleSchema.Store(true)
	}
}
