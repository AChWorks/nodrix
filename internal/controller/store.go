package controller

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string
var ErrDenied = errors.New("not authorized")
var ErrConflict = errors.New("operation identity or resource authority conflict")

type Store struct {
	db    *pgxpool.Pool
	epoch string
}

func Open(ctx context.Context, dsn, epoch string) (*Store, error) {
	if !protocol.ValidID(epoch) {
		return nil, errors.New("controller epoch required")
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		return nil, e
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = "public,pg_catalog"
	p, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, e
	}
	s := &Store{p, epoch}
	if e = s.migrate(ctx); e != nil {
		p.Close()
		return nil, e
	}
	return s, nil
}
func (s *Store) Close() { s.db.Close() }
func (s *Store) migrate(ctx context.Context) error {
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	// Migration lock is local to this database; no shared service ownership.
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(481044219)"); e != nil {
		return e
	}
	var identityExists bool
	if e = tx.QueryRow(ctx, "SELECT to_regclass('public.controller_identity') IS NOT NULL").Scan(&identityExists); e != nil {
		return e
	}
	if !identityExists {
		var count int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&count); e != nil {
			return e
		}
		if count != 0 {
			return errors.New("use a dedicated empty NODRIX database; existing foreign tables preserved")
		}
	} else {
		var version int
		if e = tx.QueryRow(ctx, "SELECT schema_version FROM public.controller_identity WHERE singleton").Scan(&version); e != nil {
			return e
		}
		if version != 1 {
			return errors.New("unsupported Controller schema")
		}
	}
	if _, e = tx.Exec(ctx, schema); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO controller_identity(epoch,schema_version) VALUES($1,1) ON CONFLICT(singleton) DO NOTHING", s.epoch); e != nil {
		return e
	}
	var actual string
	if e = tx.QueryRow(ctx, "SELECT epoch FROM controller_identity WHERE singleton").Scan(&actual); e != nil {
		return e
	}
	if actual != s.epoch {
		return errors.New("controller identity does not match durable database; explicit recovery required")
	}
	return tx.Commit(ctx)
}
func (s *Store) Register(ctx context.Context, r protocol.NodeRegistration) error {
	expiry, e := time.Parse(time.RFC3339, r.ExpiresAt)
	if e != nil || !expiry.After(time.Now()) || !protocol.ValidID(r.Node) || !protocol.ValidDigest(r.CertificateSHA256) || !protocol.ValidDigest(r.JoinSHA256) {
		return errors.New("invalid registration or join expiry")
	}
	_, e = s.db.Exec(ctx, "INSERT INTO nodes(id,certificate,join_digest,join_expires) VALUES($1,$2,$3,$4)", r.Node, r.CertificateSHA256, r.JoinSHA256, expiry)
	return e
}
func (s *Store) Join(ctx context.Context, cert string, j protocol.Join) (protocol.JoinResult, error) {
	if j.Version != protocol.Version || j.Epoch != s.epoch || !protocol.ValidID(j.Node) || len(j.Secret) < 32 {
		return protocol.JoinResult{}, ErrDenied
	}
	tag, e := s.db.Exec(ctx, "UPDATE nodes SET enrolled=true,last_seen=now() WHERE id=$1 AND certificate=$2 AND join_digest=$3 AND join_expires>now() AND NOT enrolled AND NOT revoked", j.Node, cert, protocol.Digest([]byte(j.Secret)))
	if e != nil {
		return protocol.JoinResult{}, e
	}
	if tag.RowsAffected() != 1 {
		return protocol.JoinResult{}, ErrDenied
	}
	return protocol.JoinResult{Version: protocol.Version, Node: j.Node, Epoch: s.epoch}, nil
}
func (s *Store) Authenticate(ctx context.Context, cert string) (string, error) {
	var node string
	e := s.db.QueryRow(ctx, "SELECT id FROM nodes WHERE certificate=$1 AND enrolled AND NOT revoked", cert).Scan(&node)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", ErrDenied
	}
	return node, e
}
func (s *Store) Revoke(ctx context.Context, node string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Revocation is the exclusive identity transition. Ordinary
	// management changes non-key fields only and uses NO KEY UPDATE;
	// telemetry holds KEY SHARE until its durable commit.
	var id string
	if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", node).Scan(&id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("unknown node")
		}
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE nodes SET revoked=true WHERE id=$1", node); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Management retains one exclusive writer per node (NO KEY UPDATE is
// self-conflicting and conflicts with Poll's non-key UPDATE). It is
// compatible with telemetry's identity-only KEY SHARE. Revocation
// explicitly takes FOR UPDATE, conflicting with both kinds of admission.
func lockActiveNode(ctx context.Context, tx pgx.Tx, node string) error {
	return lockActiveNodeFor(ctx, tx, node, "FOR NO KEY UPDATE")
}

// Only internal callers select the lock clause; never request data.
func lockActiveNodeFor(ctx context.Context, tx pgx.Tx, node, lock string) error {
	var active bool
	e := tx.QueryRow(ctx, "SELECT enrolled AND NOT revoked FROM nodes WHERE id=$1 "+lock, node).Scan(&active)
	if errors.Is(e, pgx.ErrNoRows) || e == nil && !active {
		return ErrDenied
	}
	return e
}
func (s *Store) Enqueue(ctx context.Context, c protocol.Command, actor string) error {
	c.Actor = actor
	c.Epoch = s.epoch
	c.Version = protocol.Version
	if e := c.Validate(); e != nil {
		return e
	}
	if c.Action == "takeover" || c.Action == "release" {
		return errors.New("local authority operation requires local peer")
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = lockActiveNode(ctx, tx, c.Node); e != nil {
		return e
	}
	var existing string
	e = tx.QueryRow(ctx, "SELECT fingerprint FROM jobs WHERE id=$1", c.ID).Scan(&existing)
	if e == nil {
		if existing != c.Fingerprint() {
			return ErrConflict
		}
		return tx.Commit(ctx)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO resource_authority(node,resource,fence,local_authority) VALUES($1,$2,0,false) ON CONFLICT DO NOTHING", c.Node, c.Resource.Key()); e != nil {
		return e
	}
	var fence int64
	var local bool
	if e = tx.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2 FOR UPDATE", c.Node, c.Resource.Key()).Scan(&fence, &local); e != nil {
		return e
	}
	if c.Fence != fence || (local && c.Action != "inspect") {
		return ErrConflict
	}
	// Unique operation ID handles concurrent replay; no duplicate job.
	tag, e := tx.Exec(ctx, "INSERT INTO jobs(id,node,resource,command,fingerprint,state) VALUES($1,$2,$3,$4,$5,'queued') ON CONFLICT(id) DO NOTHING", c.ID, c.Node, c.Resource.Key(), raw, c.Fingerprint())
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		if e = tx.QueryRow(ctx, "SELECT fingerprint FROM jobs WHERE id=$1", c.ID).Scan(&existing); e != nil {
			return e
		}
		if existing != c.Fingerprint() {
			return ErrConflict
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) Poll(ctx context.Context, node string, report protocol.PollRequest) (protocol.PollResult, error) {
	result := protocol.PollResult{Version: protocol.Version, Epoch: s.epoch, Commands: []protocol.Command{}}
	if report.Validate() != nil || report.Node != node || report.Epoch != s.epoch {
		return result, ErrDenied
	}
	adapters := append([]string{}, report.ConfiguredAdapters...)
	sort.Strings(adapters)
	raw, e := json.Marshal(adapters)
	if e != nil {
		return result, e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return result, e
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, "UPDATE nodes SET last_seen=now(),configured_adapters=$2 WHERE id=$1 AND enrolled AND NOT revoked", node, raw)
	if e != nil {
		return result, e
	}
	if tag.RowsAffected() != 1 {
		return result, ErrDenied
	}
	rows, e := tx.Query(ctx, `SELECT command FROM jobs WHERE id IN (
 SELECT DISTINCT ON(resource) id FROM jobs WHERE node=$1 AND state IN ('queued','dispatched') ORDER BY resource,seq
 ) ORDER BY seq`, node)
	if e != nil {
		return result, e
	}
	for rows.Next() {
		var c protocol.Command
		if e = rows.Scan(&c); e != nil {
			rows.Close()
			return result, e
		}
		result.Commands = append(result.Commands, c)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return result, e
	}
	for _, c := range result.Commands {
		if _, e = tx.Exec(ctx, "UPDATE jobs SET state='dispatched' WHERE id=$1 AND state='queued'", c.ID); e != nil {
			return result, e
		}
	}
	return result, tx.Commit(ctx)
}

// Inventory is a historical, authenticated node report, not an admission
// policy. A missing/stale report must not block authorized operations.
func (s *Store) Inventory(ctx context.Context, node string) (protocol.NodeInventory, error) {
	out := protocol.NodeInventory{Node: node}
	var raw []byte
	e := s.db.QueryRow(ctx, "SELECT enrolled,revoked,last_seen,configured_adapters FROM nodes WHERE id=$1", node).Scan(&out.Enrolled, &out.Revoked, &out.LastSeen, &raw)
	if e != nil {
		return out, e
	}
	if raw != nil {
		e = json.Unmarshal(raw, &out.ConfiguredAdapters)
	}
	return out, e
}

func updateFence(ctx context.Context, tx pgx.Tx, r protocol.Receipt) error {
	var fence int64
	var local bool
	e := tx.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node=$1 AND resource=$2", r.Node, r.Resource).Scan(&fence, &local)
	if e == nil && fence == r.CurrentFence && local != r.LocalAuthority {
		return ErrConflict
	}
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO resource_authority(node,resource,fence,local_authority) VALUES($1,$2,$3,$4)
 ON CONFLICT(node,resource) DO UPDATE SET fence=excluded.fence,local_authority=excluded.local_authority
 WHERE resource_authority.fence<excluded.fence`, r.Node, r.Resource, r.CurrentFence, r.LocalAuthority)
	return e
}
func (s *Store) AcceptReceipt(ctx context.Context, node string, r protocol.Receipt) error {
	if node != r.Node || r.Epoch != s.epoch || r.Validate() != nil {
		return ErrDenied
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = lockActiveNode(ctx, tx, node); e != nil {
		return e
	}
	var c protocol.Command
	var state string
	var old []byte
	e = tx.QueryRow(ctx, "SELECT command,state,receipt FROM jobs WHERE id=$1 AND node=$2 FOR UPDATE", r.ID, node).Scan(&c, &state, &old)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrDenied
	}
	if e != nil {
		return e
	}
	if !r.Match(c) || state == "queued" || r.ValidateFor(c, "remote") != nil {
		return ErrConflict
	}
	if len(old) > 0 {
		var previous protocol.Receipt
		if e = json.Unmarshal(old, &previous); e != nil {
			return e
		}
		if previous == r {
			return tx.Commit(ctx)
		}
		// An explicitly reconciled uncertain result may become terminal; no
		// arbitrary rewriting of a verified or rejected receipt is admitted.
		if state != "uncertain" || r.State == "uncertain" || r.CurrentFence != previous.CurrentFence || r.LocalAuthority != previous.LocalAuthority {
			return ErrConflict
		}
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE jobs SET state=$2,receipt=$3,finished_at=now() WHERE id=$1", r.ID, r.State, raw); e != nil {
		return e
	}
	if e = updateFence(ctx, tx, r); e != nil {
		return e
	}
	if r.State == "verified" && r.CurrentFence == c.Fence && !r.LocalAuthority && (c.Action == "ensure" || c.Action == "adopt" || c.Action == "remove") {
		spec, e := json.Marshal(c.Resource)
		if e != nil {
			return e
		}
		// Keep newer verified intent if a delayed receipt arrives out of order.
		_, e = tx.Exec(ctx, `INSERT INTO desired(node,resource,spec,present,operation_id,verified_fence) VALUES($1,$2,$3,$4,$5,$6)
  ON CONFLICT(node,resource) DO UPDATE SET spec=excluded.spec,present=excluded.present,operation_id=excluded.operation_id,verified_fence=excluded.verified_fence
  WHERE (SELECT seq FROM jobs WHERE id=desired.operation_id)<(SELECT seq FROM jobs WHERE id=excluded.operation_id)`, node, c.Resource.Key(), spec, c.Action != "remove", c.ID, r.CurrentFence)
		if e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) AcceptLocal(ctx context.Context, node string, v protocol.LocalEvidence) error {
	c, r := v.Command, v.Receipt
	if node != c.Node || c.Epoch != s.epoch || c.Validate() != nil || r.ValidateFor(c, "local") != nil || !r.Match(c) {
		return ErrDenied
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	receipt, e := json.Marshal(r)
	if e != nil {
		return e
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = lockActiveNode(ctx, tx, node); e != nil {
		return e
	}
	var priorC protocol.Command
	var priorR protocol.Receipt
	e = tx.QueryRow(ctx, "SELECT command,receipt FROM local_evidence WHERE node=$1 AND id=$2 FOR UPDATE", node, c.ID).Scan(&priorC, &priorR)
	if e == nil {
		if priorC.Fingerprint() != c.Fingerprint() {
			return ErrConflict
		}
		if priorR == r {
			return tx.Commit(ctx)
		}
		if priorR.State != "uncertain" || r.State == "uncertain" || r.CurrentFence != priorR.CurrentFence || r.LocalAuthority != priorR.LocalAuthority {
			return ErrConflict
		}
		if _, e = tx.Exec(ctx, "UPDATE local_evidence SET receipt=$3,received_at=now() WHERE node=$1 AND id=$2", node, c.ID, receipt); e != nil {
			return e
		}
	} else if errors.Is(e, pgx.ErrNoRows) {
		if _, e = tx.Exec(ctx, "INSERT INTO local_evidence(node,id,command,receipt) VALUES($1,$2,$3,$4)", node, c.ID, raw, receipt); e != nil {
			return e
		}
	} else {
		return e
	}
	if e = updateFence(ctx, tx, r); e != nil {
		return e
	}
	if r.State == "verified" && c.Action == "release" {
		spec, e := json.Marshal(c.Resource)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, `INSERT INTO returned_state(node,resource,fence,spec,present,operation_id) VALUES($1,$2,$3,$4,$5,$6)
	  ON CONFLICT(node,resource) DO UPDATE SET fence=excluded.fence,spec=excluded.spec,present=excluded.present,operation_id=excluded.operation_id,received_at=now()
	  WHERE returned_state.fence<excluded.fence`, node, c.Resource.Key(), r.CurrentFence, spec, r.Observed == "present", c.ID)
		if e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}

type Job struct {
	Command protocol.Command  `json:"command"`
	State   string            `json:"state"`
	Receipt *protocol.Receipt `json:"receipt,omitempty"`
}

func (s *Store) Job(ctx context.Context, id string) (Job, error) {
	var j Job
	var b []byte
	e := s.db.QueryRow(ctx, "SELECT command,state,receipt FROM jobs WHERE id=$1", id).Scan(&j.Command, &j.State, &b)
	if e != nil {
		return j, e
	}
	if len(b) > 0 {
		j.Receipt = &protocol.Receipt{}
		e = json.Unmarshal(b, j.Receipt)
	}
	return j, e
}
func (s *Store) Authority(ctx context.Context, node, resource string) (map[string]any, error) {
	var fence int64
	var local bool
	var returned, desired []byte
	e := s.db.QueryRow(ctx, `SELECT a.fence,a.local_authority,
 (SELECT jsonb_build_object('fence',r.fence,'spec',r.spec,'present',r.present,'operation_id',r.operation_id) FROM returned_state r WHERE r.node=a.node AND r.resource=a.resource),
 (SELECT jsonb_build_object('fence',d.verified_fence,'spec',d.spec,'present',d.present,'operation_id',d.operation_id) FROM desired d WHERE d.node=a.node AND d.resource=a.resource)
 FROM resource_authority a WHERE a.node=$1 AND a.resource=$2`, node, resource).Scan(&fence, &local, &returned, &desired)
	if e != nil {
		return nil, e
	}
	out := map[string]any{"node": node, "resource": resource, "fence": fence, "local_authority": local}
	for _, v := range []struct {
		key  string
		data []byte
	}{{"returned_state", returned}, {"central_desired", desired}} {
		if len(v.data) == 0 {
			continue
		}
		var snapshot struct {
			Fence     int64             `json:"fence"`
			Spec      protocol.Resource `json:"spec"`
			Present   bool              `json:"present"`
			Operation string            `json:"operation_id"`
		}
		if e = json.Unmarshal(v.data, &snapshot); e != nil {
			return nil, e
		}
		out[v.key] = map[string]any{"fence": snapshot.Fence, "spec": snapshot.Spec, "present": snapshot.Present, "operation_id": snapshot.Operation, "current_fence": snapshot.Fence == fence}
	}
	return out, nil
}
func (s *Store) String() string { return fmt.Sprintf("controller %s", s.epoch) }
