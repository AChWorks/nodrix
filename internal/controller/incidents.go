package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Historical Controller operations, available through the owner-local
// explicit reconciliation surface. Not a scheduler, alert admission
// policy or authority to perform external effects.
type IncidentPolicy struct {
	ID, Revision string
	Threshold    evidence.ThresholdPolicy
}

type incidentDefinition struct {
	Node, Epoch, Resource, CPU string
	Interface                  []byte // preserve exact native name, including non-UTF-8
	Counter                    evidence.CounterMetric
	Threshold                  evidence.ThresholdPolicy
	ProbeHealth                *ProbeHealthRule `json:",omitempty"`
}
type incidentDomain struct {
	Boot, Mount, Time, Network []byte
	Mode                       string `json:",omitempty"`
}
type incidentScope struct {
	policy        IncidentPolicy
	definition    incidentDefinition
	domain        incidentDomain
	origin, until int64
	receiptAge    time.Duration
}

type IncidentReconciliation struct {
	DomainKey  string
	SnapshotAt time.Time
	Checkpoint IncidentCheckpoint
	// Only newly committed historical transitions; durable replay uses
	// ReadIncidentTransitions, including after a lost commit response.
	Transitions                                []IncidentTransition
	Processed, ReplayedOrOlder, IgnoredOverlap int
	AnchorStatus, Coverage                     string
	PendingInvalidated                         bool
	LastProcessedReceipt                       evidence.ReceiptFreshness
	SourceFreshness                            string // no qualified cross-clock source-age oracle
}

// IncidentRequest supplies one independently committed historical policy.
// Batches share only their immutable evidence snapshot, never write authority.
type IncidentRequest[M any] struct {
	Policy        IncidentPolicy
	Metric        M
	ReceiptMaxAge time.Duration
}

// IncidentBatchResult corresponds to the request at the same input index.
// An error does not roll back another successful policy. An uncertain
// commit response is reconciled through the existing durable cursor.
type IncidentBatchResult struct {
	Reconciliation IncidentReconciliation
	Err            error
}

func (s *Store) ReconcileLinkIncidents(ctx context.Context, policy IncidentPolicy, q CounterHistoryQuery, metric evidence.CounterMetric, receiptAge time.Duration) (IncidentReconciliation, error) {
	v := s.ReconcileLinkIncidentBatch(ctx, q, []IncidentRequest[evidence.CounterMetric]{{Policy: policy, Metric: metric, ReceiptMaxAge: receiptAge}})[0]
	return v.Reconciliation, v.Err
}

func (s *Store) ReconcileNodeIncidents(ctx context.Context, policy IncidentPolicy, q NodeResourceHistoryQuery, metric evidence.NodeIntervalMetric, receiptAge time.Duration) (IncidentReconciliation, error) {
	v := s.ReconcileNodeIncidentBatch(ctx, q, []IncidentRequest[evidence.NodeIntervalMetric]{{Policy: policy, Metric: metric, ReceiptMaxAge: receiptAge}})[0]
	return v.Reconciliation, v.Err
}

type incidentEvaluator[M any] func(context.Context, M, evidence.ThresholdPolicy) (evidence.IncidentEvidence, error)
type incidentBatchReader[M any] func(context.Context, []M) (incidentEvaluator[M], time.Time, error)

func (s *Store) ReconcileLinkIncidentBatch(ctx context.Context, q CounterHistoryQuery, requests []IncidentRequest[evidence.CounterMetric]) []IncidentBatchResult {
	r := q.Range
	return reconcileIncidentBatch(ctx, s, q.Node, requests, func(req IncidentRequest[evidence.CounterMetric]) (incidentScope, error) {
		if err := r.Validate(); err != nil {
			return incidentScope{}, diagnostic.Known("incident.validate_link_range", "validation", err)
		}
		if !protocol.ValidID(q.Node) || protocol.TelemetryKind(q.Resource) != protocol.TelemetrySTL {
			return incidentScope{}, errHistoryQuery
		}
		if err := req.Metric.ValidateLink(); err != nil {
			return incidentScope{}, diagnostic.Known("incident.validate_link_metric", "validation", err)
		}
		return incidentScope{policy: req.Policy,
			definition: incidentDefinition{Node: q.Node, Epoch: s.epoch, Resource: q.Resource, Counter: req.Metric, Threshold: req.Policy.Threshold},
			domain:     incidentDomain{Boot: []byte(r.BootID), Network: []byte(r.NetworkNamespace)},
			origin:     r.FromNS, until: r.UntilNS, receiptAge: req.ReceiptMaxAge}, nil
	}, func(ctx context.Context, _ []evidence.CounterMetric) (incidentEvaluator[evidence.CounterMetric], time.Time, error) {
		h, err := s.ReadCounterHistory(ctx, q)
		if err != nil {
			return nil, time.Time{}, err
		}
		return h.qualified.IncidentEvidence, h.snapshotAt, nil
	})
}

func (s *Store) ReconcileNodeIncidentBatch(ctx context.Context, q NodeResourceHistoryQuery, requests []IncidentRequest[evidence.NodeIntervalMetric]) []IncidentBatchResult {
	if q.Range != nil {
		r := q.Range.Clone()
		q.Range = &r
	}
	return reconcileIncidentBatch(ctx, s, q.Node, requests, func(req IncidentRequest[evidence.NodeIntervalMetric]) (incidentScope, error) {
		if q.Range == nil {
			return incidentScope{}, diagnostic.Known("incident.validate_node_range", "validation", errors.New("native interval range required"))
		}
		if !protocol.ValidID(q.Node) {
			return incidentScope{}, errHistoryQuery
		}
		r, metric := *q.Range, req.Metric
		if err := metric.Validate(r); err != nil {
			return incidentScope{}, diagnostic.Known("incident.validate_node_metric", "validation", err)
		}
		// CPU identity never depends on the selected network namespace
		// or interfaces. Other interface selections never split a policy.
		network := []byte("")
		if metric.CPU == "" {
			network = []byte(r.NetworkNamespace)
		}
		return incidentScope{policy: req.Policy,
			definition: incidentDefinition{Node: q.Node, Epoch: s.epoch, Resource: protocol.TelemetryNodeResource,
				CPU: metric.CPU, Interface: []byte(metric.Interface), Counter: metric.Counter, Threshold: req.Policy.Threshold},
			domain: incidentDomain{Boot: []byte(r.BootID), Mount: []byte(r.MountNamespace), Time: []byte(r.TimeNamespace), Network: network},
			origin: r.FromNS, until: r.UntilNS, receiptAge: req.ReceiptMaxAge}, nil
	}, func(ctx context.Context, metrics []evidence.NodeIntervalMetric) (incidentEvaluator[evidence.NodeIntervalMetric], time.Time, error) {
		// One qualification for the exact common native range and the
		// union of requested active interfaces. CPU and network windows
		// are independent; no extra interfaces are derived.
		r := *q.Range
		r.Interfaces = nil
		seen := map[string]bool{}
		for _, m := range metrics {
			if m.CPU == "" && !seen[m.Interface] {
				seen[m.Interface] = true
				r.Interfaces = append(r.Interfaces, m.Interface)
			}
		}
		if len(r.Interfaces) == 0 {
			r.NetworkNamespace = ""
		}
		h, err := s.ReadNodeResourceHistory(ctx, NodeResourceHistoryQuery{Node: q.Node, Range: &r})
		if err != nil {
			return nil, time.Time{}, err
		}
		return h.qualified.IncidentEvidence, h.snapshotAt, nil
	})
}

type incidentPlan struct {
	scope              incidentScope
	key, fingerprint   string
	definition, domain []byte
	loaded             incidentLoad
}

func (p incidentPlan) obsolete() bool {
	// The committed watermark is the last processed native endpoint,
	// not the maximum previously requested horizon.
	return p.loaded.checkpoint.Last != nil && p.scope.until < p.loaded.checkpoint.Last.To.Window.EndNS
}

func (s *Store) incidentSnapshotClock(ctx context.Context, node string) (time.Time, error) {
	var snapshot time.Time
	// Preserve existence checking and the same Controller database
	// clock without reading or validating unrelated raw history.
	err := s.db.QueryRow(ctx, "SELECT clock_timestamp() FROM nodes WHERE id=$1", node).Scan(&snapshot)
	return snapshot, diagnostic.Wrap("counter_history.read_node", err)
}

// Load every optimistic checkpoint before opening the shared snapshot.
// Each commit independently checks its original version; no stale snapshot
// can overwrite a concurrent newer result. No batch-wide write lock.
func reconcileIncidentBatch[M any](ctx context.Context, s *Store, node string, requests []IncidentRequest[M], scopeFor func(IncidentRequest[M]) (incidentScope, error), read incidentBatchReader[M]) []IncidentBatchResult {
	out := make([]IncidentBatchResult, len(requests))
	plans := make([]incidentPlan, len(requests))
	var active []M
	obsolete := false
	for i, req := range requests {
		if err := ctx.Err(); err != nil {
			out[i].Err = err
			continue
		}
		scope, err := scopeFor(req)
		if err == nil {
			plans[i], err = s.prepareIncident(ctx, scope)
		}
		if err != nil {
			out[i].Err = err
			continue
		}
		if plans[i].obsolete() {
			obsolete = true
		} else {
			active = append(active, req.Metric)
		}
	}
	var evaluate incidentEvaluator[M]
	var snapshot time.Time
	var readErr, clockErr error
	if len(active) > 0 {
		evaluate, snapshot, readErr = read(ctx, active)
	}
	// Obsolete requests do not depend on retained evidence, even if an
	// unrelated active evaluation cannot read it. They still need a
	// valid node and database-clock receipt assessment.
	if obsolete && (len(active) == 0 || readErr != nil) {
		snapshot, clockErr = s.incidentSnapshotClock(ctx, node)
	}
	for i, req := range requests {
		if out[i].Err != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			out[i].Err = err
			continue
		}
		plan := plans[i]
		if plan.obsolete() {
			if clockErr != nil {
				out[i].Err = diagnostic.Wrap("incident.read_evidence", clockErr)
				continue
			}
			v := plan.result(snapshot)
			v.Coverage, v.AnchorStatus = "horizon_behind_checkpoint", "not_reconciled"
			out[i].Reconciliation, out[i].Err = assessIncidentReceipt(v, plan.scope.receiptAge)
			continue
		}
		if readErr != nil {
			out[i].Err = diagnostic.Wrap("incident.read_evidence", readErr)
			continue
		}
		v, err := evaluate(ctx, req.Metric, req.Policy.Threshold)
		if err != nil {
			out[i].Err = diagnostic.Wrap("incident.read_evidence", err)
			continue
		}
		out[i].Reconciliation, out[i].Err = s.finishIncident(ctx, plan, v, snapshot)
	}
	return out
}

// PostgreSQL text identities cannot contain NUL or invalid UTF-8. No
// arbitrary fleet, policy count, observation or history limit is added.
func incidentText(s string) bool {
	return s != "" && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

type incidentLoad struct {
	exists     bool
	version    int64
	checkpoint IncidentCheckpoint
}

func (s *Store) loadIncident(ctx context.Context, scope incidentScope, key, fingerprint string) (incidentLoad, error) {
	var out incidentLoad
	var actual string
	var origin int64
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT p.fingerprint,COALESCE(d.origin_ns,-1),COALESCE(d.version,0),COALESCE(d.checkpoint,convert_to('{}','UTF8'))
FROM incident_policy_revisions p LEFT JOIN incident_domains d
ON d.policy_id=p.policy_id AND d.revision=p.revision AND d.domain_key=$3
WHERE p.policy_id=$1 AND p.revision=$2`, scope.policy.ID, scope.policy.Revision, key).Scan(&actual, &origin, &out.version, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return incidentLoad{}, diagnostic.Wrap("incident.read_checkpoint", err)
	}
	if actual != fingerprint || (origin >= 0 && origin != scope.origin) {
		return incidentLoad{}, diagnostic.Known("incident.verify_revision", "conflict", ErrConflict)
	}
	out.exists = true
	if err = json.Unmarshal(raw, &out.checkpoint); err != nil {
		return incidentLoad{}, diagnostic.Wrap("incident.decode_checkpoint", err)
	}
	return out, nil
}

func (s *Store) prepareIncident(ctx context.Context, scope incidentScope) (incidentPlan, error) {
	if !incidentText(scope.policy.ID) || !incidentText(scope.policy.Revision) ||
		!incidentText(scope.policy.Threshold.Severity) || scope.receiptAge <= 0 {
		return incidentPlan{}, diagnostic.Known("incident.validate_policy", "validation", errors.New("policy identity, revision, valid severity text and positive receipt-age assessment required"))
	}
	if err := scope.policy.Threshold.Validate(); err != nil {
		return incidentPlan{}, diagnostic.Known("incident.validate_threshold", "validation", err)
	}
	return s.prepareIncidentIdentity(ctx, scope)
}

// Historical interval evaluation and sampled probe policies share the
// immutable revision, optimistic checkpoint and durable writer boundary.
func (s *Store) prepareIncidentIdentity(ctx context.Context, scope incidentScope) (incidentPlan, error) {
	definition, err := json.Marshal(scope.definition)
	if err != nil {
		return incidentPlan{}, diagnostic.Wrap("incident.encode_definition", err)
	}
	domain, err := json.Marshal(scope.domain)
	if err != nil {
		return incidentPlan{}, diagnostic.Wrap("incident.encode_domain", err)
	}
	key, fingerprint := protocol.Digest(domain), protocol.Digest(definition)
	// Read the optimistic version BEFORE the retained snapshot. A later
	// reconciliation cannot commit older derived state after a newer
	// snapshot, even if that newer evaluation had no transitions.
	loaded, err := s.loadIncident(ctx, scope, key, fingerprint)
	if err != nil {
		return incidentPlan{}, err
	}
	return incidentPlan{scope: scope, key: key, fingerprint: fingerprint, definition: definition, domain: domain, loaded: loaded}, nil
}

func (p incidentPlan) result(snapshot time.Time) IncidentReconciliation {
	return IncidentReconciliation{DomainKey: p.key, SnapshotAt: snapshot, Checkpoint: p.loaded.checkpoint, Transitions: []IncidentTransition{}, SourceFreshness: "unknown"}
}

func (s *Store) finishIncident(ctx context.Context, plan incidentPlan, v evidence.IncidentEvidence, snapshot time.Time) (IncidentReconciliation, error) {
	scope, key, loaded := plan.scope, plan.key, plan.loaded
	out := plan.result(snapshot)
	advanced, err := advanceIncidents(ctx, loaded.checkpoint, v, scope.policy.Threshold, snapshot, func(run IncidentRun) string {
		var scratch [1024]byte
		data := appendIncidentString(scratch[:0], "nodrix-incident-v1")
		data = appendIncidentString(data, scope.policy.ID)
		data = appendIncidentString(data, scope.policy.Revision)
		data = appendIncidentString(data, key)
		data = appendIncidentEndpoint(data, run.First)
		data = appendIncidentEndpoint(data, run.Last)
		return incidentDigest(data)
	})
	if err != nil {
		return IncidentReconciliation{}, diagnostic.Wrap("incident.advance", err)
	}
	out.Checkpoint, out.Transitions = advanced.Checkpoint, advanced.Transitions
	out.Processed, out.ReplayedOrOlder, out.IgnoredOverlap = advanced.Processed, advanced.ReplayedOrOlder, advanced.IgnoredOverlap
	out.AnchorStatus, out.PendingInvalidated = advanced.AnchorStatus, advanced.PendingInvalidated
	switch {
	case out.Checkpoint.Last == nil:
		out.Coverage = "no_qualified_interval"
	case out.Checkpoint.AnchorLost:
		out.Coverage = "continuity_unconfirmed"
	case scope.until > out.Checkpoint.Last.To.Window.EndNS:
		out.Coverage = "unobserved_tail"
	case out.Processed == 0 && out.AnchorStatus == "prefix_not_retained":
		out.Coverage = "anchor_only_prefix_not_retained"
	case out.Checkpoint.Last.State == "unknown":
		out.Coverage = "threshold_uncertain"
	default:
		out.Coverage = "qualified_interval_at_horizon"
	}
	out, err = assessIncidentReceipt(out, scope.receiptAge)
	if err != nil {
		return IncidentReconciliation{}, err
	}
	if err = s.commitIncidents(ctx, scope, key, plan.fingerprint, plan.definition, plan.domain, loaded, advanced); err != nil {
		return IncidentReconciliation{}, err
	}
	return out, nil
}

func assessIncidentReceipt(out IncidentReconciliation, maxAge time.Duration) (IncidentReconciliation, error) {
	var received time.Time
	if out.Checkpoint.Last != nil {
		received = out.Checkpoint.Last.To.Reference.ReceivedAt
	}
	var err error
	out.LastProcessedReceipt, err = evidence.AssessReceiptFreshness(received, out.SnapshotAt, maxAge)
	if err != nil {
		return IncidentReconciliation{}, diagnostic.Wrap("incident.assess_receipt", err)
	}
	return out, nil
}

func (s *Store) commitIncidents(ctx context.Context, scope incidentScope, key, fingerprint string, definition, domain []byte, loaded incidentLoad, advanced incidentAdvance, alerts ...alertAdmission) error {
	raw, err := json.Marshal(advanced.Checkpoint)
	if err != nil {
		return diagnostic.Wrap("incident.encode_checkpoint", err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return diagnostic.Wrap("incident.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = requireDurableCommit(ctx, tx); err != nil {
		return diagnostic.Wrap("incident.durable_commit", err)
	}
	// Historical decisions are durable Controller writes too. Preserve
	// the current writer fence across the transaction without locking
	// unrelated nodes or holding the lock while reading native history.
	var writer string
	if err = tx.QueryRow(ctx, "SELECT writer_generation FROM controller_identity WHERE singleton FOR SHARE").Scan(&writer); err != nil {
		return diagnostic.Wrap("incident.writer", err)
	}
	if writer != s.writerGeneration {
		return diagnostic.Known("incident.writer", "conflict", ErrConflict)
	}
	if rule := scope.definition.ProbeHealth; rule != nil && rule.Connection != nil && advanced.Checkpoint.Probe.State != "unknown" {
		if err = s.fenceIncidentPath(ctx, tx, *rule.Connection); err != nil {
			return err
		}
	}
	id, rev := scope.policy.ID, scope.policy.Revision
	if !loaded.exists {
		if _, err = tx.Exec(ctx, `INSERT INTO incident_policy_revisions(policy_id,revision,definition,fingerprint) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, id, rev, definition, fingerprint); err != nil {
			return diagnostic.Wrap("incident.insert_revision", err)
		}
		var actual string
		if err = tx.QueryRow(ctx, `SELECT fingerprint FROM incident_policy_revisions WHERE policy_id=$1 AND revision=$2`, id, rev).Scan(&actual); err != nil {
			return diagnostic.Wrap("incident.read_revision", err)
		}
		if actual != fingerprint {
			return diagnostic.Known("incident.verify_revision", "conflict", ErrConflict)
		}
	}
	if loaded.version == 0 {
		if _, err = tx.Exec(ctx, `INSERT INTO incident_domains(policy_id,revision,domain_key,native_scope,origin_ns,checkpoint) VALUES($1,$2,$3,$4,$5,convert_to('{}','UTF8')) ON CONFLICT DO NOTHING`, id, rev, key, domain, scope.origin); err != nil {
			return diagnostic.Wrap("incident.insert_domain", err)
		}
	}
	var version, origin int64
	if err = tx.QueryRow(ctx, `SELECT version,origin_ns FROM incident_domains WHERE policy_id=$1 AND revision=$2 AND domain_key=$3 FOR UPDATE`, id, rev, key).Scan(&version, &origin); err != nil {
		return diagnostic.Wrap("incident.lock_checkpoint", err)
	}
	if version != loaded.version || origin != scope.origin {
		return diagnostic.Known("incident.concurrent_checkpoint", "conflict", ErrConflict)
	}
	if len(advanced.Transitions) > 0 {
		count, err := tx.CopyFrom(ctx, pgx.Identifier{"incident_transitions"}, []string{"policy_id", "revision", "domain_key", "sequence", "event"},
			pgx.CopyFromSlice(len(advanced.Transitions), func(i int) ([]any, error) {
				event := advanced.Transitions[i]
				payload, err := json.Marshal(event)
				if err != nil {
					return nil, err
				}
				return []any{id, rev, key, event.Sequence, payload}, nil
			}))
		if err != nil {
			return diagnostic.Wrap("incident.append_transitions", err)
		}
		if count != int64(len(advanced.Transitions)) {
			return diagnostic.Known("incident.verify_transition_count", "integrity", errors.New("incident transition count mismatch"))
		}
	}
	// Only configured sampled evaluation can supply new effect admission.
	// Transition foreign keys and checkpoint are in this same transaction.
	if err = s.insertAlerts(ctx, tx, alerts); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE incident_domains SET version=version+1,checkpoint=$4 WHERE policy_id=$1 AND revision=$2 AND domain_key=$3`, id, rev, key, raw); err != nil {
		return diagnostic.Wrap("incident.write_checkpoint", err)
	}
	return diagnostic.Wrap("incident.commit", tx.Commit(ctx))
}

// ReadIncidentTransitions uses a per-domain commit-ordered cursor. It
// exposes transition records with their evidence mode; it does not queue
// notifications. Page size is a caller-selected read budget, not a
// retention, history or product limit.
func (s *Store) ReadIncidentTransitions(ctx context.Context, policyID, revision, domainKey string, after int64, pageSize int) ([]IncidentTransition, error) {
	if !incidentText(policyID) || !incidentText(revision) || !protocol.ValidDigest(domainKey) || after < 0 || pageSize <= 0 {
		return nil, diagnostic.Known("incident.validate_page", "validation", errors.New("valid scope, nonnegative cursor and positive page size required"))
	}
	return readIncidentTransitions(ctx, s.db, policyID, revision, domainKey, after, pageSize)
}

func readIncidentTransitions(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, policyID, revision, domainKey string, after int64, pageSize int) ([]IncidentTransition, error) {
	rows, err := q.Query(ctx, `SELECT sequence,event FROM incident_transitions WHERE policy_id=$1 AND revision=$2 AND domain_key=$3 AND sequence>$4 ORDER BY sequence LIMIT $5`, policyID, revision, domainKey, after, pageSize)
	if err != nil {
		return nil, diagnostic.Wrap("incident.query_transitions", err)
	}
	defer rows.Close()
	out := []IncidentTransition{}
	for rows.Next() {
		var event IncidentTransition
		var payload []byte
		if err = rows.Scan(&event.Sequence, &payload); err != nil {
			return nil, diagnostic.Wrap("incident.scan_transition", err)
		}
		if err = json.Unmarshal(payload, &event); err != nil {
			return nil, diagnostic.Wrap("incident.decode_transition", err)
		}
		out = append(out, event)
	}
	if err = rows.Err(); err != nil {
		return nil, diagnostic.Wrap("incident.iterate_transitions", err)
	}
	return out, ctx.Err()
}
