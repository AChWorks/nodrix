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

// These are internal Controller operations, not a public API, scheduler,
// alert admission policy or authority to perform external effects.
type IncidentPolicy struct {
	ID, Revision string
	Threshold    evidence.ThresholdPolicy
}

type incidentDefinition struct {
	Node, Epoch, Resource, CPU string
	Interface                  []byte // preserve exact native name, including non-UTF-8
	Counter                    evidence.CounterMetric
	Threshold                  evidence.ThresholdPolicy
}
type incidentDomain struct {
	Boot, Mount, Time, Network []byte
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

type incidentReader func(context.Context) (evidence.IncidentEvidence, time.Time, error)

func (s *Store) ReconcileLinkIncidents(ctx context.Context, policy IncidentPolicy, q CounterHistoryQuery, metric evidence.CounterMetric, receiptAge time.Duration) (IncidentReconciliation, error) {
	if err := q.Range.Validate(); err != nil {
		return IncidentReconciliation{}, diagnostic.Known("incident.validate_link_range", "validation", err)
	}
	r := q.Range
	scope := incidentScope{policy: policy,
		definition: incidentDefinition{Node: q.Node, Epoch: s.epoch, Resource: q.Resource, Counter: metric, Threshold: policy.Threshold},
		domain:     incidentDomain{Boot: []byte(r.BootID), Network: []byte(r.NetworkNamespace)},
		origin:     r.FromNS, until: r.UntilNS, receiptAge: receiptAge}
	return s.reconcileIncidents(ctx, scope, func(ctx context.Context) (evidence.IncidentEvidence, time.Time, error) {
		h, err := s.ReadCounterHistory(ctx, q)
		if err != nil {
			return evidence.IncidentEvidence{}, time.Time{}, err
		}
		v, err := h.qualified.IncidentEvidence(ctx, metric, policy.Threshold)
		return v, h.snapshotAt, err
	})
}

func (s *Store) ReconcileNodeIncidents(ctx context.Context, policy IncidentPolicy, q NodeResourceHistoryQuery, metric evidence.NodeIntervalMetric, receiptAge time.Duration) (IncidentReconciliation, error) {
	if q.Range == nil {
		return IncidentReconciliation{}, diagnostic.Known("incident.validate_node_range", "validation", errors.New("native interval range required"))
	}
	r := q.Range.Clone()
	if err := metric.Validate(r); err != nil {
		return IncidentReconciliation{}, diagnostic.Known("incident.validate_node_metric", "validation", err)
	}
	// Only the selected metric participates in the durable policy.
	// Other requested interfaces and the network domain of a CPU
	// metric cannot split its identity or require additional rollups.
	if metric.CPU != "" {
		r.Interfaces, r.NetworkNamespace = nil, ""
	} else {
		r.Interfaces = []string{metric.Interface}
	}
	q.Range = &r
	scope := incidentScope{policy: policy,
		definition: incidentDefinition{Node: q.Node, Epoch: s.epoch, Resource: protocol.TelemetryNodeResource,
			CPU: metric.CPU, Interface: []byte(metric.Interface), Counter: metric.Counter, Threshold: policy.Threshold},
		domain: incidentDomain{Boot: []byte(r.BootID), Mount: []byte(r.MountNamespace), Time: []byte(r.TimeNamespace), Network: []byte(r.NetworkNamespace)},
		origin: r.FromNS, until: r.UntilNS, receiptAge: receiptAge}
	return s.reconcileIncidents(ctx, scope, func(ctx context.Context) (evidence.IncidentEvidence, time.Time, error) {
		h, err := s.ReadNodeResourceHistory(ctx, q)
		if err != nil {
			return evidence.IncidentEvidence{}, time.Time{}, err
		}
		v, err := h.qualified.IncidentEvidence(ctx, metric, policy.Threshold)
		return v, h.snapshotAt, err
	})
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

func (s *Store) reconcileIncidents(ctx context.Context, scope incidentScope, read incidentReader) (IncidentReconciliation, error) {
	if !incidentText(scope.policy.ID) || !incidentText(scope.policy.Revision) ||
		!incidentText(scope.policy.Threshold.Severity) || scope.receiptAge <= 0 {
		return IncidentReconciliation{}, diagnostic.Known("incident.validate_policy", "validation", errors.New("policy identity, revision, valid severity text and positive receipt-age assessment required"))
	}
	if err := scope.policy.Threshold.Validate(); err != nil {
		return IncidentReconciliation{}, diagnostic.Known("incident.validate_threshold", "validation", err)
	}
	definition, err := json.Marshal(scope.definition)
	if err != nil {
		return IncidentReconciliation{}, diagnostic.Wrap("incident.encode_definition", err)
	}
	domain, err := json.Marshal(scope.domain)
	if err != nil {
		return IncidentReconciliation{}, diagnostic.Wrap("incident.encode_domain", err)
	}
	key, fingerprint := protocol.Digest(domain), protocol.Digest(definition)
	// Read the optimistic version BEFORE the retained snapshot. A later
	// reconciliation cannot commit older derived state after a newer
	// snapshot, even if that newer evaluation had no transitions.
	loaded, err := s.loadIncident(ctx, scope, key, fingerprint)
	if err != nil {
		return IncidentReconciliation{}, err
	}
	v, snapshot, err := read(ctx)
	if err != nil {
		return IncidentReconciliation{}, diagnostic.Wrap("incident.read_evidence", err)
	}
	out := IncidentReconciliation{DomainKey: key, SnapshotAt: snapshot, Checkpoint: loaded.checkpoint, Transitions: []IncidentTransition{}, SourceFreshness: "unknown"}
	if loaded.checkpoint.Last != nil && scope.until < loaded.checkpoint.Last.To.Window.EndNS {
		// Delayed requests are harmless no-ops. Retrospective analytical
		// reads remain available for any historical range.
		out.Coverage = "horizon_behind_checkpoint"
		out.AnchorStatus = "not_reconciled"
		return assessIncidentReceipt(out, scope.receiptAge)
	}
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
	if err = s.commitIncidents(ctx, scope, key, fingerprint, definition, domain, loaded, advanced); err != nil {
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

func (s *Store) commitIncidents(ctx context.Context, scope incidentScope, key, fingerprint string, definition, domain []byte, loaded incidentLoad, advanced incidentAdvance) error {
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
	if _, err = tx.Exec(ctx, `UPDATE incident_domains SET version=version+1,checkpoint=$4 WHERE policy_id=$1 AND revision=$2 AND domain_key=$3`, id, rev, key, raw); err != nil {
		return diagnostic.Wrap("incident.write_checkpoint", err)
	}
	return diagnostic.Wrap("incident.commit", tx.Commit(ctx))
}

// ReadIncidentTransitions uses a per-domain commit-ordered cursor. It
// exposes historical transition records internally; it does not queue
// notifications. Page size is a caller-selected read budget, not a
// retention, history or product limit.
func (s *Store) ReadIncidentTransitions(ctx context.Context, policyID, revision, domainKey string, after int64, pageSize int) ([]IncidentTransition, error) {
	if !incidentText(policyID) || !incidentText(revision) || !protocol.ValidDigest(domainKey) || after < 0 || pageSize <= 0 {
		return nil, diagnostic.Known("incident.validate_page", "validation", errors.New("valid scope, nonnegative cursor and positive page size required"))
	}
	rows, err := s.db.Query(ctx, `SELECT sequence,event FROM incident_transitions WHERE policy_id=$1 AND revision=$2 AND domain_key=$3 AND sequence>$4 ORDER BY sequence LIMIT $5`, policyID, revision, domainKey, after, pageSize)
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
