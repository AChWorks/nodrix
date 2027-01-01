package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// IncidentEvaluationRequest explicitly reconciles one existing native
// interval policy. It creates historical evidence only: no notification,
// recurring schedule, probe, repair or live health claim.
type IncidentEvaluationRequest struct {
	Policy        IncidentPolicy               `json:"policy"`
	ReceiptMaxAge time.Duration                `json:"receipt_max_age_ns"`
	Link          *CounterHistoryQuery         `json:"link,omitempty"`
	LinkMetric    *evidence.CounterMetric      `json:"link_metric,omitempty"`
	Node          *NodeResourceHistoryQuery    `json:"node,omitempty"`
	NodeMetric    *evidence.NodeIntervalMetric `json:"node_metric,omitempty"`
}

// EvaluateIncident does not derive a time horizon from wall time. The
// caller selects the native range, metric and immutable revision.
func (s *Store) EvaluateIncident(ctx context.Context, q IncidentEvaluationRequest) (IncidentReconciliation, error) {
	switch {
	case q.Link != nil && q.LinkMetric != nil && q.Node == nil && q.NodeMetric == nil:
		return s.ReconcileLinkIncidents(ctx, q.Policy, *q.Link, *q.LinkMetric, q.ReceiptMaxAge)
	case q.Node != nil && q.NodeMetric != nil && q.Link == nil && q.LinkMetric == nil:
		return s.ReconcileNodeIncidents(ctx, q.Policy, *q.Node, *q.NodeMetric, q.ReceiptMaxAge)
	default:
		return IncidentReconciliation{}, diagnostic.Known("incident.evaluate.scope", "validation", errors.New("select exactly one native interval scope and matching metric"))
	}
}

// This immutable record describes the original decision, not currently
// configured policy or current service health. Historical and sampled
// records retain distinct evidence modes. Raw retention may have removed
// the original observations; never replay these decisions as live alerts.
type IncidentDomainReport struct {
	PolicyID, Revision, DomainKey, Fingerprint string
	Definition                                 incidentDefinition
	NativeScope                                incidentDomain
	OriginNS, Version                          int64
	Checkpoint                                 IncidentCheckpoint
	EvidenceMode                               string
	DeliveryEligible                           bool
}

type IncidentBrowseQuery struct {
	PolicyID, Revision, Node, Resource, State, Cursor string
	Limit                                             int64
}

type incidentPosition struct {
	Epoch, PolicyID, Revision, Node, Resource, State string
	LastPolicy, LastRevision, LastDomain             string
}

func IncidentBrowseQueryFields() []string {
	return []string{"policy", "revision", "node", "resource", "state", "cursor", "limit"}
}

func ParseIncidentBrowseQuery(raw string) (IncidentBrowseQuery, error) {
	v, err := historyValues(raw, IncidentBrowseQueryFields()...)
	if err != nil {
		return IncidentBrowseQuery{}, err
	}
	n, err := historyLimit(v)
	q := IncidentBrowseQuery{PolicyID: v.Get("policy"), Revision: v.Get("revision"), Node: v.Get("node"), Resource: v.Get("resource"), State: v.Get("state"), Cursor: v.Get("cursor"), Limit: n}
	if err != nil || !q.valid() {
		return IncidentBrowseQuery{}, errHistoryQuery
	}
	return q, nil
}
func (q IncidentBrowseQuery) valid() bool {
	return (q.PolicyID == "" || incidentText(q.PolicyID)) && (q.Revision == "" || incidentText(q.Revision)) &&
		(q.Node == "" || protocol.ValidID(q.Node)) && (q.Resource == "" || protocol.TelemetryKind(q.Resource) != "") && (q.State == "" || q.State == "active") &&
		q.Limit > 0 && q.Limit < math.MaxInt64
}

const incidentDomainFields = "d.policy_id,d.revision,d.domain_key,p.fingerprint,p.definition,d.native_scope,d.origin_ns,d.version,d.checkpoint"
const incidentDomainJoin = " FROM incident_domains d JOIN incident_policy_revisions p USING(policy_id,revision)"
const incidentCheckpointJSON = "convert_from(d.checkpoint,'UTF8')::jsonb"
const incidentActivePredicate = "COALESCE(" + incidentCheckpointJSON + "->>'ActiveID','') <> ''"

func scanIncidentDomain(row interface{ Scan(...any) error }) (IncidentDomainReport, error) {
	var out IncidentDomainReport
	var definition, domain, checkpoint []byte
	err := row.Scan(&out.PolicyID, &out.Revision, &out.DomainKey, &out.Fingerprint, &definition, &domain, &out.OriginNS, &out.Version, &checkpoint)
	if err != nil {
		return out, err
	}
	for _, pair := range []struct {
		raw []byte
		v   any
	}{{definition, &out.Definition}, {domain, &out.NativeScope}, {checkpoint, &out.Checkpoint}} {
		if err = json.Unmarshal(pair.raw, pair.v); err != nil {
			return out, err
		}
	}
	// JSONB may reorder object fields. Reconstruct the same typed
	// canonical representation used by the immutable incident writer.
	definition, err = json.Marshal(out.Definition)
	if err != nil {
		return out, err
	}
	domain, err = json.Marshal(out.NativeScope)
	if err != nil {
		return out, err
	}
	if protocol.Digest(definition) != out.Fingerprint || protocol.Digest(domain) != out.DomainKey || out.Version <= 0 || out.Checkpoint.EventSequence < 0 {
		return out, diagnostic.Known("incident.read_identity", "integrity", errors.New("retained incident scope digest mismatch"))
	}
	out.EvidenceMode = "historical"
	if out.Definition.ProbeHealth != nil {
		rule := *out.Definition.ProbeHealth
		if out.NativeScope.Mode != probeHealthEvidenceMode || out.OriginNS != 0 ||
			out.Definition.Node != rule.Selection.Node ||
			out.Definition.Resource != protocol.TelemetryProbePrefix+rule.Selection.ID ||
			!protocol.ValidID(out.Definition.Epoch) || rule.Validate() != nil ||
			!validProbeHealthCheckpoint(out.Checkpoint, rule, false) {
			return out, diagnostic.Known("incident.read_probe_identity", "integrity", errors.New("invalid sampled health domain"))
		}
		out.EvidenceMode = probeHealthEvidenceMode
	} else if out.NativeScope.Mode != "" || out.Checkpoint.Probe != nil {
		return out, diagnostic.Known("incident.read_mode", "integrity", errors.New("invalid historical incident domain"))
	}
	return out, nil
}

func (s *Store) ListIncidentDomains(ctx context.Context, q IncidentBrowseQuery) (BrowsePage[IncidentDomainReport], error) {
	out := BrowsePage[IncidentDomainReport]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []IncidentDomainReport{}}
	if !q.valid() {
		return out, diagnostic.Known("incident.list.selection", "validation", errHistoryQuery)
	}
	pos := incidentPosition{Epoch: s.epoch, PolicyID: q.PolicyID, Revision: q.Revision, Node: q.Node, Resource: q.Resource, State: q.State}
	if q.Cursor != "" {
		var old incidentPosition
		if cursorDecode(q.Cursor, &old) != nil || !incidentText(old.LastPolicy) || !incidentText(old.LastRevision) || !protocol.ValidDigest(old.LastDomain) {
			return out, diagnostic.Known("incident.list.selection", "validation", errHistoryQuery)
		}
		scope := old
		scope.LastPolicy, scope.LastRevision, scope.LastDomain = "", "", ""
		if scope != pos {
			return out, diagnostic.Known("incident.list.selection", "validation", errHistoryQuery)
		}
		pos = old
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	rows, err := tx.Query(ctx, "SELECT "+incidentDomainFields+incidentDomainJoin+`
WHERE (d.policy_id,d.revision,d.domain_key)>($1,$2,$3)
AND ($4='' OR d.policy_id=$4) AND ($5='' OR d.revision=$5)
 AND ($6='' OR p.definition->>'Node'=$6) AND ($7='' OR p.definition->>'Resource'=$7)
 AND ($8='' OR `+incidentActivePredicate+`)
 ORDER BY d.policy_id,d.revision,d.domain_key LIMIT $9`, pos.LastPolicy, pos.LastRevision, pos.LastDomain, q.PolicyID, q.Revision, q.Node, q.Resource, q.State, q.Limit+1)
	if err != nil {
		return out, diagnostic.Wrap("incident.list", err)
	}
	defer rows.Close()
	for rows.Next() {
		if int64(len(out.Items)) == q.Limit {
			last := out.Items[len(out.Items)-1]
			pos.LastPolicy, pos.LastRevision, pos.LastDomain = last.PolicyID, last.Revision, last.DomainKey
			out.NextCursor, err = cursorEncode(pos)
			if err != nil {
				return out, err
			}
			break
		}
		v, e := scanIncidentDomain(rows)
		if e != nil {
			return out, diagnostic.Wrap("incident.list.decode", e)
		}
		out.Items = append(out.Items, v)
	}
	return out, rows.Err()
}

type IncidentTimelineQuery struct {
	PolicyID, Revision, DomainKey string
	AfterSequence                 int64
	Limit                         int64
}

func IncidentTimelineQueryFields() []string {
	return []string{"policy", "revision", "domain", "after_sequence", "limit"}
}

func ParseIncidentTimelineQuery(raw string) (IncidentTimelineQuery, error) {
	v, err := historyValues(raw, IncidentTimelineQueryFields()...)
	if err != nil {
		return IncidentTimelineQuery{}, err
	}
	n, err := historyLimit(v)
	if err != nil {
		return IncidentTimelineQuery{}, err
	}
	q := IncidentTimelineQuery{PolicyID: v.Get("policy"), Revision: v.Get("revision"), DomainKey: v.Get("domain"), Limit: n}
	if v.Has("after_sequence") {
		q.AfterSequence, err = strconv.ParseInt(v.Get("after_sequence"), 10, 64)
	}
	if err != nil || !q.valid() {
		return IncidentTimelineQuery{}, errHistoryQuery
	}
	return q, nil
}
func (q IncidentTimelineQuery) valid() bool {
	return incidentText(q.PolicyID) && incidentText(q.Revision) && protocol.ValidDigest(q.DomainKey) && q.AfterSequence >= 0 && q.Limit > 0 && q.Limit < int64(math.MaxInt)
}

type IncidentTimelineEvent struct {
	Sequence int64
	Event    IncidentTransition
}

// Expose sequence separately from the original event encoding. Do not
// change persisted historical event bytes.
type IncidentEvaluationResult struct {
	IncidentReconciliation
	Transitions []IncidentTimelineEvent
}

func incidentEvaluationResult(v IncidentReconciliation) IncidentEvaluationResult {
	out := IncidentEvaluationResult{IncidentReconciliation: v, Transitions: []IncidentTimelineEvent{}}
	for _, e := range v.Transitions {
		out.Transitions = append(out.Transitions, IncidentTimelineEvent{Sequence: e.Sequence, Event: e})
	}
	return out
}

type IncidentTimeline struct {
	AsOf              time.Time
	Domain            IncidentDomainReport
	Events            []IncidentTimelineEvent
	NextAfterSequence *int64 `json:",omitempty"`
}

func (s *Store) ReadIncidentTimeline(ctx context.Context, q IncidentTimelineQuery) (IncidentTimeline, error) {
	out := IncidentTimeline{Events: []IncidentTimelineEvent{}}
	if !q.valid() {
		return out, errHistoryQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	out.Domain, err = scanIncidentDomain(tx.QueryRow(ctx, "SELECT "+incidentDomainFields+incidentDomainJoin+" WHERE d.policy_id=$1 AND d.revision=$2 AND d.domain_key=$3", q.PolicyID, q.Revision, q.DomainKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, diagnostic.Known("incident.timeline.scope", "not_found", err)
	}
	if err != nil {
		return out, diagnostic.Wrap("incident.timeline.domain", err)
	}
	events, err := readIncidentTransitions(ctx, tx, q.PolicyID, q.Revision, q.DomainKey, q.AfterSequence, int(q.Limit+1))
	if err != nil {
		return out, err
	}
	for i, v := range events {
		// Sequence is the durable per-domain cursor; never infer global
		// commit order or silently skip a missing retained transition.
		expected := q.AfterSequence + int64(i) + 1
		if v.Sequence != expected || v.Sequence > out.Domain.Checkpoint.EventSequence || v.EvidenceMode != out.Domain.EvidenceMode {
			return out, diagnostic.Known("incident.timeline.order", "integrity", errors.New("invalid incident transition sequence or evidence mode"))
		}
		if out.Domain.Definition.ProbeHealth == nil && (v.Probe != nil || v.ProbePrevious != nil) {
			return out, diagnostic.Known("incident.timeline.mode", "integrity", errors.New("sampled proof in historical interval event"))
		}
		if out.Domain.Definition.ProbeHealth != nil && !validSampledTransition(v, *out.Domain.Definition.ProbeHealth) {
			return out, diagnostic.Known("incident.timeline.sampled_proof", "integrity", errors.New("invalid sampled health transition proof"))
		}
		if int64(i) == q.Limit {
			last := out.Events[len(out.Events)-1].Sequence
			out.NextAfterSequence = &last
			break
		}
		out.Events = append(out.Events, IncidentTimelineEvent{Sequence: v.Sequence, Event: v})
	}
	if out.NextAfterSequence == nil && q.AfterSequence <= out.Domain.Checkpoint.EventSequence &&
		int64(len(out.Events)) != out.Domain.Checkpoint.EventSequence-q.AfterSequence {
		return out, diagnostic.Known("incident.timeline.coverage", "integrity", errors.New("incident transition history does not match checkpoint"))
	}
	return out, ctx.Err()
}
