package controller

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The list is a paged retained catalog, not authoritative current Agent
// configuration. Each row selects across the entire exact resource history
// using the existing causal selection contract in one page snapshot.
type ProbeQuery struct {
	Filters evidence.ProbeFilters
	Node    string
	ID      string
	Cursor  string
	Limit   int64
	Policy  DiscoveryPolicy
}

func ProbeQueryFields() []string {
	return []string{"node", "id", "cursor", "limit", "source_age", "receipt_age", "contact_age", "source_group", "target_group", "kind", "source_network", "target_network"}
}

func (s *Store) ParseProbeQuery(raw string) (ProbeQuery, error) {
	v, err := historyValues(raw, ProbeQueryFields()...)
	if err != nil {
		return ProbeQuery{}, err
	}
	out := ProbeQuery{Filters: evidence.ProbeFilters{SourceGroup: v.Get("source_group"), TargetGroup: v.Get("target_group"), Kind: v.Get("kind"), SourceNetwork: v.Get("source_network"), TargetNetwork: v.Get("target_network")}, Node: v.Get("node"), ID: v.Get("id"), Cursor: v.Get("cursor")}
	if (out.Node != "" && !protocol.ValidID(out.Node)) || (out.ID != "" && !protocol.ValidID(out.ID)) {
		return out, errHistoryQuery
	}
	out.Limit, err = historyLimit(v)
	if err != nil {
		return out, err
	}
	age := url.Values{}
	for _, k := range []string{"source_age", "receipt_age", "contact_age"} {
		if v.Has(k) {
			age.Set(k, v.Get(k))
		}
	}
	out.Policy, err = s.ParseDiscoveryPolicy(age.Encode())
	return out, err
}
func (q ProbeQuery) Values() url.Values {
	v := url.Values{}
	for k, x := range map[string]string{"node": q.Node, "id": q.ID, "cursor": q.Cursor, "source_group": q.Filters.SourceGroup, "target_group": q.Filters.TargetGroup, "kind": q.Filters.Kind, "source_network": q.Filters.SourceNetwork, "target_network": q.Filters.TargetNetwork} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.FormatInt(q.Limit, 10))
	}
	if q.Policy.SourceMaxAge != 0 {
		v.Set("source_age", q.Policy.SourceMaxAge.String())
	}
	if q.Policy.ReceiptMaxAge != 0 {
		v.Set("receipt_age", q.Policy.ReceiptMaxAge.String())
	}
	if q.Policy.ContactMaxAge != 0 {
		v.Set("contact_age", q.Policy.ContactMaxAge.String())
	}
	return v
}

type ProbeReport struct {
	Node, Epoch, Resource, ID string
	Selection                 RetainedSelection
	Observation               *evidence.ProbeEvidence
	Reference                 *CounterObservationRef
	Source                    *evidence.SourceFreshness
	Receipt                   *evidence.ReceiptFreshness
	Qualified                 bool
	Finding                   evidence.ProbeFinding
	// Only populated by a contextual diagnosis. A historical declaration
	// can locate a scope; the selected observation still must match exactly.
	Correlation string
	FilterMatch string
	Association *ProbeAssociationMatch `json:"association,omitempty"`
}
type ProbePage struct {
	Epoch           string
	ScopeSnapshotAt time.Time
	Items           []ProbeReport
	NextCursor      string
}
type probePosition struct {
	Epoch, Node, ID, Dependency string
	Filters                     evidence.ProbeFilters
	Policy                      DiscoveryPolicy
	LastNode, LastResource      string
}

func validDiscoveryPolicy(p DiscoveryPolicy) bool {
	return p.SourceMaxAge > 0 && p.ReceiptMaxAge > 0 && p.ContactMaxAge > 0
}

func (s *Store) ReadProbe(ctx context.Context, node, id string, p DiscoveryPolicy) (ProbeReport, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(id) || !validDiscoveryPolicy(p) {
		return ProbeReport{}, errHistoryQuery
	}
	resource := protocol.TelemetryProbePrefix + id
	selection, candidate, err := readRetainedSelection[evidence.ProbeEvidence](ctx, s, retainedScope{node, s.epoch, resource}, p.SourceMaxAge, p.ReceiptMaxAge)
	if err != nil {
		return ProbeReport{}, err
	}
	return probeReport(retainedScope{node, s.epoch, resource}, selection, candidate), nil
}

func probeReport(scope retainedScope, selection RetainedSelection, candidate *SourceObservationAssessment) ProbeReport {
	out := ProbeReport{Node: scope.Node, Epoch: scope.Epoch, Resource: scope.Resource, ID: strings.TrimPrefix(scope.Resource, protocol.TelemetryProbePrefix), Selection: selection}
	if candidate != nil {
		v := candidate.Observation.(evidence.ProbeEvidence)
		out.Observation, out.Reference, out.Source, out.Receipt = &v, &candidate.Reference, &candidate.Source, &candidate.Receipt
		out.Qualified = selection.State == "unique_retained" && selection.NodeEnrolled && !selection.NodeRevoked && candidate.Source.State == "recent" && candidate.Receipt.State == "recent"
	}
	out.Finding = evidence.InterpretProbe(out.Observation, out.Qualified)
	return out
}

func (s *Store) ListProbes(ctx context.Context, q ProbeQuery) (ProbePage, error) {
	return s.listProbes(ctx, q, nil)
}
func (s *Store) listProbes(ctx context.Context, q ProbeQuery, dep *evidence.ProbeDependency) (ProbePage, error) {
	if dep == nil {
		return s.listAssociatedProbes(ctx, q, nil)
	}
	return s.listAssociatedProbes(ctx, q, &ProbeAssociationScope{Dependencies: []protocol.ProbeDependency{*dep}})
}

func (s *Store) listAssociatedProbes(ctx context.Context, q ProbeQuery, association *ProbeAssociationScope) (ProbePage, error) {
	parsed, err := s.ParseProbeQuery(q.Values().Encode())
	if err != nil || q.Limit < 0 {
		return ProbePage{}, errHistoryQuery
	}
	q = parsed
	pos := probePosition{Epoch: s.epoch, Node: q.Node, ID: q.ID, Policy: q.Policy, Filters: q.Filters}
	var depKeys, scopeKeys []string
	if association != nil {
		if err := association.Validate(); err != nil {
			return ProbePage{}, err
		}
		raw, _ := json.Marshal(association)
		pos.Dependency = protocol.Digest(raw)
		for _, d := range association.Dependencies {
			depKeys = append(depKeys, d.Key())
			scopeKeys = append(scopeKeys, d.ScopeKey())
		}
	}
	if q.Cursor != "" {
		var prior probePosition
		if cursorDecode(q.Cursor, &prior) != nil {
			return ProbePage{}, errHistoryQuery
		}
		scope := prior
		scope.LastNode, scope.LastResource = "", ""
		if scope != pos || !protocol.ValidID(prior.LastNode) || protocol.TelemetryKind(prior.LastResource) != protocol.TelemetryProbe {
			return ProbePage{}, errHistoryQuery
		}
		pos = prior
	}
	out := ProbePage{Epoch: s.epoch, Items: []ProbeReport{}}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.ScopeSnapshotAt = at
	if q.Node != "" {
		var node string
		if err = tx.QueryRow(ctx, "SELECT id FROM nodes WHERE id=$1", q.Node).Scan(&node); err != nil {
			return out, diagnostic.Wrap("probe.scope.node", err)
		}
	}
	// Scope discovery seeks the first matching entry of each distinct
	// (node,resource), rather than deduplicating every historical sample.
	// Exact predicates enable the existing partial scope/dependency
	// indexes. Historical filters discover membership only; the selection
	// below still verifies the full unfiltered history.
	args := []any{s.epoch, pos.LastNode, pos.LastResource, q.Limit + 1}
	where := "epoch=$1 AND resource LIKE 'probe:%'"
	add := func(predicate string, value any) {
		args = append(args, value)
		where += " AND " + predicate + "$" + strconv.Itoa(len(args))
	}
	if q.Node != "" {
		add("node=", q.Node)
	}
	if q.ID != "" {
		add("resource=", protocol.TelemetryProbePrefix+q.ID)
	}
	if !q.Filters.Empty() {
		where += " AND probe_scope_keys IS NOT NULL"
		add("probe_scope_keys @>", q.Filters.Keys())
	}
	var extraCTE, primaryPredicate, primaryKeys string
	if association != nil {
		// Scope membership in the additional GIN projection is discovered
		// once per page. ORDER BY/LIMIT on an empty additional key can
		// otherwise select a resource-index scan of the entire remaining
		// history for *each* recursive seek.
		args = append(args, scopeKeys)
		extraCTE = "extra_matches AS MATERIALIZED (SELECT DISTINCT node,resource FROM telemetry_observations WHERE " + where +
			" AND (node,resource)>($2,$3) AND probe_scope_keys IS NOT NULL AND probe_scope_keys && $" + strconv.Itoa(len(args)) + "::text[]), "
		if len(depKeys) == 1 {
			args = append(args, depKeys[0])
			primaryPredicate = " AND probe_dependency_key=" + "$" + strconv.Itoa(len(args))
		} else {
			args = append(args, depKeys)
			primaryKeys = "unnest($" + strconv.Itoa(len(args)) + "::text[]) AS d(key)"
			primaryPredicate = " AND probe_dependency_key=d.key"
		}
	}
	seek := func(after string) string {
		base := "SELECT node,resource FROM telemetry_observations WHERE " + where + " AND (node,resource)>" + after
		tail := " ORDER BY node,resource LIMIT 1"
		if association == nil {
			return base + tail
		}
		primary := base + " AND probe_dependency_key IS NOT NULL" + primaryPredicate + tail
		if primaryKeys != "" {
			primary = "SELECT next.node,next.resource FROM " + primaryKeys + " CROSS JOIN LATERAL (" + primary + ") next" + tail
		}
		extra := "SELECT node,resource FROM extra_matches WHERE (node,resource)>" + after + tail
		return "SELECT node,resource FROM ((" + primary + ") UNION ALL (" + extra + ")) candidates" + tail
	}
	statement := "WITH RECURSIVE " + extraCTE + `page(node,resource,ordinal) AS (
 SELECT first.node,first.resource,1::bigint FROM (` + seek("($2,$3)") + `) first
 UNION ALL
 SELECT next.node,next.resource,page.ordinal+1 FROM page
 CROSS JOIN LATERAL (` + seek("(page.node,page.resource)") + `) next WHERE page.ordinal<$4
)
SELECT node,resource FROM page ORDER BY ordinal`
	rows, err := tx.Query(ctx, statement, args...)
	if err != nil {
		return out, diagnostic.Wrap("probe.scope.query", err)
	}
	defer rows.Close()
	keys := []retainedScope{}
	for rows.Next() {
		k := retainedScope{Epoch: s.epoch}
		if err = rows.Scan(&k.Node, &k.Resource); err != nil {
			return out, diagnostic.Wrap("probe.scope.scan", err)
		}
		if int64(len(keys)) == q.Limit {
			last := keys[len(keys)-1]
			pos.LastNode, pos.LastResource = last.Node, last.Resource
			out.NextCursor, err = cursorEncode(pos)
			if err != nil {
				return out, err
			}
			break
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, diagnostic.Wrap("probe.scope.iterate", err)
	}
	results, err := readRetainedSelections[evidence.ProbeEvidence](ctx, s, tx, at, keys, q.Policy.SourceMaxAge, q.Policy.ReceiptMaxAge)
	if err != nil {
		return ProbePage{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return ProbePage{}, diagnostic.Wrap("probe.scope.commit", err)
	}
	for i, k := range keys {
		v := probeReport(k, results[i].selection, results[i].candidate)
		if !q.Filters.Empty() {
			v.FilterMatch = "historical_unqualified"
			if v.Observation != nil {
				if q.Filters.Matches(v.Observation.Spec) {
					v.FilterMatch = "selected_match"
				} else {
					v.FilterMatch = "historical_only"
				}
			}
		}
		if association != nil {
			v.Correlation = "unqualified"
			if v.Observation != nil {
				m := association.Match(v.Observation.Spec)
				v.Association = &m
				v.Correlation = m.State
				if m.State == "different_revision" {
					v.Finding = evidence.ProbeFinding{Code: "probe_dependency_changed", NextCheck: "check_probe_dependency"}
				}
			}
		}
		out.Items = append(out.Items, v)
	}
	return out, ctx.Err()
}
