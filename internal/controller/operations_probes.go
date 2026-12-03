package controller

import (
	"context"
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

func ParseProbeQuery(raw string) (ProbeQuery, error) {
	v, err := historyValues(raw, "node", "id", "cursor", "limit", "source_age", "receipt_age", "contact_age", "source_group", "target_group", "kind", "source_network", "target_network")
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
	out.Policy, err = ParseDiscoveryPolicy(age.Encode())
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
	parsed, err := ParseProbeQuery(q.Values().Encode())
	if err != nil || q.Limit < 0 {
		return ProbePage{}, errHistoryQuery
	}
	q = parsed
	pos := probePosition{Epoch: s.epoch, Node: q.Node, ID: q.ID, Policy: q.Policy, Filters: q.Filters}
	if dep != nil {
		pos.Dependency = dep.Key()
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
	// The partial indexes match these scope predicates. Dependency lookup
	// is advisory historical indexing; selection never filters on it.
	resource := ""
	if q.ID != "" {
		resource = protocol.TelemetryProbePrefix + q.ID
	}
	statement := `SELECT DISTINCT node,resource FROM telemetry_observations
 WHERE epoch=$1 AND resource LIKE 'probe:%'
 AND ($2='' OR node=$2) AND ($3='' OR resource=$3)
 AND ($4='' OR probe_dependency_key=$4)
 AND (node,resource)>($5,$6)`
	args := []any{s.epoch, q.Node, resource, pos.Dependency, pos.LastNode, pos.LastResource, q.Limit + 1}
	if !q.Filters.Empty() {
		statement += " AND probe_scope_keys IS NOT NULL AND probe_scope_keys @> $8::text[]"
		args = append(args, q.Filters.Keys())
	}
	statement += " ORDER BY node,resource LIMIT $7"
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
		if dep != nil {
			v.Correlation = "unqualified"
			if v.Observation != nil {
				if v.Observation.Spec.Dependency != nil && *v.Observation.Spec.Dependency == *dep {
					v.Correlation = "declared_exact"
				} else {
					v.Correlation = "different_revision"
					v.Finding = evidence.ProbeFinding{Code: "probe_dependency_changed", NextCheck: "check_probe_dependency"}
				}
			}
		}
		out.Items = append(out.Items, v)
	}
	return out, ctx.Err()
}
