package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Operational pages are retained management evidence, not a live
// data-plane inventory. They deliberately exclude credentials, raw command
// payloads and native configuration. An absent snapshot is not "absent".
type BrowseQuery struct {
	Node        string `json:"node,omitempty"`
	Engine      string `json:"engine,omitempty"`
	State       string `json:"state,omitempty"`
	Search      string `json:"q,omitempty"`
	Group       string `json:"group,omitempty"`
	Dependency  string `json:"dependency,omitempty"`
	Contact     string `json:"contact,omitempty"`
	Role        string `json:"role,omitempty"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Direction   string `json:"direction,omitempty"`
	Workload    string `json:"workload,omitempty"`
	Since       string `json:"since,omitempty"`
	Until       string `json:"until,omitempty"`
	Cursor      string `json:"cursor,omitempty"`
	Limit       int64  `json:"limit,omitempty"`
	// Private authorization projection; never accepted from query/JSON input.
	accessScope     []accessPair
	accessBinding   string
	capabilityScope []accessPair
	// Internal Monitoring view: exclude non-native resource families before paging.
	nativeOnly bool
}

type BrowsePage[T any] struct {
	Epoch            string    `json:"epoch"`
	WriterGeneration string    `json:"writer_generation"`
	AsOf             time.Time `json:"as_of"`
	Items            []T       `json:"items"`
	NextCursor       string    `json:"next_cursor,omitempty"`
	// Node pages expose the same window used to filter authenticated contact.
	ContactAgeSeconds int64 `json:"contact_age_seconds,omitempty"`
}

type ResourceSnapshot struct {
	DesiredLifecycle string     `json:"desired_lifecycle,omitempty"`
	NativeLifecycle  string     `json:"native_lifecycle,omitempty"`
	Fence            int64      `json:"fence"`
	Present          bool       `json:"present"`
	OperationID      string     `json:"operation_id"`
	At               *time.Time `json:"at,omitempty"`
	ProbeRevision    string     `json:"probe_revision,omitempty"`
}
type ResourceInventory struct {
	Node                string            `json:"node"`
	Resource            string            `json:"resource"`
	Fence               int64             `json:"fence"`
	LocalAuthority      bool              `json:"local_authority"`
	CentralDesired      *ResourceSnapshot `json:"central_desired,omitempty"`
	ReturnedState       *ResourceSnapshot `json:"returned_state,omitempty"`
	credentialReference string            // private, only populated by the scoped connection picker
}
type OperationSummary struct {
	ID            string     `json:"id"`
	Node          string     `json:"node"`
	Resource      string     `json:"resource"`
	Action        string     `json:"action"`
	State         string     `json:"state"`
	CurrentWriter bool       `json:"current_writer"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
	Observed      string     `json:"observed,omitempty"`
	NextAction    string     `json:"next_action,omitempty"`
}
type OperationalCount struct {
	State string `json:"state"`
	Count int64  `json:"count"`
}
type OperationalOverview struct {
	Epoch      string             `json:"epoch"`
	AsOf       time.Time          `json:"as_of"`
	Nodes      []OperationalCount `json:"nodes"`
	Resources  []OperationalCount `json:"resources"`
	Jobs       []OperationalCount `json:"jobs"`
	RecentJobs []OperationSummary `json:"recent_jobs"`
}
type browsePosition struct {
	Kind, Epoch, Writer, Node, Engine, State, Search, Group string
	Source                                                  string `json:",omitempty"`
	Destination                                             string `json:",omitempty"`
	Direction                                               string `json:",omitempty"`
	Workload                                                string `json:",omitempty"`
	Since                                                   string `json:",omitempty"`
	Until                                                   string `json:",omitempty"`
	LastNode, LastResource                                  string
	LastSequence                                            int64
	AccessBinding                                           string `json:",omitempty"`
	Dependency                                              string `json:",omitempty"`
	Contact                                                 string `json:",omitempty"`
	Role                                                    string `json:",omitempty"`
	NativeOnly                                              bool   `json:",omitempty"`
}

var ErrBrowseQuery = errors.New("invalid operational list query")

// BrowseFields is the list contract for the local API, CLI and delegated
// operation catalog. It returns a fresh slice, or nil for non-list actions.
func BrowseFields(kind string) []string {
	names := []string{"cursor", "limit", "q"}
	switch kind {
	case "nodes":
		names = append(names, "node", "group", "contact", "role")
	case "services":
		names = append(names, "node")
	case "connections":
		names = append(names, "node", "state")
	case "path_runs":
		names = append(names, "node", "dependency", "source", "destination", "direction", "workload", "since", "until")
	case "probe_definitions", "creation_pairs":
		names = append(names, "node")
	case "resources":
		names = append(names, "node", "engine")
	case "jobs":
		names = append(names, "node", "engine", "state", "since", "until")
	default:
		return nil
	}
	return names
}

func ParseBrowseQuery(kind, raw string) (BrowseQuery, error) {
	names := BrowseFields(kind)
	if names == nil {
		return BrowseQuery{}, ErrBrowseQuery
	}
	v, err := historyValues(raw, names...)
	if err != nil {
		return BrowseQuery{}, ErrBrowseQuery
	}
	limit, err := historyLimit(v)
	if err != nil {
		return BrowseQuery{}, ErrBrowseQuery
	}
	q := BrowseQuery{Node: v.Get("node"), Engine: v.Get("engine"), State: v.Get("state"), Search: v.Get("q"), Group: v.Get("group"), Cursor: v.Get("cursor"), Limit: limit, Contact: v.Get("contact"), Role: v.Get("role"), Source: v.Get("source"), Destination: v.Get("destination"), Direction: v.Get("direction"), Workload: v.Get("workload"), Since: v.Get("since"), Until: v.Get("until")}
	if q.Source != "" && !protocol.ValidID(q.Source) || q.Destination != "" && !protocol.ValidID(q.Destination) ||
		q.Direction != "" && !slices.Contains([]string{"a_to_b", "b_to_a"}, q.Direction) ||
		q.Workload != "" && !slices.Contains([]string{"tcp", "udp"}, q.Workload) {
		return BrowseQuery{}, ErrBrowseQuery
	}
	var since, until time.Time
	if q.Since != "" {
		since, err = time.Parse(time.RFC3339, q.Since)
		if err != nil {
			return BrowseQuery{}, ErrBrowseQuery
		}
	}
	if q.Until != "" {
		until, err = time.Parse(time.RFC3339, q.Until)
		if err != nil {
			return BrowseQuery{}, ErrBrowseQuery
		}
	}
	if q.Since != "" && q.Until != "" && !since.Before(until) {
		return BrowseQuery{}, ErrBrowseQuery
	}
	if q.Contact != "" && !(kind == "nodes" && q.Contact == "exceptions") && !slices.Contains([]string{"recent", "stale", "unknown", "revoked", "not_enrolled"}, q.Contact) {
		return BrowseQuery{}, ErrBrowseQuery
	}
	if q.Role != "" && q.Role != "agent" {
		return BrowseQuery{}, ErrBrowseQuery
	}
	if v.Has("dependency") {
		d, err := ParsePathDependency(v.Get("dependency"))
		if err != nil {
			return BrowseQuery{}, err
		}
		raw, _ := json.Marshal(d)
		q.Dependency = string(raw)
	}
	return q, nil
}

// BrowseValues provides a common query contract to local API, CLI and panel.
func (q BrowseQuery) Values() url.Values {
	v := url.Values{}
	for k, x := range map[string]string{"node": q.Node, "engine": q.Engine, "state": q.State, "q": q.Search, "group": q.Group, "cursor": q.Cursor, "dependency": q.Dependency, "contact": q.Contact, "role": q.Role, "source": q.Source, "destination": q.Destination, "direction": q.Direction, "workload": q.Workload, "since": q.Since, "until": q.Until} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.FormatInt(q.Limit, 10))
	}
	return v
}

// BrowseStates returns accepted nonempty filters, including the jobs shortcuts.
func BrowseStates(kind string) []string {
	if kind == "connections" {
		return []string{"active", "retired", "all"}
	}
	states := []string{"queued", "dispatched", "verified", "rejected", "uncertain"}
	if kind == "jobs" {
		states = append(states, "attention", "follow_up")
	}
	return states
}

// Both half-open bounds use the stored clock precision. Cursors retain
// the caller's original strings, including sub-microsecond fractions.
func browseSQLTime(value string) any {
	if value == "" {
		return nil
	}
	t, _ := time.Parse(time.RFC3339, value) // validated by browsePosition
	return historySQLTime(t)
}

func (s *Store) browsePosition(kind string, q BrowseQuery) (browsePosition, int64, error) {
	// Reuse the same caller-selected pagination semantics as history.
	parsed, err := ParseBrowseQuery(kind, q.Values().Encode())
	if err != nil || q.Limit < 0 || (parsed.Node != "" && !protocol.ValidID(parsed.Node)) || (parsed.Group != "" && !protocol.ValidID(parsed.Group)) || (parsed.Engine != "" && !protocol.ValidID(parsed.Engine)) ||
		(parsed.State != "" && !slices.Contains(BrowseStates(kind), parsed.State)) {
		return browsePosition{}, 0, ErrBrowseQuery
	}
	p := browsePosition{Kind: kind, Epoch: s.epoch, Writer: s.writerGeneration, Node: q.Node, Engine: q.Engine, State: q.State, Search: q.Search, Group: q.Group, AccessBinding: q.accessBinding, Dependency: parsed.Dependency, Contact: parsed.Contact, Role: parsed.Role, NativeOnly: q.nativeOnly, Source: parsed.Source, Destination: parsed.Destination, Direction: parsed.Direction, Workload: parsed.Workload, Since: parsed.Since, Until: parsed.Until}
	if q.Cursor != "" {
		var c browsePosition
		if err := cursorDecode(q.Cursor, &c); err != nil {
			return p, 0, ErrBrowseQuery
		}
		// Cursor is bound to the query and writer; it conveys no authority.
		key := c
		key.LastNode, key.LastResource, key.LastSequence = "", "", 0
		if key != p || ((kind == "jobs" || kind == "path_runs") && c.LastSequence <= 0) || (kind != "jobs" && kind != "path_runs" && !protocol.ValidID(c.LastNode)) ||
			((kind == "resources" || kind == "probe_definitions") && c.LastResource == "") || (kind == "connections" && !validConnectionKind(c.LastResource)) {
			return p, 0, ErrBrowseQuery
		}
		p = c
	}
	return p, parsed.Limit, nil
}

func beginBrowse(ctx context.Context, s *Store) (pgx.Tx, time.Time, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, time.Time{}, diagnostic.Wrap("operations.begin", err)
	}
	var at time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&at); err != nil {
		_ = tx.Rollback(ctx)
		return nil, time.Time{}, diagnostic.Wrap("operations.clock", err)
	}
	return tx, at, nil
}

func (s *Store) ListNodes(ctx context.Context, q BrowseQuery) (BrowsePage[protocol.NodeInventory], error) {
	out := BrowsePage[protocol.NodeInventory]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []protocol.NodeInventory{}}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	return s.listNodesFrom(ctx, tx, at, q)
}

// ListUpdateNodes reads one Owner inventory page and the same retained
// address evidence used by node search, in one database snapshot.
// The results are display hints only, never download or management endpoints.
func (s *Store) ListUpdateNodes(ctx context.Context, q BrowseQuery, owner string) (out BrowsePage[protocol.NodeInventory], prefixes map[string][]string, err error) {
	if owner == "" || owner != s.updateOwner {
		return out, nil, ErrDenied
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, nil, err
	}
	defer tx.Rollback(ctx)
	out, err = s.listNodesFrom(ctx, tx, at, q)
	if err != nil {
		return out, nil, err
	}
	var scopes []retainedScope
	for _, n := range out.Items {
		if n.Enrolled && !n.Revoked {
			scopes = append(scopes, retainedScope{n.Node, s.epoch, protocol.TelemetryCapabilityResource})
		}
	}
	prefixes, err = s.nodeSearchPrefixes(ctx, tx, at, scopes)
	return out, prefixes, err
}

func (s *Store) nodeSearchPrefixes(ctx context.Context, tx pgx.Tx, at time.Time, scopes []retainedScope) (map[string][]string, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	policy := DefaultDiscoveryPolicy()
	results, e := readRetainedSelections[evidence.CapabilityEvidence](ctx, s, tx, at, scopes, policy.SourceMaxAge, policy.ReceiptMaxAge)
	if e != nil {
		return nil, e
	}
	out := make(map[string][]string, len(results))
	for i, result := range results {
		network := fleetDiscovery(result).Network()
		if network == nil {
			continue
		}
		node := scopes[i].Node
		for _, address := range network.Addresses {
			out[node] = append(out[node], address.Prefix)
		}
	}
	return out, nil
}

func (s *Store) listNodesFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery) (BrowsePage[protocol.NodeInventory], error) {
	out := BrowsePage[protocol.NodeInventory]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, AsOf: at, Items: []protocol.NodeInventory{}, ContactAgeSeconds: s.operatingDefaults().ContactAgeSeconds}
	p, limit, err := s.browsePosition("nodes", q)
	if err != nil {
		return out, err
	}
	// Search against independently authorized discovery evidence must occur
	// before the result limit. Scan bounded inventory batches in this same
	// snapshot, retaining only the first limit+1 matching nodes.
	last := p.LastNode
	batchSize := int64(64)
	if q.Search == "" && q.Role == "" {
		batchSize = min(batchSize, limit+1)
	}
	for {
		rows, err := tx.Query(ctx, `SELECT id,enrolled,revoked,
       CASE WHEN contact_generation=$1 AND writer_generation=$1 THEN last_seen END,
       CASE WHEN contact_generation=$1 AND writer_generation=$1 THEN configured_adapters END,writer_generation,agent_runtime, `+nodeMetadataJSON+`,
       COALESCE(($3='' OR strpos(lower(id),lower($3))>0 OR EXISTS(SELECT 1 FROM jsonb_each_text(m.labels) l WHERE strpos(lower(l.key),lower($3))>0 OR strpos(lower(l.value),lower($3))>0) OR EXISTS(SELECT 1 FROM unnest(m.groups) g WHERE strpos(lower(g),lower($3))>0)
         OR (contact_generation=$1 AND writer_generation=$1 AND EXISTS(
           SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(configured_adapters)='array' THEN configured_adapters ELSE '[]'::jsonb END) adapter
           WHERE strpos(lower(adapter),lower($3))>0))), false)
       FROM nodes LEFT JOIN node_metadata m ON m.node=nodes.id WHERE id>$2
       AND ($10='' OR nodes.id=$10)
       AND ($6='' OR m.groups @> ARRAY[$6]::text[])
       AND ($7='' OR CASE WHEN $7='exceptions' THEN
           (`+managementContactStateSQL("$1", "$8", "$9")+`)<>'recent'
           ELSE (`+managementContactStateSQL("$1", "$8", "$9")+`)=$7 END)
  AND ($5::jsonb IS NULL OR EXISTS(SELECT 1 FROM jsonb_to_recordset($5::jsonb) AS g(node text,resource text) WHERE (g.node='*' OR g.node=nodes.id) AND g.resource='*'))
 ORDER BY id LIMIT $4`, s.writerGeneration, last, q.Search, batchSize, accessSQLScope(q.accessScope), q.Group, q.Contact, at, at.Add(-time.Duration(out.ContactAgeSeconds)*time.Second), q.Node)
		if err != nil {
			return out, diagnostic.Wrap("operations.nodes.query", err)
		}
		type candidate struct {
			node    protocol.NodeInventory
			matches bool
		}
		var batch []candidate
		for rows.Next() {
			var n protocol.NodeInventory
			var raw, runtimeRaw, metadataRaw []byte
			var matches bool
			n.ControllerWriterGeneration = s.writerGeneration
			if err = rows.Scan(&n.Node, &n.Enrolled, &n.Revoked, &n.LastSeen, &raw, &n.WriterGeneration, &runtimeRaw, &metadataRaw, &matches); err != nil {
				rows.Close()
				return out, diagnostic.Wrap("operations.nodes.decode", err)
			}
			if raw != nil {
				if err = json.Unmarshal(raw, &n.ConfiguredAdapters); err != nil {
					rows.Close()
					return out, diagnostic.Wrap("operations.nodes.adapters", err)
				}
			}
			n.LastRuntime = decodeAgentRuntime(n, runtimeRaw)
			n.Metadata, err = decodeNodeMetadata(metadataRaw)
			if err != nil {
				rows.Close()
				return out, err
			}
			if q.Search != "" && !matches && n.Metadata != nil {
				matches = KnownNodeCountry(n.Metadata.Labels).Matches(q.Search)
			}
			if q.Search != "" && !matches {
				if route := ReportedNodeRoute(n); route != nil {
					matches = strings.Contains(strings.ToLower(route.Locator), strings.ToLower(q.Search))
				}
			}
			batch = append(batch, candidate{n, matches})
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return out, diagnostic.Wrap("operations.nodes.iterate", err)
		}
		var scopes []retainedScope
		for _, c := range batch {
			if q.Search != "" && !c.matches && (q.Role == "" || c.node.LastRuntime != nil) && nodeCapabilityAllowed(q, c.node.Node) {
				scopes = append(scopes, retainedScope{c.node.Node, s.epoch, protocol.TelemetryCapabilityResource})
			}
		}
		matchedAddresses := map[string]bool{}
		prefixes, err := s.nodeSearchPrefixes(ctx, tx, at, scopes)
		if err != nil {
			return out, err
		}
		for node, items := range prefixes {
			for _, prefix := range items {
				if strings.Contains(strings.ToLower(prefix), strings.ToLower(q.Search)) {
					matchedAddresses[node] = true
					break
				}
			}
		}
		for _, c := range batch {
			if q.Role == "agent" && c.node.LastRuntime == nil || !c.matches && !matchedAddresses[c.node.Node] {
				continue
			}
			if int64(len(out.Items)) == limit {
				p.LastNode = out.Items[len(out.Items)-1].Node
				out.NextCursor, err = cursorEncode(p)
				return out, err
			}
			out.Items = append(out.Items, c.node)
		}
		if int64(len(batch)) < batchSize {
			break
		}
		last = batch[len(batch)-1].node.Node
	}
	return out, nil
}

func nodeCapabilityAllowed(q BrowseQuery, node string) bool {
	if q.accessScope == nil {
		return true
	}
	for _, g := range q.capabilityScope {
		if accessMatch(g.Node, node) {
			return true
		}
	}
	return false
}

func (s *Store) ListResources(ctx context.Context, q BrowseQuery) (BrowsePage[ResourceInventory], error) {
	return s.listResources(ctx, q, false)
}

func (s *Store) listResources(ctx context.Context, q BrowseQuery, credentialReferences bool) (BrowsePage[ResourceInventory], error) {
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return BrowsePage[ResourceInventory]{}, err
	}
	defer tx.Rollback(ctx)
	return s.listResourcesFrom(ctx, tx, at, q, credentialReferences)
}

func (s *Store) listResourcesFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, credentialReferences bool) (BrowsePage[ResourceInventory], error) {
	out := BrowsePage[ResourceInventory]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []ResourceInventory{}}
	p, limit, err := s.browsePosition("resources", q)
	if err != nil {
		return out, err
	}
	out.AsOf = at
	rows, err := tx.Query(ctx, `SELECT a.node,a.resource,a.fence,a.local_authority,
        CASE WHEN d.node IS NOT NULL THEN jsonb_build_object('fence',d.verified_fence,'present',d.present,'operation_id',d.operation_id,'at',j.finished_at,'probe_revision',j.receipt->>'probe_revision','desired_lifecycle',j.receipt->>'desired_lifecycle','native_lifecycle',j.receipt->>'native_lifecycle') END,
        CASE WHEN r.node IS NOT NULL THEN jsonb_build_object('fence',r.fence,'present',r.present,'operation_id',r.operation_id,'at',r.received_at,'probe_revision',le.receipt->>'probe_revision','desired_lifecycle',le.receipt->>'desired_lifecycle','native_lifecycle',le.receipt->>'native_lifecycle') END
        , cred.reference
        FROM resource_authority a LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource
        LEFT JOIN jobs j ON j.id=d.operation_id
        LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource
        LEFT JOIN local_evidence le ON le.node=r.node AND le.id=r.operation_id
        CROSS JOIN LATERAL (
          SELECT coalesce(CASE WHEN $8::boolean THEN
            CASE WHEN d.verified_fence=a.fence THEN
              CASE WHEN d.present THEN d.spec->split_part(a.resource,':',1)->>'credential' END
            WHEN r.fence=a.fence AND r.present THEN r.spec->split_part(a.resource,':',1)->>'credential' END
          END,'') AS reference
        ) cred
        WHERE (a.node,a.resource)>($1,$2) AND ($3='' OR a.node=$3)
        AND ($4='' OR split_part(a.resource,':',1)=$4)
        AND ($5='' OR strpos(lower(a.resource),lower($5))>0 OR ($8 AND strpos(lower(cred.reference),lower($5))>0))
        AND (NOT $8 OR cred.reference<>'')
        AND (NOT $9::boolean OR split_part(a.resource,':',1) IN ('stl','backhaul','frp'))
        AND ($7::jsonb IS NULL OR EXISTS(SELECT 1 FROM jsonb_to_recordset($7::jsonb) AS g(node text,resource text) WHERE (g.node='*' OR g.node=a.node) AND (g.resource='*' OR g.resource=a.resource)))
 ORDER BY a.node,a.resource LIMIT $6`, p.LastNode, p.LastResource, q.Node, q.Engine, q.Search, limit+1, accessSQLScope(q.accessScope), credentialReferences, q.nativeOnly)
	if err != nil {
		return out, diagnostic.Wrap("operations.resources.query", err)
	}
	defer rows.Close()
	for rows.Next() {
		var n ResourceInventory
		if err = rows.Scan(&n.Node, &n.Resource, &n.Fence, &n.LocalAuthority, &n.CentralDesired, &n.ReturnedState, &n.credentialReference); err != nil {
			return out, diagnostic.Wrap("operations.resources.decode", err)
		}
		if int64(len(out.Items)) == limit {
			last := out.Items[len(out.Items)-1]
			p.LastNode, p.LastResource = last.Node, last.Resource
			out.NextCursor, err = cursorEncode(p)
			if err != nil {
				return out, err
			}
			break
		}
		out.Items = append(out.Items, n)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, diagnostic.Wrap("operations.resources.iterate", err)
	}
	return out, nil
}

func (s *Store) ListJobs(ctx context.Context, q BrowseQuery) (BrowsePage[OperationSummary], error) {
	out := BrowsePage[OperationSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []OperationSummary{}}
	p, limit, err := s.browsePosition("jobs", q)
	if err != nil {
		return out, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	out.Items, p.LastSequence, err = s.readOperationalJobs(ctx, tx, q, p.LastSequence, limit)
	if err != nil {
		return out, err
	}
	if p.LastSequence > 0 {
		out.NextCursor, err = cursorEncode(p)
	}
	return out, err
}
func (s *Store) readOperationalJobs(ctx context.Context, tx pgx.Tx, q BrowseQuery, after, limit int64) ([]OperationSummary, int64, error) {
	out := []OperationSummary{}
	rows, err := tx.Query(ctx, `SELECT seq,id,node,resource,command->>'action',state,
        coalesce(command->>'writer_generation','')=$1,created_at,finished_at,coalesce(receipt->>'observed','')
        FROM jobs WHERE ($2=0 OR seq<$2) AND ($3='' OR node=$3) AND ($4='' OR state=$4
          OR ($4='attention' AND state IN ('uncertain','rejected'))
          OR ($4='follow_up' AND state IN ('queued','dispatched','uncertain','rejected')))
        AND ($10='' OR split_part(resource,':',1)=$10)
        AND ($8::timestamptz IS NULL OR created_at >= $8)
        AND ($9::timestamptz IS NULL OR created_at < $9)
        AND ($5='' OR strpos(lower(id),lower($5))>0 OR strpos(lower(resource),lower($5))>0)
        AND ($7::jsonb IS NULL OR EXISTS(SELECT 1 FROM jsonb_to_recordset($7::jsonb) AS g(node text,resource text) WHERE (g.node='*' OR g.node=jobs.node) AND (g.resource='*' OR g.resource=jobs.resource)))
 ORDER BY seq DESC LIMIT $6`, s.writerGeneration, after, q.Node, q.State, q.Search, limit+1, accessSQLScope(q.accessScope), browseSQLTime(q.Since), browseSQLTime(q.Until), q.Engine)
	if err != nil {
		return out, 0, diagnostic.Wrap("operations.jobs.query", err)
	}
	return readOperationalJobRows(rows, limit)
}

// Close (including draining a lookahead result) before checking terminal
// errors. Do not return a successful page or cursor on incomplete I/O.
func readOperationalJobRows(rows pgx.Rows, limit int64) ([]OperationSummary, int64, error) {
	defer rows.Close()
	out := []OperationSummary{}
	var last, next int64
	for rows.Next() {
		var j OperationSummary
		var seq int64
		if err := rows.Scan(&seq, &j.ID, &j.Node, &j.Resource, &j.Action, &j.State, &j.CurrentWriter, &j.CreatedAt, &j.FinishedAt, &j.Observed); err != nil {
			return nil, 0, diagnostic.Wrap("operations.jobs.decode", err)
		}
		if int64(len(out)) == limit {
			next = last
			break
		}
		last = seq
		// Match the panel guidance without disclosing a scoped receipt or command.
		switch j.State {
		case "uncertain":
			j.NextAction = "verify_current_state"
		case "rejected":
			j.NextAction = "review_receipt"
		}
		out = append(out, j)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, diagnostic.Wrap("operations.jobs.iterate", err)
	}
	return out, next, nil
}
func (s *Store) ReadOperationalOverview(ctx context.Context) (OperationalOverview, error) {
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return OperationalOverview{}, err
	}
	defer tx.Rollback(ctx)
	out, err := s.readOperationalOverviewFrom(ctx, tx, at)
	if err != nil {
		return OperationalOverview{}, err
	}
	return out, diagnostic.Wrap("operations.overview.commit", tx.Commit(ctx))
}

func (s *Store) readOperationalOverviewFrom(ctx context.Context, tx pgx.Tx, at time.Time) (OperationalOverview, error) {
	out := OperationalOverview{Epoch: s.epoch}
	var err error
	out.AsOf = at
	for _, x := range []struct {
		target *[]OperationalCount
		query  string
	}{
		{&out.Nodes, `SELECT CASE WHEN revoked THEN 'revoked' WHEN NOT enrolled THEN 'not_enrolled' ELSE 'enrolled' END,count(*) FROM nodes GROUP BY 1 ORDER BY 1`},
		{&out.Resources, `SELECT split_part(resource,':',1),count(*) FROM resource_authority GROUP BY 1 ORDER BY 1`},
		{&out.Jobs, `SELECT state,count(*) FROM jobs GROUP BY 1 ORDER BY 1`},
	} {
		rows, err := tx.Query(ctx, x.query)
		if err != nil {
			return out, diagnostic.Wrap("operations.overview.query", err)
		}
		*x.target = []OperationalCount{}
		for rows.Next() {
			var c OperationalCount
			if err = rows.Scan(&c.State, &c.Count); err != nil {
				rows.Close()
				return out, diagnostic.Wrap("operations.overview.decode", err)
			}
			*x.target = append(*x.target, c)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return out, diagnostic.Wrap("operations.overview.iterate", err)
		}
	}
	out.RecentJobs, _, err = s.readOperationalJobs(ctx, tx, BrowseQuery{}, 0, s.operatingDefaults().JobPreview)
	return out, err
}

// Stream evidence uses the existing owner history read path without a new
// retention or freshness policy.
func (s *Store) ListTelemetryStreams(ctx context.Context, node, raw string) (TelemetryStreamPage, error) {
	return s.streamPage(ctx, node, raw)
}
