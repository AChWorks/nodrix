package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

const (
	connectionGroup    = "group"
	connectionWorkflow = "workflow"
)

func validConnectionKind(k string) bool { return k == connectionGroup || k == connectionWorkflow }

// A logical association only. Neither membership nor retirement grants,
// releases, stops or removes a native resource. Shared members can appear
// in independent groups. Workflow identities have their own namespace.
type ConnectionDocument struct {
	Name    string             `json:"name"`
	Pair    *CreationPair      `json:"pair,omitempty"`
	Retired bool               `json:"retired"`
	Members []InspectSelection `json:"members"`
}
type ConnectionChange struct {
	CatalogEdit
	Kind string `json:"kind,omitempty"`
	ID   string `json:"id"`
	ConnectionDocument
}
type ConnectionRecord struct {
	Kind             string `json:"kind,omitempty"`
	ID               string `json:"id"`
	Revision         int64  `json:"revision"`
	WriterGeneration string `json:"writer_generation"`
	ConnectionDocument
	UpdatedBy    string    `json:"updated_by"`
	UpdatedAt    time.Time `json:"updated_at"`
	changeDigest string
}
type ConnectionSummary struct {
	External         *ExternalReport         `json:"external,omitempty"`
	CanExternalCheck bool                    `json:"can_external_check,omitempty"`
	Health           *ConnectionHealth       `json:"health,omitempty"`
	Checks           []ConnectionCheck       `json:"checks,omitempty"`
	Kind             string                  `json:"kind"`
	ID               string                  `json:"id"`
	Name             string                  `json:"name"`
	Revision         int64                   `json:"revision"`
	Retired          bool                    `json:"retired"`
	Nodes            []string                `json:"nodes"`
	Engines          []string                `json:"engines"`
	Members          int                     `json:"members"`
	Progress         *CreationPlanProgress   `json:"progress,omitempty"`
	ManageAllowed    bool                    `json:"manage_allowed,omitempty"`
	RuntimeState     string                  `json:"runtime_state"`
	NativeEvidence   []ConnectionListMember  `json:"native_evidence,omitempty"`
	Traffic          []ConnectionListTraffic `json:"traffic,omitempty"`
}
type ConnectionSelection struct {
	Kind     string           `json:"kind"`
	ID       string           `json:"id"`
	Revision int64            `json:"revision,omitempty"` // explicit group revision; zero selects current
	Policy   *DiscoveryPolicy `json:"policy,omitempty"`
}
type ConnectionDetail struct {
	ConnectionSummary
	NameRevision            int64                  `json:"name_revision,omitempty"`
	Group                   *ConnectionRecord      `json:"group,omitempty"`
	CurrentRevision         int64                  `json:"current_revision"`
	CurrentWriterGeneration string                 `json:"current_writer_generation"`
	Evidence                CreationEvidenceReport `json:"evidence"`
}

func validConnectionName(name string) bool {
	return strings.TrimSpace(name) != "" && !strings.ContainsRune(name, 0)
}

func normalizeConnectionChange(v ConnectionChange) (ConnectionChange, error) {
	if !v.CatalogEdit.valid() || !protocol.ValidID(v.ID) || !validConnectionName(v.Name) || v.Kind != "" || v.Members == nil {
		return v, catalogInvalid("connection")
	}
	if v.Pair != nil && !v.Pair.valid() {
		return v, invalidCreationPair()
	}
	if _, err := explicitConnectionMembers(v.Members); err != nil {
		return v, err
	}
	return v, nil
}

func readConnectionRecord(ctx context.Context, q rowReader, id string, revision int64) (out ConnectionRecord, err error) {
	return scanConnectionRecord(q.QueryRow(ctx, `SELECT id,revision,writer_generation,document,change_sha256,actor,created_at
FROM connection_revisions WHERE id=$1 AND ($2=0 OR revision=$2) ORDER BY revision DESC LIMIT 1`, id, revision))
}

func scanConnectionRecord(row pgx.Row) (out ConnectionRecord, err error) {
	var raw []byte
	err = row.Scan(&out.ID, &out.Revision, &out.WriterGeneration, &raw, &out.changeDigest, &out.UpdatedBy, &out.UpdatedAt)
	if err != nil {
		return out, err
	}
	return validateConnectionRecord(out, raw)
}

func validateConnectionRecord(out ConnectionRecord, raw []byte) (ConnectionRecord, error) {
	if json.Unmarshal(raw, &out.ConnectionDocument) != nil || out.Revision <= 0 || out.UpdatedBy == "" {
		return ConnectionRecord{}, connectionIntegrity()
	}
	// The persisted document contains the exact reference selection, not
	// duplicated spec or credential. Verify the canonical submitted edit.
	v := ConnectionChange{ID: out.ID, CatalogEdit: CatalogEdit{WriterGeneration: out.WriterGeneration, ExpectedRevision: out.Revision - 1}, ConnectionDocument: out.ConnectionDocument}
	if _, err := normalizeConnectionChange(v); err != nil {
		return ConnectionRecord{}, connectionIntegrity()
	}
	digest, err := catalogDigest(v, out.UpdatedBy)
	if err != nil || digest != out.changeDigest {
		return ConnectionRecord{}, connectionIntegrity()
	}
	return out, nil
}
func connectionIntegrity() error {
	return diagnostic.Known("connection.read", "integrity", errors.New("invalid retained connection revision"))
}

func (s *Store) SaveConnection(ctx context.Context, v ConnectionChange, actor string) (ConnectionRecord, error) {
	return s.saveConnection(ctx, v, actor, nil)
}

type connectionAuthorize func([]accessPair) error

// Native members use their actual resource scope. Pair-only participants
// have no native resource, so scope their explicit logical association.
// An empty non-pair group has only the logical association itself.
func connectionScope(id string, pair *CreationPair, members []InspectSelection) []accessPair {
	scope := []accessPair{}
	covered := map[string]bool{}
	for _, sel := range members {
		scope = append(scope, accessPair{sel.Node, sel.Resource})
		covered[sel.Node] = true
	}
	if pair != nil {
		for _, node := range []string{pair.NodeA, pair.NodeB} {
			if !covered[node] {
				scope = append(scope, accessPair{node, "connection:" + id})
			}
		}
	}
	if len(scope) == 0 {
		scope = append(scope, accessPair{"*", "connection:" + id})
	}
	return scope
}
func connectionReadScope(d ConnectionDetail, members []CreationPairMember) []accessPair {
	selections := make([]InspectSelection, 0, len(members))
	for _, m := range members {
		selections = append(selections, m.Selection)
	}
	return connectionScope(d.ID, d.Evidence.Pair, selections)
}
func (s *Store) saveConnection(ctx context.Context, v ConnectionChange, actor string, allow connectionAuthorize) (out ConnectionRecord, err error) {
	if v.Kind == connectionWorkflow {
		return s.saveWorkflowConnectionName(ctx, v, actor, allow)
	}
	if v.Kind == connectionGroup {
		v.Kind = ""
	}
	v, err = normalizeConnectionChange(v)
	if err != nil {
		return out, err
	}
	if actor == "" {
		return out, catalogInvalid("connection")
	}
	if allow != nil {
		if err = allow(connectionScope(v.ID, v.Pair, v.Members)); err != nil {
			return out, err
		}
	}
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return out, err
	}
	err = s.catalogWrite(ctx, "connection", v.ID, v.WriterGeneration, func(tx pgx.Tx) error {
		old, e := readConnectionRecord(ctx, tx, v.ID, 0)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return diagnostic.Wrap("connection.read", e)
		}
		if e == nil && allow != nil {
			if e = allow(connectionScope(old.ID, old.Pair, old.Members)); e != nil {
				return e
			}
		}
		retry, e := v.CatalogEdit.next("connection", old.Revision, old.changeDigest, digest)
		if e != nil {
			return e
		}
		if retry {
			out = old
			return nil
		}
		// A selected pair can describe an external/direct connection with
		// no managed resource at all. Keep older unrestricted groups valid.
		if !equalCreationPair(v.Pair, old.Pair) {
			if e = checkCreationPairNodes(ctx, tx, v.Pair); e != nil {
				return e
			}
		}
		var newUses []accessPair
		for _, sel := range v.Members {
			if !v.Retired && (old.Retired || !slices.Contains(old.Members, sel)) {
				newUses = append(newUses, accessPair{sel.Node, sel.Resource})
			}
		}
		if e = lockCleanupReferenceNodes(ctx, tx, newUses); e != nil {
			return e
		}
		// A metadata edit may preserve a historical selection. A newly
		// selected member must be the current effective record at review.
		// The selection can subsequently become stale; never auto-rebind.
		for _, sel := range v.Members {
			if slices.Contains(old.Members, sel) {
				continue
			}
			m := CreationPairMember{Selection: sel}
			if e = s.readPairMemberRecord(ctx, tx, &m); e != nil {
				return e
			}
			if m.Current == nil || !samePairSelection(m.Current.Selection, sel) {
				return catalogConflict("connection")
			}
		}
		next := v.ExpectedRevision + 1
		_, e = tx.Exec(ctx, `INSERT INTO connection_revisions(id,revision,writer_generation,document,change_sha256,actor) VALUES($1,$2,$3,$4,$5,$6)`, v.ID, next, s.writerGeneration, v.ConnectionDocument, digest, actor)
		if e != nil {
			return diagnostic.Wrap("connection.revision", e)
		}
		out, e = readConnectionRecord(ctx, tx, v.ID, next)
		return diagnostic.Wrap("connection.readback", e)
	})
	return
}

func summarizeConnection(kind, id, name string, revision int64, retired bool, members []CreationPairMember, pair *CreationPair, progress *CreationPlanProgress) ConnectionSummary {
	out := ConnectionSummary{Kind: kind, ID: id, Name: name, Revision: revision, Retired: retired, Nodes: []string{}, Engines: []string{}, Members: len(members), Progress: progress, RuntimeState: "detail_required"}
	if pair != nil {
		out.Nodes = append(out.Nodes, pair.NodeA, pair.NodeB)
	}
	for _, m := range members {
		out.Nodes = append(out.Nodes, m.Selection.Node)
		engine, _, _ := strings.Cut(m.Selection.Resource, ":")
		out.Engines = append(out.Engines, engine)
	}
	slices.Sort(out.Nodes)
	out.Nodes = slices.Compact(out.Nodes)
	slices.Sort(out.Engines)
	out.Engines = slices.Compact(out.Engines)
	return out
}

// Serialize a reviewed selection with edits and retirement before taking node locks.
func lockConnectionSelection(ctx context.Context, tx pgx.Tx, kind, id string) error {
	if kind == connectionWorkflow {
		return lockCreationWorkflow(ctx, tx, id)
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))", "nodrix:connection:"+id)
	return err
}

// Read the existing immutable workflow membership or an explicit group,
// never a duplicate projection stored as another native authority.
func (s *Store) connectionFrom(ctx context.Context, tx pgx.Tx, sel ConnectionSelection) (ConnectionDetail, []CreationPairMember, error) {
	out, members, _, err := s.loadConnection(ctx, tx, sel)
	return out, members, err
}

type connectionPlanSnapshot struct {
	plans []retainedCreationPlan
	view  CreationPlanView
}

func (s *Store) loadConnection(ctx context.Context, tx pgx.Tx, sel ConnectionSelection) (ConnectionDetail, []CreationPairMember, *connectionPlanSnapshot, error) {
	var out ConnectionDetail
	if !protocol.ValidID(sel.ID) || !validConnectionKind(sel.Kind) || sel.Revision < 0 {
		return out, nil, nil, catalogInvalid("connection")
	}
	switch sel.Kind {
	case connectionGroup:
		r, err := readConnectionRecord(ctx, tx, sel.ID, sel.Revision)
		if err != nil {
			return out, nil, nil, err
		}
		members, err := explicitConnectionMembers(r.Members)
		if err != nil {
			return out, nil, nil, err
		}
		out.Group = &r
		out.Evidence.Pair = r.Pair
		if err = tx.QueryRow(ctx, "SELECT max(revision) FROM connection_revisions WHERE id=$1", sel.ID).Scan(&out.CurrentRevision); err != nil {
			return out, nil, nil, err
		}
		out.ConnectionSummary = summarizeConnection(sel.Kind, r.ID, r.Name, r.Revision, r.Retired, members, r.Pair, nil)
		return out, members, nil, nil
	case connectionWorkflow:
		if sel.Revision != 0 {
			return out, nil, nil, catalogInvalid("connection")
		}
		plans, history, err := s.readCreationPlansFrom(ctx, tx, sel.ID)
		if err != nil {
			return out, nil, nil, err
		}
		v, err := s.creationPlanView(plans, history)
		if err != nil {
			return out, nil, nil, err
		}
		if v.Plan.Pair == nil {
			return out, nil, nil, pgx.ErrNoRows
		}
		members := creationPairMembers(plans, history)
		out.CurrentRevision = v.Plan.Revision
		name := plans[0].Name
		if name == "" {
			name = sel.ID
		}
		named, err := readWorkflowConnectionName(ctx, tx, sel.ID)
		if err == nil {
			name, out.NameRevision = named.Name, named.Revision
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return out, nil, nil, err
		}
		out.ConnectionSummary = summarizeConnection(sel.Kind, sel.ID, name, v.Plan.Revision, history.Retirement != nil || history.Deletion == nil && v.Progress.Failure != nil, members, v.Plan.Pair, &v.Progress)
		out.Evidence.WorkflowID, out.Evidence.Pair, out.Evidence.Progress = sel.ID, v.Plan.Pair, &v.Progress
		return out, members, &connectionPlanSnapshot{plans, v}, nil
	}
	return out, nil, nil, catalogInvalid("connection")
}

func (s *Store) ReadConnectionDetail(ctx context.Context, sel ConnectionSelection) (ConnectionDetail, error) {
	out, _, err := s.readConnectionDetail(ctx, sel, "", nil)
	return out, err
}

// ReadPanelConnectionDetail resolves the owner status and membership from
// one snapshot. Scoped readers retain separate grants for these projections.
func (s *Store) ReadPanelConnectionDetail(ctx context.Context, sel ConnectionSelection, owner string) (ConnectionDetail, *CreationOwnerStatus, error) {
	if owner == "" {
		return ConnectionDetail{}, nil, accessDenied()
	}
	return s.readConnectionDetail(ctx, sel, owner, nil)
}
func (s *Store) readConnectionDetail(ctx context.Context, sel ConnectionSelection, panelOwner string, principal *accessPrincipal) (ConnectionDetail, *CreationOwnerStatus, error) {
	p := s.DiscoveryPolicy()
	if sel.Policy != nil {
		p = *sel.Policy
	}
	if !validDiscoveryPolicy(p) {
		return ConnectionDetail{}, nil, catalogInvalid("connection")
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return ConnectionDetail{}, nil, err
	}
	defer tx.Rollback(ctx)
	out, members, workflow, err := s.loadConnection(ctx, tx, sel)
	if err != nil {
		return out, nil, err
	}
	var allowJob func(protocol.Command) bool
	if principal != nil {
		allowJob = func(c protocol.Command) bool { return principal.command("job", c, false) == nil }
		if err = principal.requirePairs("connection_detail", "", connectionReadScope(out, members)); err != nil {
			return ConnectionDetail{}, nil, err
		}
	}
	out, err = s.qualifyConnectionDetail(ctx, tx, at, p, out, members, allowJob)
	if err != nil {
		return ConnectionDetail{}, nil, err
	}
	if out.CurrentRevision == out.Revision && !out.Retired {
		scope := connectionReadScope(out, members)
		out.CanExternalCheck = principal == nil || principal.requirePairs("external_check", "", scope) == nil
		rows := []ConnectionSummary{out.ConnectionSummary}
		if principal == nil || principal.hasOperation("probe_health") {
			if err = s.fillConnectionChecks(ctx, tx, at, p, rows, [][]CreationPairMember{members}, principal, true); err != nil {
				return out, nil, err
			}
		}
		if principal == nil || principal.requirePairs("external_health", "", scope) == nil {
			if err = s.fillExternal(ctx, tx, at, p, rows, []int{0}, ""); err != nil {
				return out, nil, err
			}
		}
		out.ConnectionSummary = rows[0]
	}
	var status *CreationOwnerStatus
	if panelOwner != "" && workflow != nil {
		current, e := s.creationStatusForView(ctx, tx, workflow.plans, workflow.view, nil, panelOwner)
		if e != nil {
			return ConnectionDetail{}, nil, e
		}
		status = &current
	}
	return out, status, diagnostic.Wrap("connection.detail.commit", tx.Commit(ctx))
}

func (s *Store) qualifyConnectionDetail(ctx context.Context, tx pgx.Tx, at time.Time, p DiscoveryPolicy, out ConnectionDetail, members []CreationPairMember, allowJob func(protocol.Command) bool) (ConnectionDetail, error) {
	var err error
	out.Evidence.AsOf, out.Evidence.Policy, out.Evidence.Members = at, p, []CreationEvidenceMember{}
	out.Evidence, err = s.readConnectionEvidenceFrom(ctx, tx, out.Evidence, members)
	if err != nil {
		return out, err
	}
	// A scoped retained inspection is a navigation/resume hint only, not
	// current native proof. Reuse the same detail snapshot and Job store.
	if err = s.fillConnectionMemberInspections(ctx, tx, out.Evidence.Members, allowJob); err != nil {
		return ConnectionDetail{}, err
	}
	// The individual observations carry independent freshness and
	// ownership context; avoid collapsing them to invented peer health.
	out.RuntimeState = "member_evidence"
	out.CurrentWriterGeneration = s.writerGeneration
	return out, nil
}

func (s *Store) ListConnections(ctx context.Context, q BrowseQuery) (BrowsePage[ConnectionSummary], error) {
	return s.listConnections(ctx, q, nil)
}
func (s *Store) listConnections(ctx context.Context, q BrowseQuery, principal *accessPrincipal) (BrowsePage[ConnectionSummary], error) {
	out := BrowsePage[ConnectionSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []ConnectionSummary{}}
	pos, limit, err := s.browsePosition("connections", q)
	if err != nil {
		return out, err
	}
	snap := s.qualitySnapshot(ctx)
	var tx pgx.Tx
	var at time.Time
	if snap != nil {
		tx, at = snap.tx, snap.at
	} else {
		tx, at, err = beginBrowse(ctx, s)
		if err != nil {
			return out, err
		}
		defer tx.Rollback(ctx)
	}
	out.AsOf = at

	var nodes []string
	if q.Node != "" {
		nodes = []string{q.Node}
	}
	batchSize := limit + 1
	var allow, allowDetail connectionAuthorize
	var canEvidence, canHistory func(InspectSelection) bool
	if principal != nil {
		allow, allowDetail = principal.connectionAuthorizer("connections"), principal.connectionAuthorizer("connection_detail")
		canEvidence, canHistory = principal.connectionListEvidenceAllowed, principal.connectionListHistoryAllowed
		batchSize = max(batchSize, 64)
	}
	if snap != nil {
		batchSize = projectedWorkflowBatch
	}
	var visibleMembers [][]CreationPairMember
	var visibleExternal []int
	err = s.visitConnections(ctx, tx, pos.LastNode, pos.LastResource, nodes, q.Search, batchSize, allow, func(d ConnectionSummary, scope []accessPair, members []CreationPairMember) (bool, error) {
		if q.State == "active" && d.Retired || q.State == "retired" && !d.Retired {
			return true, nil
		}
		if int64(len(out.Items)) == limit {
			last := out.Items[len(out.Items)-1]
			pos.LastNode, pos.LastResource = last.ID, last.Kind
			out.NextCursor, err = cursorEncode(pos)
			return false, err
		}
		// Quality choices need only catalog metadata. Defer all probe and
		// history reads to the separately authorized report.
		if snap != nil {
			snap.choices[QualityConnection{d.Kind, d.ID}] = connectionProjection{d, members, scope}
			out.Items = append(out.Items, d)
			return true, nil
		}
		d.ManageAllowed = true
		if allowDetail != nil {
			if e := allowDetail(scope); errors.Is(e, ErrDenied) {
				d.ManageAllowed = false
			} else if e != nil {
				return false, e
			}
		}
		if !d.ManageAllowed && d.Kind == connectionWorkflow && principal != nil && principal.hasOperation("creation_status") {
			plans, history, e := s.readCreationPlansFrom(ctx, tx, d.ID)
			if e == nil {
				e = principal.authorizeCreationStatus(plans, history)
			}
			if e == nil {
				d.ManageAllowed = true
			} else if !errors.Is(e, ErrDenied) {
				return false, e
			}
		}
		if !d.Retired && (principal == nil || principal.requirePairs("external_health", "", scope) == nil) {
			visibleExternal = append(visibleExternal, len(out.Items))
		}
		out.Items = append(out.Items, d)
		visibleMembers = append(visibleMembers, members)
		return true, nil
	})
	if err != nil || snap != nil {
		return out, err
	}
	if err = s.fillConnectionListEvidence(ctx, tx, at, out.Items, visibleMembers, canEvidence); err != nil {
		return out, err
	}
	if principal == nil || principal.hasOperation("probe_health") {
		if err = s.fillConnectionChecks(ctx, tx, at, s.DiscoveryPolicy(), out.Items, visibleMembers, principal, false); err != nil {
			return out, err
		}
	}
	if err = s.fillExternal(ctx, tx, at, s.DiscoveryPolicy(), out.Items, visibleExternal, ""); err != nil {
		return out, err
	}
	if err = s.fillOptionalConnectionListTraffic(ctx, tx, out.Items, visibleMembers, canHistory); err != nil {
		return out, err
	}
	return out, diagnostic.Wrap("connection.list.commit", tx.Commit(ctx))
}

// Page both sources by the same stable tuple. Equal names/IDs do not
// merge unrelated groups and workflows. Filters run before pagination.
const connectionCandidateCTE = `WITH candidates AS (
SELECT r.id,'group' AS kind FROM connection_revisions r
WHERE r.id >= $1 AND NOT EXISTS(SELECT 1 FROM connection_revisions newer WHERE newer.id=r.id AND newer.revision>r.revision)
AND (coalesce(cardinality($3::text[]),0)=0 OR r.document->'pair'->>'node_a'=ANY($3) OR r.document->'pair'->>'node_b'=ANY($3) OR EXISTS(SELECT 1 FROM jsonb_array_elements(r.document->'members') m WHERE m->>'node'=ANY($3)))
AND ($4='' OR strpos(lower(r.id),lower($4))>0 OR strpos(lower(r.document->>'name'),lower($4))>0
 OR strpos(lower(r.document->'pair'->>'node_a'),lower($4))>0 OR strpos(lower(r.document->'pair'->>'node_b'),lower($4))>0
 OR EXISTS(SELECT 1 FROM jsonb_array_elements(r.document->'members') m WHERE strpos(lower(m->>'node'),lower($4))>0))
UNION ALL
SELECT p.workflow_id,'workflow' FROM creation_workflow_plans p
JOIN creation_workflow_plans initial ON initial.workflow_id=p.workflow_id AND initial.revision=1
LEFT JOIN LATERAL (SELECT name FROM connection_workflow_names n WHERE n.workflow_id=p.workflow_id ORDER BY revision DESC LIMIT 1) named ON true
WHERE p.workflow_id >= $1 AND p.selection ? 'pair'
AND NOT EXISTS(SELECT 1 FROM creation_workflow_plans newer WHERE newer.workflow_id=p.workflow_id AND newer.revision>p.revision)
AND (coalesce(cardinality($3::text[]),0)=0 OR p.selection->'pair'->>'node_a'=ANY($3) OR p.selection->'pair'->>'node_b'=ANY($3))
AND ($4='' OR strpos(lower(p.workflow_id),lower($4))>0 OR strpos(lower(COALESCE(named.name,NULLIF(initial.selection->>'name',''),p.workflow_id)),lower($4))>0 OR strpos(lower(p.selection->'pair'->>'node_a'),lower($4))>0 OR strpos(lower(p.selection->'pair'->>'node_b'),lower($4))>0)
)`

const connectionCandidates = connectionCandidateCTE + ` SELECT id,kind FROM candidates WHERE (id,kind)>($1,$2) ORDER BY id,kind LIMIT $5`

// Reuse the exact catalog reader and participant checks for ordinary
// pagination and page-scoped fleet aggregation. A shared association is
// visited once even when several selected nodes participate. The batch
// size bounds buffering, not the number of associations examined.
func (s *Store) visitConnections(ctx context.Context, tx pgx.Tx, afterID, afterKind string, nodes []string, search string, batchSize int64, allow connectionAuthorize, visit func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error)) error {
	return s.visitConnectionsOfKind(ctx, tx, afterID, afterKind, nodes, search, batchSize, "", allow, visit)
}

func (s *Store) visitConnectionsOfKind(ctx context.Context, tx pgx.Tx, afterID, afterKind string, nodes []string, search string, batchSize int64, kind string, allow connectionAuthorize, visit func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error)) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		query := connectionCandidates
		if kind == connectionWorkflow {
			query = connectionCandidateCTE + ` SELECT id,kind FROM candidates WHERE (id,kind)>($1,$2) AND kind='workflow' ORDER BY id,kind LIMIT $5`
		}
		rows, err := tx.Query(ctx, query, afterID, afterKind, nodes, search, batchSize)
		if err != nil {
			return diagnostic.Wrap("connection.list", err)
		}
		selections, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (QualityConnection, error) {
			var v QualityConnection
			err := row.Scan(&v.ID, &v.Kind)
			return v, err
		})
		if err != nil {
			return err
		}
		var batch map[QualityConnection]connectionProjection
		if snap := s.qualitySnapshot(ctx); snap != nil {
			batch, err = snap.connectionProjections(ctx, selections)
			if err != nil {
				return err
			}
		}
		for _, sel := range selections {
			afterID, afterKind = sel.ID, sel.Kind
			c, ok := batch[sel]
			if batch == nil {
				d, members, err := s.connectionFrom(ctx, tx, ConnectionSelection{Kind: sel.Kind, ID: sel.ID})
				if err != nil {
					return err
				}
				c = connectionProjection{d.ConnectionSummary, members, connectionReadScope(d, members)}
			} else if !ok {
				return pgx.ErrNoRows
			}
			if allow != nil {
				if err = allow(c.scope); errors.Is(err, ErrDenied) {
					continue
				}
				if err != nil {
					return err
				}
			}
			next, err := visit(c.row, c.scope, c.members)
			if err != nil || !next {
				return err
			}
		}
		if int64(len(selections)) < batchSize {
			return nil
		}
	}
}
