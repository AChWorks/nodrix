package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// An endpoint ID is stable within its service. Its locator is logical
// intent, independent of a physical listener, carrier or provider.
type ServiceEndpoint struct {
	ID       string `json:"id"`
	Address  string `json:"address"`
	Protocol string `json:"protocol"`
	Port     uint16 `json:"port,omitempty"`
	// Optional declared intent. Never infer a role from an ID, address or order.
	Role string `json:"role,omitempty"`
}

// One selected native record may be shared by several endpoints. An
// empty endpoint set denotes a service-wide dependency.
type ServiceBindingSelection struct {
	Selection InspectSelection `json:"selection"`
	Endpoints []string         `json:"endpoints"`
}

type ServiceChange struct {
	CatalogEdit
	ID         string                    `json:"id"`
	Name       string                    `json:"name"`
	Retired    bool                      `json:"retired"`
	Endpoints  []ServiceEndpoint         `json:"endpoints"`
	Bindings   []ServiceBindingSelection `json:"bindings"`
	PathRunIDs []string                  `json:"path_run_ids"`
}

type ServiceBinding struct {
	ServiceBindingSelection
	RecordedFence    int64  `json:"recorded_fence"`
	SpecSHA256       string `json:"spec_sha256"`
	Present          bool   `json:"recorded_present"`
	LocalAuthority   bool   `json:"recorded_local_authority"`
	DesiredLifecycle string `json:"desired_lifecycle,omitempty"`
	NativeLifecycle  string `json:"native_lifecycle,omitempty"`
	// Scope is derived from the exact native selection, not caller input.
	Dependencies []accessPair `json:"dependencies"`
}
type ServicePathEvidence struct {
	RunID        string       `json:"run_id"`
	PlanID       string       `json:"plan_id"`
	Revision     uint64       `json:"revision"`
	IntentSHA256 string       `json:"intent_sha256"`
	Dependencies []accessPair `json:"dependencies"`
}
type ServiceDocument struct {
	Name      string                `json:"name"`
	Retired   bool                  `json:"retired"`
	Endpoints []ServiceEndpoint     `json:"endpoints"`
	Bindings  []ServiceBinding      `json:"bindings"`
	Paths     []ServicePathEvidence `json:"paths"`
}
type ServiceRecord struct {
	ID               string `json:"id"`
	Revision         int64  `json:"revision"`
	WriterGeneration string `json:"writer_generation"`
	ServiceDocument
	UpdatedAt    time.Time `json:"updated_at"`
	UpdatedBy    string    `json:"updated_by"`
	scope        []accessPair
	changeDigest string
}
type ServiceBindingState struct {
	Node     string `json:"node"`
	Resource string `json:"resource"`
	State    string `json:"state"`
	// Supplemental local evidence only for explicit Monitoring reads and
	// independently authorized native diagnostic scope.
	Runtime       *RuntimeSelection `json:"runtime,omitempty"`
	RuntimeState  string            `json:"runtime_state,omitempty"`
	RuntimeReason string            `json:"runtime_reason,omitempty"`
}
type ServiceSelection struct {
	ID         string `json:"id"`
	Revision   int64  `json:"revision,omitempty"`
	Monitoring bool   `json:"monitoring,omitempty"`
}
type ServiceView struct {
	AsOf                       time.Time             `json:"as_of"`
	Record                     ServiceRecord         `json:"record"`
	ControllerWriterGeneration string                `json:"controller_writer_generation"`
	CurrentRevision            int64                 `json:"current_revision"`
	Bindings                   []ServiceBindingState `json:"binding_states"`
}

// Service validation reports the affected field, without reflecting caller data.
func serviceValidation(field, detail string) error {
	return diagnostic.Known("service.validation."+field, "validation", errors.New(detail))
}

func normalizeServiceChange(v ServiceChange) (ServiceChange, error) {
	if !v.CatalogEdit.valid() {
		return v, serviceValidation("revision", "select a valid service revision and writer")
	}
	if !protocol.ValidID(v.ID) {
		return v, serviceValidation("id", "enter a valid service ID")
	}
	if strings.TrimSpace(v.Name) == "" || strings.ContainsRune(v.Name, 0) {
		return v, serviceValidation("name", "enter a valid service name")
	}
	if v.Endpoints == nil || v.Bindings == nil || v.PathRunIDs == nil {
		return v, serviceValidation("collections", "select endpoints, bindings and path runs; empty lists are allowed")
	}
	ids := map[string]bool{}
	for _, e := range v.Endpoints {
		switch e.Role {
		case "", "client", "ingress", "origin", "destination":
		default:
			return v, serviceValidation("endpoint_role", "select a logical endpoint role or leave it unspecified")
		}
		if !protocol.ValidID(e.ID) || ids[e.ID] {
			return v, serviceValidation("endpoint_id", "each endpoint needs a valid, unique ID")
		}
		if strings.TrimSpace(e.Address) == "" || strings.ContainsRune(e.Address, 0) {
			return v, serviceValidation("endpoint_address", "enter a valid address for each endpoint")
		}
		if !protocol.ValidID(e.Protocol) {
			return v, serviceValidation("endpoint_protocol", "enter a valid protocol for each endpoint")
		}
		if (e.Protocol == "tcp" || e.Protocol == "udp") && e.Port == 0 {
			return v, serviceValidation("endpoint_port", "TCP and UDP endpoints need a nonzero port")
		}
		ids[e.ID] = true
	}
	seen := map[accessPair]bool{}
	v.Bindings = append([]ServiceBindingSelection{}, v.Bindings...)
	for i, b := range v.Bindings {
		sel := b.Selection
		sel.Lifecycle = false
		b.Selection = sel
		key := accessPair{sel.Node, sel.Resource}
		if sel.ID != "" || !protocol.ValidID(sel.Node) || !accessResource(sel.Resource) || !protocol.ValidID(sel.OperationID) || sel.Fence < 0 ||
			(sel.Source != "central" && sel.Source != "returned") || b.Endpoints == nil || seen[key] {
			return v, serviceValidation("binding", "select each resource once using its exact retained record and an explicit endpoint list")
		}
		seen[key] = true
		b.Endpoints = append([]string{}, b.Endpoints...)
		for _, id := range b.Endpoints {
			if !ids[id] {
				return v, serviceValidation("binding_endpoint", "a resource binding references an endpoint ID not defined in this service")
			}
		}
		slices.Sort(b.Endpoints)
		b.Endpoints = slices.Compact(b.Endpoints)
		v.Bindings[i] = b
	}
	paths := map[string]bool{}
	for _, id := range v.PathRunIDs {
		if !protocol.ValidID(id) || paths[id] {
			return v, serviceValidation("path", "each associated path run needs a valid, unique ID")
		}
		paths[id] = true
	}
	return v, nil
}

func serviceScope(id string, d ServiceDocument) []accessPair {
	out := []accessPair{{"*", "service:" + id}}
	for _, b := range d.Bindings {
		out = append(out, b.Dependencies...)
	}
	for _, p := range d.Paths {
		out = append(out, p.Dependencies...)
	}
	slices.SortFunc(out, func(a, b accessPair) int {
		if c := strings.Compare(a.Node, b.Node); c != 0 {
			return c
		}
		return strings.Compare(a.Resource, b.Resource)
	})
	return slices.Compact(out)
}

func serviceDocumentWithScope(id string, raw, scopeRaw []byte) (ServiceDocument, []accessPair, error) {
	var document ServiceDocument
	var scope []accessPair
	if json.Unmarshal(raw, &document) != nil || json.Unmarshal(scopeRaw, &scope) != nil ||
		!slices.Equal(scope, serviceScope(id, document)) {
		return ServiceDocument{}, nil, diagnostic.Known("service.read", "integrity", errors.New("invalid retained service revision or scope"))
	}
	return document, scope, nil
}

func scanService(row pgx.Row) (out ServiceRecord, err error) {
	var raw, scope []byte
	err = row.Scan(&out.ID, &out.Revision, &out.WriterGeneration, &raw, &scope, &out.changeDigest, &out.UpdatedBy, &out.UpdatedAt)
	if err != nil {
		return out, err
	}
	out.ServiceDocument, out.scope, err = serviceDocumentWithScope(out.ID, raw, scope)
	if err != nil || !protocol.ValidID(out.ID) || out.Revision <= 0 || !protocol.ValidWriterGeneration(out.WriterGeneration) || !protocol.ValidDigest(out.changeDigest) {
		return ServiceRecord{}, diagnostic.Known("service.read", "integrity", errors.New("invalid retained service revision or scope"))
	}
	return out, nil
}

const serviceColumns = "r.service,r.revision,r.writer_generation,r.document,r.scope,r.change_sha256,r.actor,r.created_at"

func (s *Store) readService(ctx context.Context, q rowReader, id string, revision int64) (ServiceRecord, error) {
	return scanService(q.QueryRow(ctx, "SELECT "+serviceColumns+" FROM services s JOIN service_revisions r ON r.service=s.id AND r.revision=CASE WHEN $2=0 THEN s.revision ELSE $2 END WHERE s.id=$1", id, revision))
}

// Authorization is the existing exact scope predicate. A native record's
// scope is captured from the same selection read; no second fetch to
// authorize a potentially different generation.
type serviceAuthorize func([]accessPair) error

func serviceAllowed(allow serviceAuthorize, pairs []accessPair) error {
	if allow != nil {
		return allow(pairs)
	}
	return nil
}
func (s *Store) SaveService(ctx context.Context, v ServiceChange, actor string) (ServiceRecord, error) {
	return s.saveService(ctx, v, actor, nil)
}
func (s *Store) saveService(ctx context.Context, v ServiceChange, actor string, allow serviceAuthorize) (out ServiceRecord, err error) {
	v, err = normalizeServiceChange(v)
	if err != nil {
		return out, err
	}
	if actor == "" {
		return out, catalogInvalid("service")
	}
	if err = serviceAllowed(allow, []accessPair{{"*", "service:" + v.ID}}); err != nil {
		return out, err
	}
	digest, err := catalogDigest(v, actor)
	if err != nil {
		return out, err
	}
	err = s.catalogWrite(ctx, "service", v.ID, v.WriterGeneration, func(tx pgx.Tx) error {
		old, e := s.readService(ctx, tx, v.ID, 0)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return diagnostic.Wrap("service.read", e)
		}
		if e == nil {
			if e = serviceAllowed(allow, old.scope); e != nil {
				return e
			}
		}
		retry, e := v.CatalogEdit.next("service", old.Revision, old.changeDigest, digest)
		if e != nil {
			return e
		}
		if retry {
			out = old
			return nil
		}
		d := ServiceDocument{Name: v.Name, Retired: v.Retired, Endpoints: v.Endpoints, Bindings: []ServiceBinding{}, Paths: []ServicePathEvidence{}}
		for _, b := range v.Bindings {
			sel := b.Selection
			if e = serviceAllowed(allow, []accessPair{{sel.Node, sel.Resource}}); e != nil {
				return e
			}
			// Reuse an unchanged immutable reference for metadata edits even
			// if its underlying resource has since changed or been removed.
			if i := slices.IndexFunc(old.Bindings, func(x ServiceBinding) bool { return x.Selection == sel }); i >= 0 {
				x := old.Bindings[i]
				x.Endpoints = b.Endpoints
				d.Bindings = append(d.Bindings, x)
				continue
			}
			if sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
				return catalogConflict("service")
			}
			record, e := s.readInspectionRecordFrom(ctx, tx, sel)
			if e != nil {
				return e
			}
			if record.Spec.Validate() != nil {
				return diagnostic.Known("service.binding", "integrity", errors.New("invalid retained native resource"))
			}
			pairs := resourceAccessPairs(sel.Node, record.Spec)
			if e = serviceAllowed(allow, pairs); e != nil {
				return e
			}
			raw, e := json.Marshal(record.Spec)
			if e != nil {
				return e
			}
			d.Bindings = append(d.Bindings, ServiceBinding{ServiceBindingSelection: b, RecordedFence: record.RecordedFence, SpecSHA256: protocol.Digest(raw), Present: record.Present, LocalAuthority: record.LocalAuthority, DesiredLifecycle: record.DesiredLifecycle, NativeLifecycle: record.NativeLifecycle, Dependencies: pairs})
		}
		for _, id := range v.PathRunIDs {
			if i := slices.IndexFunc(old.Paths, func(x ServicePathEvidence) bool { return x.RunID == id }); i >= 0 {
				d.Paths = append(d.Paths, old.Paths[i])
				continue
			}
			run, e := s.readPathRun(ctx, tx, id)
			if e != nil {
				if allow != nil && errors.Is(e, pgx.ErrNoRows) {
					return accessDenied()
				}
				return e
			}
			var pairs []accessPair
			for _, direction := range run.Intent.Directions {
				pairs = append(pairs, directionAccessPairs(direction)...)
			}
			if e = serviceAllowed(allow, pairs); e != nil {
				return e
			}
			d.Paths = append(d.Paths, ServicePathEvidence{RunID: id, PlanID: run.Intent.PlanID, Revision: run.Intent.Revision, IntentSHA256: run.Intent.Fingerprint(), Dependencies: pairs})
		}
		scope := serviceScope(v.ID, d)
		if e = serviceAllowed(allow, scope); e != nil {
			return e
		}
		var newUses []accessPair
		if !v.Retired {
			for _, b := range d.Bindings {
				if old.Retired || !slices.ContainsFunc(old.Bindings, func(x ServiceBinding) bool { return x.Selection == b.Selection }) {
					newUses = append(newUses, b.Dependencies...)
					newUses = append(newUses, accessPair{b.Selection.Node, ""})
				}
			}
			for _, path := range d.Paths {
				if old.Retired || !slices.ContainsFunc(old.Paths, func(x ServicePathEvidence) bool { return x.RunID == path.RunID }) {
					newUses = append(newUses, path.Dependencies...)
				}
			}
			if e = lockCleanupReferenceNodes(ctx, tx, newUses); e != nil {
				return e
			}
			for _, b := range d.Bindings {
				if !slices.ContainsFunc(old.Bindings, func(x ServiceBinding) bool { return x.Selection == b.Selection }) {
					current, e := s.readInspectionRecordFrom(ctx, tx, b.Selection)
					if e != nil {
						return e
					}
					raw, e := json.Marshal(current.Spec)
					if e != nil {
						return e
					}
					if protocol.Digest(raw) != b.SpecSHA256 || current.Present != b.Present || current.LocalAuthority != b.LocalAuthority {
						return catalogConflict("service")
					}
				}
			}
		}
		next := v.ExpectedRevision + 1
		if old.Revision == 0 {
			_, e = tx.Exec(ctx, "INSERT INTO services(id,revision) VALUES($1,$2)", v.ID, next)
		} else {
			_, e = tx.Exec(ctx, "UPDATE services SET revision=$2 WHERE id=$1", v.ID, next)
		}
		if e != nil {
			return diagnostic.Wrap("service.identity", e)
		}
		_, e = tx.Exec(ctx, `INSERT INTO service_revisions(service,revision,writer_generation,document,scope,change_sha256,actor) VALUES($1,$2,$3,$4,$5,$6,$7)`, v.ID, next, s.writerGeneration, d, scope, digest, actor)
		if e != nil {
			return diagnostic.Wrap("service.revision", e)
		}
		out, e = s.readService(ctx, tx, v.ID, next)
		return diagnostic.Wrap("service.readback", e)
	})
	return
}

func (s *Store) ReadService(ctx context.Context, id string, revision int64) (ServiceView, error) {
	return s.readServiceView(ctx, id, revision, nil, nil)
}

func (s *Store) ReadServiceMonitoring(ctx context.Context, id string, revision int64) (ServiceView, error) {
	return s.readServiceView(ctx, id, revision, nil, func(InspectSelection) bool { return true })
}
func (s *Store) readServiceView(ctx context.Context, id string, revision int64, allow serviceAuthorize, monitor func(InspectSelection) bool) (out ServiceView, err error) {
	if !protocol.ValidID(id) || revision < 0 {
		return out, catalogInvalid("service")
	}
	if err = serviceAllowed(allow, []accessPair{{"*", "service:" + id}}); err != nil {
		return out, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.Record, err = s.readService(ctx, tx, id, revision)
	if err != nil {
		return out, diagnostic.Wrap("service.read", err)
	}
	if err = serviceAllowed(allow, out.Record.scope); err != nil {
		return ServiceView{}, err
	}
	out.ControllerWriterGeneration = s.writerGeneration
	out.AsOf = at
	if err = tx.QueryRow(ctx, "SELECT revision FROM services WHERE id=$1", id).Scan(&out.CurrentRevision); err != nil {
		return out, err
	}
	out.Bindings = []ServiceBindingState{}
	var expectations []evidence.RuntimeExpectation
	var indices []int
	for _, b := range out.Record.Bindings {
		sel := b.Selection
		state := "historical_writer"
		var current inspectionRecord
		if sel.Epoch == s.epoch && sel.WriterGeneration == s.writerGeneration {
			record, e := s.readInspectionRecordFrom(ctx, tx, sel)
			if errors.Is(e, ErrConflict) {
				state = "selection_changed"
			} else if e != nil {
				return ServiceView{}, e
			} else {
				current = record
				raw, e := json.Marshal(record.Spec)
				if e != nil {
					return ServiceView{}, e
				}
				state = "selection_changed"
				if record.RecordedFence == b.RecordedFence && record.Present == b.Present && record.LocalAuthority == b.LocalAuthority && record.DesiredLifecycle == b.DesiredLifecycle && record.NativeLifecycle == b.NativeLifecycle && protocol.Digest(raw) == b.SpecSHA256 {
					state = "retained_match"
				}
			}
		}
		row := ServiceBindingState{Node: sel.Node, Resource: sel.Resource, State: state}
		if monitor != nil {
			row.RuntimeState, row.RuntimeReason = "unknown", state
			switch {
			case !monitor(sel):
				row.RuntimeState, row.RuntimeReason = "not_read", "monitoring_diagnosis_scope"
			case state != "retained_match":
			case current.RecordedFence != sel.Fence:
				row.RuntimeReason = "selection_changed"
			case current.DesiredLifecycle == protocol.InstanceStopped:
				row.RuntimeReason = "intentionally_stopped"
			case current.DesiredLifecycle == protocol.InstanceDetached:
				row.RuntimeReason = "detached"
			case !current.Present:
				row.RuntimeReason = "managed_configuration_absent"
			default:
				switch protocol.TelemetryKind(sel.Resource) {
				case protocol.TelemetrySTL, protocol.TelemetryBackhaul, protocol.TelemetryFRP:
					// Reuse exact current-record selection, including writer
					// and central/returned precedence. A service reference
					// must never silently adopt a later native revision.
					member := CreationPairMember{Selection: sel}
					if e := s.readPairMemberRecord(ctx, tx, &member); e != nil {
						return ServiceView{}, e
					}
					row.RuntimeReason = member.RecordState
					if member.RecordState == "retained_match" && member.Current != nil && member.Current.Present {
						expectation, e := runtimeExpectationForRecord(sel, current)
						if e != nil {
							return ServiceView{}, e
						}
						expectations = append(expectations, expectation)
						indices = append(indices, len(out.Bindings))
					}
				default:
					row.RuntimeReason = "native_runtime_observation_not_applicable"
				}
			}
		}
		out.Bindings = append(out.Bindings, row)
	}
	if monitor != nil {
		runtime, e := s.readNativeRuntimeBatch(ctx, tx, at, DefaultDiscoveryPolicy(), expectations)
		if e != nil {
			return ServiceView{}, e
		}
		for i, selection := range runtime {
			row := &out.Bindings[indices[i]]
			row.Runtime = &selection
			row.RuntimeState, row.RuntimeReason = selectedLocalRuntime(selection)
		}
	}
	return out, diagnostic.Wrap("service.read.commit", tx.Commit(ctx))
}

type ServiceSummary struct {
	ID        string `json:"id"`
	Revision  int64  `json:"revision"`
	Name      string `json:"name"`
	Retired   bool   `json:"retired"`
	Endpoints int    `json:"endpoints"`
	Bindings  int    `json:"bindings"`
	// Presentation-only independent detail-read hint, not a public API field.
	CanDetail bool `json:"-"`
	// Detail is populated only when the independent detail grant permits it.
	// It is a presentation projection, not a change to the list API.
	Detail *ServiceSummaryDetail `json:"-"`
}

type ServiceSummaryDetail struct {
	Endpoints []ServiceEndpoint
	Bindings  []ServiceBinding
	Paths     []ServicePathEvidence
}

func serviceSummaryDetail(id string, raw, scopeRaw []byte, permitted bool) (*ServiceSummaryDetail, error) {
	if !permitted {
		return nil, nil
	}
	document, _, err := serviceDocumentWithScope(id, raw, scopeRaw)
	if err != nil {
		return nil, err
	}
	return &ServiceSummaryDetail{Endpoints: document.Endpoints, Bindings: document.Bindings, Paths: document.Paths}, nil
}

// Scoped list authorization covers every participant before sorting and
// paging. A cursor remains bound to the current grant revision/query.
func (s *Store) ListServices(ctx context.Context, q BrowseQuery) (BrowsePage[ServiceSummary], error) {
	return s.listServices(ctx, q, nil)
}
func (s *Store) listServices(ctx context.Context, q BrowseQuery, allowDetail connectionAuthorize) (BrowsePage[ServiceSummary], error) {
	out := BrowsePage[ServiceSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []ServiceSummary{}}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	return s.listServicesFrom(ctx, tx, at, q, allowDetail)
}

func (s *Store) listServicesFrom(ctx context.Context, tx pgx.Tx, at time.Time, q BrowseQuery, allowDetail connectionAuthorize) (BrowsePage[ServiceSummary], error) {
	out := BrowsePage[ServiceSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []ServiceSummary{}}
	p, limit, err := s.browsePosition("services", q)
	if err != nil {
		return out, err
	}
	out.AsOf = at
	rows, err := tx.Query(ctx, `SELECT s.id,s.revision,r.document->>'name',(r.document->>'retired')::boolean,jsonb_array_length(r.document->'endpoints'),jsonb_array_length(r.document->'bindings'),r.scope,r.document
FROM services s JOIN service_revisions r ON r.service=s.id AND r.revision=s.revision
WHERE s.id>$1 AND ($2='' OR strpos(lower(s.id),lower($2))>0 OR strpos(lower(r.document->>'name'),lower($2))>0)
AND ($5='' OR EXISTS (SELECT 1 FROM jsonb_to_recordset(r.scope) AS dep(node text,resource text) WHERE dep.node=$5))
AND ($4::jsonb IS NULL OR NOT EXISTS (
 SELECT 1 FROM jsonb_to_recordset(r.scope) AS required(node text,resource text)
 WHERE NOT EXISTS(SELECT 1 FROM jsonb_to_recordset($4::jsonb) AS g(node text,resource text)
 WHERE (g.node='*' OR g.node=required.node) AND (g.resource='*' OR g.resource=required.resource))))
ORDER BY s.id LIMIT $3`, p.LastNode, q.Search, limit+1, accessSQLScope(q.accessScope), q.Node)
	if err != nil {
		return out, diagnostic.Wrap("service.list", err)
	}
	defer rows.Close()
	for rows.Next() {
		var v ServiceSummary
		var scopeRaw, documentRaw []byte
		if err = rows.Scan(&v.ID, &v.Revision, &v.Name, &v.Retired, &v.Endpoints, &v.Bindings, &scopeRaw, &documentRaw); err != nil {
			return out, err
		}
		if int64(len(out.Items)) == limit {
			p.LastNode = out.Items[len(out.Items)-1].ID
			out.NextCursor, err = cursorEncode(p)
			if err != nil {
				return out, err
			}
			break
		}
		var scope []accessPair
		if json.Unmarshal(scopeRaw, &scope) != nil || len(scope) == 0 {
			return out, catalogInvalid("service.scope")
		}
		v.CanDetail = allowDetail == nil || allowDetail(scope) == nil
		v.Detail, err = serviceSummaryDetail(v.ID, documentRaw, scopeRaw, v.CanDetail)
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func parseServiceRevision(raw string) (int64, error) {
	values, err := historyValues(raw, "revision")
	if err != nil {
		return 0, catalogInvalid("service")
	}
	if !values.Has("revision") {
		return 0, nil
	}
	revision, err := strconv.ParseInt(values.Get("revision"), 10, 64)
	if err != nil || revision <= 0 {
		return 0, catalogInvalid("service")
	}
	return revision, nil
}
