package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ProbeAssociationScope is a composition supplied by an actual native
// service/path consumer. A label alone is not a verified mapping. Its
// components identify exact revisions, not a route traversed by packets.
type ProbeAssociationScope struct {
	Service      *protocol.ProbeObjectRef   `json:"service,omitempty"`
	Path         *protocol.ProbeObjectRef   `json:"path,omitempty"`
	Dependencies []protocol.ProbeDependency `json:"dependencies"`
}

func (s ProbeAssociationScope) Validate() error {
	if len(s.Dependencies) == 0 {
		return errors.New("select at least one exact native dependency")
	}
	for _, ref := range []*protocol.ProbeObjectRef{s.Service, s.Path} {
		if ref != nil && (!protocol.ValidID(ref.ID) || ref.Revision == "") {
			return errors.New("invalid association identity")
		}
	}
	seen := map[[3]string]bool{}
	for _, d := range s.Dependencies {
		if err := d.Validate(); err != nil {
			return err
		}
		k := [3]string{d.Node, d.Epoch, d.Resource}
		if seen[k] {
			return errors.New("duplicate native association scope")
		}
		seen[k] = true
	}
	return nil
}

type ProbeAssociationMatch struct {
	State                   string `json:"state"`
	Matched, Expected       int
	ServiceMatch, PathMatch string
}

func (s ProbeAssociationScope) Match(p protocol.NativeProbeSpec) ProbeAssociationMatch {
	out := ProbeAssociationMatch{State: "different_revision", Expected: len(s.Dependencies), ServiceMatch: "not_selected", PathMatch: "not_selected"}
	matchRef := func(want, got *protocol.ProbeObjectRef) string {
		if want == nil {
			return "not_selected"
		}
		if got == nil {
			return "not_declared"
		}
		if *want == *got {
			return "declared_exact"
		}
		return "different_revision"
	}
	out.ServiceMatch, out.PathMatch = matchRef(s.Service, p.Service), matchRef(s.Path, p.PathRef)
	for _, d := range s.Dependencies {
		if p.HasDependency(d) {
			out.Matched++
		}
	}
	if out.Matched > 0 {
		out.State = "declared_partial"
	}
	if out.Matched == out.Expected && out.Expected > 0 &&
		(out.ServiceMatch == "declared_exact" || out.ServiceMatch == "not_selected") &&
		(out.PathMatch == "declared_exact" || out.PathMatch == "not_selected") {
		out.State = "declared_exact"
	}
	return out
}
func (s *Store) ReadAssociatedProbes(ctx context.Context, q ProbeQuery, scope ProbeAssociationScope) (ProbePage, error) {
	for _, d := range scope.Dependencies {
		if d.Epoch != s.epoch {
			return ProbePage{}, diagnostic.Known("probe.association.epoch", "conflict", ErrConflict)
		}
	}
	return s.listAssociatedProbes(ctx, q, &scope)
}

// Component records qualify the declared mapping to current management
// state only. They do not imply runtime readiness or packet traversal.
type ProbeComponentRecord struct {
	Dependency     protocol.ProbeDependency
	State          string
	Source         string
	OperationID    string
	CurrentFence   *int64
	LocalAuthority bool
}
type ProbeCompositionReport struct {
	AsOf          time.Time
	State         string
	Components    []ProbeComponentRecord
	Service, Path *protocol.ProbeObjectRef
}

func readProbeComposition(ctx context.Context, tx pgx.Tx, at time.Time, epoch, writer string, spec protocol.NativeProbeSpec) (ProbeCompositionReport, error) {
	if err := spec.Validate(); err != nil {
		return ProbeCompositionReport{}, err
	}
	records, err := readProbeComponents(ctx, tx, epoch, writer, spec.NativeDependencies())
	if err != nil {
		return ProbeCompositionReport{}, err
	}
	return composeProbe(at, spec, records)
}

// A batch shares exact dependency observations without re-reading the
// same authority record for every configured probe.
func readProbeComponents(ctx context.Context, tx pgx.Tx, epoch, writer string, deps []protocol.ProbeDependency) (map[protocol.ProbeDependency]ProbeComponentRecord, error) {
	out := make(map[protocol.ProbeDependency]ProbeComponentRecord, len(deps))
	if len(deps) == 0 {
		return out, nil
	}
	// Join all selected component identities in one snapshot and preserve
	// the operator's declared order. No full-history scan or N+1 query.
	nodes, resources := make([]string, len(deps)), make([]string, len(deps))
	for i, d := range deps {
		nodes[i], resources[i] = d.Node, d.Resource
	}
	rows, err := tx.Query(ctx, `SELECT k.ord,n.id IS NOT NULL,coalesce(n.enrolled,false),coalesce(n.revoked,false),coalesce(n.writer_generation,''),a.fence,coalesce(a.local_authority,false),
 CASE WHEN c.node IS NOT NULL THEN jsonb_build_object('spec',c.spec,'fence',c.verified_fence,'present',c.present,'operation',c.operation_id) END,
 CASE WHEN r.node IS NOT NULL THEN jsonb_build_object('spec',r.spec,'fence',r.fence,'present',r.present,'operation',r.operation_id) END
 FROM unnest($1::text[],$2::text[]) WITH ORDINALITY k(node,resource,ord)
 LEFT JOIN nodes n ON n.id=k.node LEFT JOIN resource_authority a ON a.node=n.id AND a.resource=k.resource
 LEFT JOIN desired c ON c.node=a.node AND c.resource=a.resource
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource ORDER BY k.ord`, nodes, resources)
	if err != nil {
		return out, diagnostic.Wrap("probe.composition.query", err)
	}
	defer rows.Close()
	type record struct {
		Spec      protocol.Resource `json:"spec"`
		Fence     int64             `json:"fence"`
		Present   bool              `json:"present"`
		Operation string            `json:"operation"`
	}
	for rows.Next() {
		var ord int64
		var exists, enrolled, revoked bool
		var generation string
		var central, returned []byte
		var v ProbeComponentRecord
		if err = rows.Scan(&ord, &exists, &enrolled, &revoked, &generation, &v.CurrentFence, &v.LocalAuthority, &central, &returned); err != nil {
			return out, diagnostic.Wrap("probe.composition.scan", err)
		}
		if ord <= 0 || ord > int64(len(deps)) {
			return out, diagnostic.Known("probe.composition.ordinal", "integrity", errors.New("invalid component ordinal"))
		}
		d := deps[ord-1]
		v.Dependency = d
		switch {
		case d.Epoch != epoch:
			v.State = "different_epoch"
		case !exists:
			v.State = "node_unknown"
		case !enrolled || revoked || generation != writer:
			v.State = "node_inactive"
		case v.CurrentFence == nil:
			v.State = "not_recorded"
		case *v.CurrentFence != d.Fence:
			v.State = "different_fence"
		case v.LocalAuthority:
			v.State = "local_authority_unknown"
		default:
			// A current-fence verified central mutation supersedes an earlier
			// returned state at that same fence. A prior-fence central record
			// never supersedes an explicit current-fence authority return.
			var c, r *record
			if len(central) > 0 {
				if err = json.Unmarshal(central, &c); err != nil {
					return out, err
				}
			}
			if len(returned) > 0 {
				if err = json.Unmarshal(returned, &r); err != nil {
					return out, err
				}
			}
			selected := c
			v.Source = "central"
			if (c == nil || c.Fence != d.Fence) && r != nil && r.Fence == d.Fence {
				selected = r
				v.Source = "returned"
			}
			if selected == nil {
				v.State = "not_recorded"
				v.Source = ""
				break
			}
			if selected.Spec.Key() != d.Resource || selected.Spec.Validate() != nil {
				return out, diagnostic.Known("probe.composition.record", "integrity", errors.New("invalid native dependency record"))
			}
			raw, _ := json.Marshal(selected.Spec)
			v.OperationID = selected.Operation
			switch {
			case selected.Fence != d.Fence:
				v.State = "different_fence"
			case protocol.Digest(raw) != d.SpecSHA256:
				v.State = "different_revision"
			case !selected.Present:
				v.State = "recorded_absent"
			default:
				v.State = "exact_present_record"
			}
		}
		out[d] = v
	}
	if err = rows.Err(); err != nil {
		return out, diagnostic.Wrap("probe.composition.iterate", err)
	}
	if len(out) != len(deps) {
		return out, diagnostic.Known("probe.composition.count", "integrity", errors.New("missing composition component"))
	}
	return out, nil
}

func composeProbe(at time.Time, spec protocol.NativeProbeSpec, records map[protocol.ProbeDependency]ProbeComponentRecord) (ProbeCompositionReport, error) {
	out := ProbeCompositionReport{AsOf: at, State: "not_declared", Components: []ProbeComponentRecord{}, Service: spec.Service, Path: spec.PathRef}
	deps := spec.NativeDependencies()
	if len(deps) == 0 {
		return out, nil
	}
	exact := 0
	for _, d := range deps {
		record, ok := records[d]
		if !ok {
			return out, diagnostic.Known("probe.composition.component", "integrity", errors.New("missing exact component record"))
		}
		if record.CurrentFence != nil {
			fence := *record.CurrentFence
			record.CurrentFence = &fence
		}
		out.Components = append(out.Components, record)
		if record.State == "exact_present_record" {
			exact++
		}
	}
	out.State = "unresolved"
	if exact == len(deps) {
		out.State = "exact_records"
	} else if exact > 0 {
		out.State = "partial_records"
	}
	return out, nil
}
