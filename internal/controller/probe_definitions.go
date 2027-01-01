package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type ProbeIntent struct {
	Definition  protocol.ProbeDefinition `json:"definition"`
	Present     bool                     `json:"present"`
	Fence       int64                    `json:"fence"`
	Revision    string                   `json:"revision"`
	OperationID string                   `json:"operation_id"`
}

type ProbeDefinitionRow struct {
	binding           *probeBinding
	Epoch             string                       `json:"epoch"`
	WriterGeneration  string                       `json:"writer_generation"`
	Node              string                       `json:"node"`
	ID                string                       `json:"id"`
	Active            bool                         `json:"active"`
	Fence             int64                        `json:"fence"`
	LocalAuthority    bool                         `json:"local_authority"`
	ReportAt          *time.Time                   `json:"report_at,omitempty"`
	ReportKnown       *bool                        `json:"report_known,omitempty"`
	Actual            *protocol.ProbeConfiguration `json:"actual,omitempty"`
	Desired           *ProbeIntent                 `json:"desired,omitempty"`
	Returned          *ProbeIntent                 `json:"returned,omitempty"`
	LatestConfig      *Job                         `json:"latest_config,omitempty"`
	LatestMeasurement *Job                         `json:"latest_measurement,omitempty"`
	Composition       *ProbeCompositionReport      `json:"composition,omitempty"`
}

func (v ProbeDefinitionRow) ReportState() string {
	if v.ReportKnown == nil {
		return "unknown"
	}
	if !*v.ReportKnown {
		return "unavailable"
	}
	if v.Actual == nil {
		return "not_reported"
	}
	return v.Actual.State
}

// A central verified mutation at the current fence supersedes the
// earlier returned state. Never prefer a stale return over a newer
// verified central configuration. Agent reports remain independent.
func (v ProbeDefinitionRow) currentRecord() *ProbeIntent {
	if v.LocalAuthority {
		return nil
	}
	if v.Desired != nil && v.Desired.Fence == v.Fence {
		return v.Desired
	}
	if v.Returned != nil && v.Returned.Fence == v.Fence {
		return v.Returned
	}
	return nil
}

// The recorded configuration used by the owner form is always explicit.
// Never promote an observation or queued job into an applied definition.
func (v ProbeDefinitionRow) SelectedDefinition() *protocol.ProbeDefinition {
	if v.Actual != nil && v.Actual.Effective != nil {
		return v.Actual.Effective
	}
	if v.ReportKnown != nil && *v.ReportKnown {
		return nil
	}
	if r := v.currentRecord(); r != nil && r.Present {
		return &r.Definition
	}
	return nil
}
func (v ProbeDefinitionRow) SelectedRevision() string {
	if v.Actual != nil && v.Actual.Effective != nil {
		return v.Actual.EffectiveRevision()
	}
	if v.ReportKnown != nil && *v.ReportKnown {
		return ""
	}
	if r := v.currentRecord(); r != nil && r.Present {
		return r.Revision
	}
	return ""
}
func (v ProbeDefinitionRow) PreviousRevision() string {
	if v.Actual != nil {
		return v.Actual.Revision
	}
	if r := v.currentRecord(); r != nil {
		return r.Revision
	}
	return ""
}

func (v ProbeDefinitionRow) EditableDefinition() *protocol.ProbeDefinition {
	if !v.Active || v.LocalAuthority {
		return nil
	}
	if v.Actual != nil && (v.Actual.State == "local" || v.Actual.State == "conflict") {
		return nil
	}
	if d := v.SelectedDefinition(); d != nil {
		return d
	}
	if v.Actual != nil && v.Actual.State == "retired" {
		if v.Returned != nil && !v.Returned.Present && v.Returned.Revision == v.Actual.Revision {
			return &v.Returned.Definition
		}
		if v.Desired != nil && !v.Desired.Present && v.Desired.Revision == v.Actual.Revision {
			return &v.Desired.Definition
		}
	}
	return nil
}

// One query reads the last reported definitions and independent desired
// and returned authority records. The inventory is not retained-history
// discovery. A reported local-only definition needs no management row.
const probeDefinitionRowsSQL = `
WITH catalog AS MATERIALIZED (
 SELECT n.id AS node,n.probe_catalog_at AS at,(n.probe_catalog->>'known')::boolean AS known,n.probe_catalog->'definitions' AS defs
 FROM nodes n WHERE ($1='' OR n.id=$1) AND n.writer_generation=$2 AND n.probe_catalog IS NOT NULL AND coalesce(n.probe_catalog->>'writer_generation','')=$2
), reported AS MATERIALIZED (
 SELECT c.node,'probe:'||(d->>'id') AS resource,d AS actual FROM catalog c CROSS JOIN LATERAL jsonb_array_elements(c.defs) d
), keys AS (
 SELECT node,resource FROM resource_authority WHERE resource LIKE 'probe:%' AND ($1='' OR node=$1)
 UNION SELECT node,resource FROM reported
 UNION SELECT id,$3 FROM nodes WHERE $3<>'' AND id=$1
), page AS (
 SELECT node,resource FROM keys WHERE ($3='' OR resource=$3) AND (node,resource)>($4,$5) AND ($6='' OR strpos(lower(resource),lower($6))>0)
 ORDER BY node,resource LIMIT $7
)
` + probeDefinitionProjection

const probeDefinitionProjection = `
SELECT k.node,substr(k.resource,7),n.enrolled AND NOT n.revoked AND n.writer_generation=$2,
 coalesce(a.fence,0),coalesce(a.local_authority,false),c.at,c.known,r.actual,
 CASE WHEN d.node IS NOT NULL THEN jsonb_build_object('definition',d.spec->'probe','present',d.present,'fence',d.verified_fence,'revision',coalesce(j.receipt->>'probe_revision',''),'operation_id',d.operation_id) END,
 CASE WHEN ret.node IS NOT NULL THEN jsonb_build_object('definition',ret.spec->'probe','present',ret.present,'fence',ret.fence,'revision',coalesce(le.receipt->>'probe_revision',''),'operation_id',ret.operation_id) END,
 CASE WHEN d.present AND j.state='verified' AND j.fingerprint=r.actual->>'revision'
      AND r.actual->>'state'='managed' THEN j.probe_selection END
FROM page k JOIN nodes n ON n.id=k.node
LEFT JOIN catalog c ON c.node=k.node
LEFT JOIN reported r ON r.node=k.node AND r.resource=k.resource
LEFT JOIN resource_authority a ON a.node=k.node AND a.resource=k.resource
LEFT JOIN desired d ON d.node=k.node AND d.resource=k.resource
LEFT JOIN jobs j ON j.id=d.operation_id
LEFT JOIN returned_state ret ON ret.node=k.node AND ret.resource=k.resource
LEFT JOIN local_evidence le ON le.node=k.node AND le.id=ret.operation_id
ORDER BY k.node,k.resource`

func readProbeDefinitionRows(ctx context.Context, tx pgx.Tx, node, writer, exact, afterNode, afterResource, search string, limit int64) ([]ProbeDefinitionRow, error) {
	return queryProbeDefinitionRows(ctx, tx, probeDefinitionRowsSQL, node, writer, exact, afterNode, afterResource, search, limit)
}

// Explicit selected identities, including never-reported definitions on
// known nodes. Missing nodes are represented by the health consumer.
const selectedProbeDefinitionRowsSQL = `
WITH page AS MATERIALIZED (
 SELECT node,resource FROM unnest($1::text[],$3::text[]) k(node,resource)
), catalog AS MATERIALIZED (
 SELECT n.id AS node,n.probe_catalog_at AS at,(n.probe_catalog->>'known')::boolean AS known,n.probe_catalog->'definitions' AS defs
 FROM nodes n WHERE n.id=ANY($1::text[]) AND n.writer_generation=$2 AND n.probe_catalog IS NOT NULL AND coalesce(n.probe_catalog->>'writer_generation','')=$2
), reported AS MATERIALIZED (
 SELECT c.node,'probe:'||(d->>'id') AS resource,d AS actual
 FROM catalog c CROSS JOIN LATERAL jsonb_array_elements(c.defs) d
 JOIN page k ON k.node=c.node AND k.resource='probe:'||(d->>'id')
)
` + probeDefinitionProjection

func queryProbeDefinitionRows(ctx context.Context, tx pgx.Tx, statement string, args ...any) ([]ProbeDefinitionRow, error) {
	rows, err := tx.Query(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProbeDefinitionRow, 0)
	for rows.Next() {
		var v ProbeDefinitionRow
		if err = rows.Scan(&v.Node, &v.ID, &v.Active, &v.Fence, &v.LocalAuthority, &v.ReportAt, &v.ReportKnown, &v.Actual, &v.Desired, &v.Returned, &v.binding); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) ListProbeDefinitions(ctx context.Context, q BrowseQuery) (BrowsePage[ProbeDefinitionRow], error) {
	out := BrowsePage[ProbeDefinitionRow]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []ProbeDefinitionRow{}}
	p, limit, err := s.browsePosition("probe_definitions", q)
	if err != nil {
		return out, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	items, err := readProbeDefinitionRows(ctx, tx, q.Node, s.writerGeneration, "", p.LastNode, p.LastResource, q.Search, limit+1)
	if err != nil {
		return out, diagnostic.Wrap("probe_definitions.list", err)
	}
	if int64(len(items)) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		p.LastNode, p.LastResource = last.Node, protocol.TelemetryProbePrefix+last.ID
		out.NextCursor, err = cursorEncode(p)
		if err != nil {
			return out, err
		}
	}
	for i := range items {
		items[i].Epoch = s.epoch
		items[i].WriterGeneration = s.writerGeneration
	}
	out.Items = items
	return out, nil
}

func (s *Store) ReadProbeDefinition(ctx context.Context, node, id string) (ProbeDefinitionRow, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(id) {
		return ProbeDefinitionRow{}, ErrBrowseQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return ProbeDefinitionRow{}, err
	}
	defer tx.Rollback(ctx)
	resource := protocol.TelemetryProbePrefix + id
	items, err := readProbeDefinitionRows(ctx, tx, node, s.writerGeneration, resource, "", "", "", 1)
	if err != nil {
		return ProbeDefinitionRow{}, diagnostic.Wrap("probe_definitions.read", err)
	}
	if len(items) != 1 {
		return ProbeDefinitionRow{}, diagnostic.Known("probe_definitions.node", "validation", ErrBrowseQuery)
	}
	v := items[0]
	v.Epoch, v.WriterGeneration = s.epoch, s.writerGeneration
	for _, m := range []bool{false, true} {
		var j Job
		err = tx.QueryRow(ctx, `SELECT command,state,receipt,cancel_requested FROM jobs WHERE node=$1 AND resource=$2 AND resource LIKE 'probe:%' AND ((command->>'action'='measure')=$3) ORDER BY seq DESC LIMIT 1`, node, resource, m).Scan(&j.Command, &j.State, &j.Receipt, &j.CancelRequested)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return v, diagnostic.Wrap("probe_definitions.job", err)
		}
		if m {
			v.LatestMeasurement = &j
		} else {
			v.LatestConfig = &j
		}
	}
	if selected := v.SelectedDefinition(); selected != nil {
		composed, e := readProbeComposition(ctx, tx, at, s.epoch, s.writerGeneration, selected.Spec)
		if e != nil {
			return v, e
		}
		v.Composition = &composed
	}
	return v, nil
}
