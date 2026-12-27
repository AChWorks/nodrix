package controller

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A pair is a projection of selected creation intent and ordinary effect
// evidence. It is not a second connection database, a native health verdict
// or an instruction to recreate resources when later operations change them.
type CreationPairSummary struct {
	WorkflowID string               `json:"workflow_id"`
	Pair       CreationPair         `json:"pair"`
	Progress   CreationPlanProgress `json:"progress"`
	Engines    []string             `json:"engines"`
	Members    int                  `json:"members"`
}

type CreationPairMember struct {
	StageID   string           `json:"stage_id"`
	Relation  string           `json:"relation"`
	Selection InspectSelection `json:"selection"`
	// Operation state is historical. A selected dependency is not an
	// admitted effect of this workflow.
	Admission   string                     `json:"admission"`
	RecordState string                     `json:"record_state"`
	Current     *CreationPairCurrentRecord `json:"current,omitempty"`
}

type CreationPairCurrentRecord struct {
	Selection        InspectSelection `json:"selection"`
	Present          bool             `json:"present"`
	LocalAuthority   bool             `json:"local_authority"`
	DesiredLifecycle string           `json:"desired_lifecycle,omitempty"`
	NativeLifecycle  string           `json:"native_lifecycle,omitempty"`
	// Available only to the evidence projection, not the pair catalog.
	mode, role string
}

func connectionRecordModeRole(spec protocol.Resource) (mode, role string) {
	switch {
	case spec.Link != nil:
		mode = spec.Link.Backend
	case spec.Backhaul != nil:
		mode, role = spec.Backhaul.Transport, spec.Backhaul.Role
	case spec.FRP != nil:
		if spec.FRP.Server != nil {
			role = "server"
		} else if spec.FRP.Client != nil {
			role = "client"
		}
	}
	return
}

type CreationPairDetails struct {
	CreationPairSummary
	Resources []CreationPairMember `json:"resources"`
}

// Inspect operation identity and lifecycle request flags are not part
// of a retained dependency's resource identity.
func samePairSelection(a, b InspectSelection) bool {
	a.ID, b.ID = "", ""
	a.Lifecycle, b.Lifecycle = false, false
	return a == b
}

// Include admitted prior stages and the complete latest review; never
// include a superseded, unadmitted stage. A corrected rejected/partial
// stage is replaced by its reviewed correction; historical verified
// siblings remain visible without joining the new writer's stage. Preserve missing
// history as unknown; the complete historical evidence remains in History.
func creationPairMembers(plans []retainedCreationPlan, history CreationWorkflowView) []CreationPairMember {
	out := []CreationPairMember{}
	positions := map[accessPair]int{}
	put := func(m CreationPairMember) {
		key := accessPair{m.Selection.Node, m.Selection.Resource}
		if i, ok := positions[key]; ok {
			// A later stage's dependency on the same created selection
			// does not convert that endpoint's creation into mere reuse.
			if m.Relation == "dependency" && out[i].Relation == "operation" && samePairSelection(out[i].Selection, m.Selection) {
				return
			}
			out[i] = m
		} else {
			positions[key] = len(out)
			out = append(out, m)
		}
	}
	for i, plan := range plans {
		admitted := int(plan.AdmittedThrough - plan.BaseStageRevision)
		n := admitted
		if i == len(plans)-1 {
			n = len(plan.Stages)
		}
		for j := 0; j < n; j++ {
			stage := plan.Stages[j]
			var states map[string]string
			historicalCorrection := false
			if j < admitted {
				settled := history.Stages[int(plan.BaseStageRevision)+j]
				if i+1 < len(plans) && j == admitted-1 &&
					(settled.EffectState == "partial" || settled.EffectState == "rejected") &&
					plans[i+1].Stages[0].ID == stage.ID {
					next := plans[i+1]
					historicalCorrection = plan.Epoch != next.Epoch || plan.WriterGeneration != next.WriterGeneration
					if !historicalCorrection {
						continue
					}
				}
				states = map[string]string{}
				for _, child := range settled.Children {
					state := "history_missing"
					if child.Job != nil {
						state = child.Job.State
					}
					states[child.Reference.ID] = state
				}
			}
			if !historicalCorrection {
				for _, dep := range stage.Dependencies {
					put(CreationPairMember{StageID: stage.ID, Relation: "dependency", Selection: dep, Admission: "selected_dependency"})
				}
			}
			for _, c := range stage.Commands {
				if !c.UpdatesDesiredResource() || (historicalCorrection && states[c.ID] != "verified") {
					continue
				}
				state := "not_admitted"
				if states != nil {
					state = states[c.ID]
					if state == "" {
						state = "history_missing"
					}
				}
				sel := InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID,
					Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
				put(CreationPairMember{StageID: stage.ID, Relation: "operation", Selection: sel, Admission: state})
			}
		}
	}
	return out
}

func (s *Store) creationPairSummary(plans []retainedCreationPlan, history CreationWorkflowView, members []CreationPairMember) CreationPairSummary {
	plan := plans[len(plans)-1].CreationPlanRecord
	out := CreationPairSummary{WorkflowID: plan.WorkflowID, Pair: *plan.Pair, Progress: s.creationPlanProgress(plan, history), Engines: []string{}, Members: len(members)}
	for _, m := range members {
		engine, _, _ := strings.Cut(m.Selection.Resource, ":")
		out.Engines = append(out.Engines, engine)
	}
	slices.Sort(out.Engines)
	out.Engines = slices.Compact(out.Engines)
	return out
}

func (s *Store) creationPairDetails(ctx context.Context, tx pgx.Tx, plans []retainedCreationPlan, history CreationWorkflowView) (CreationPairDetails, error) {
	members := creationPairMembers(plans, history)
	out := CreationPairDetails{CreationPairSummary: s.creationPairSummary(plans, history, members), Resources: members}
	for i := range out.Resources {
		if err := s.readPairMemberRecord(ctx, tx, &out.Resources[i]); err != nil {
			return CreationPairDetails{}, err
		}
	}
	return out, nil
}

// Use the same effective-record precedence as stage dependency/repair
// checks. The current selection is explicit; a later independent change
// must never be silently bound into a Service or overwrite the reviewed
// historical selection. Present means retained managed configuration only.
func (s *Store) readPairMemberRecord(ctx context.Context, tx pgx.Tx, m *CreationPairMember) error {
	sel := m.Selection
	if sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
		m.RecordState = "historical_writer"
		return nil
	}
	var fence int64
	var writer string
	err := tx.QueryRow(ctx, "SELECT a.fence,n.writer_generation FROM resource_authority a JOIN nodes n ON n.id=a.node WHERE a.node=$1 AND a.resource=$2", sel.Node, sel.Resource).Scan(&fence, &writer)
	if errors.Is(err, pgx.ErrNoRows) {
		m.RecordState = "unobserved"
		return nil
	}
	if err != nil {
		return diagnostic.Wrap("creation.pair.authority", err)
	}
	if writer != s.writerGeneration {
		m.RecordState = "historical_writer"
		return nil
	}
	r, err := readCurrentResourceRecord(ctx, tx, sel.Node, sel.Resource, fence)
	if err != nil {
		return diagnostic.Wrap("creation.pair.current", err)
	}
	if r.present == nil || r.source == "" {
		m.RecordState = "unobserved"
		if fence != sel.Fence {
			m.RecordState = "selection_changed"
		}
		return nil
	}
	if _, err = r.resource(sel.Resource); err != nil {
		return err
	}
	current := InspectSelection{Node: sel.Node, Resource: sel.Resource, Source: r.source, OperationID: r.operation, Fence: fence, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
	record, err := s.readInspectionRecordFrom(ctx, tx, current)
	if err != nil {
		return err
	}
	m.Current = &CreationPairCurrentRecord{Selection: current, Present: record.Present, LocalAuthority: record.LocalAuthority, DesiredLifecycle: record.DesiredLifecycle, NativeLifecycle: record.NativeLifecycle}
	m.Current.mode, m.Current.role = connectionRecordModeRole(record.Spec)
	m.RecordState = "selection_changed"
	if samePairSelection(current, sel) {
		m.RecordState = "retained_match"
		if !record.Present {
			m.RecordState = "retained_absent"
		}
	}
	return nil
}

// The list is paginated by the existing stable workflow ID. Summaries
// include reviewed member identities and exact receipt-derived progress;
// only detail evaluates current resource records. Avoid unbounded scans
// of the fleet or expanding native configuration in the list.
func (s *Store) listCreationPairs(ctx context.Context, q BrowseQuery) (BrowsePage[CreationPairSummary], error) {
	out := BrowsePage[CreationPairSummary]{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Items: []CreationPairSummary{}}
	p, limit, err := s.browsePosition("creation_pairs", q)
	if err != nil {
		return out, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	rows, err := tx.Query(ctx, `SELECT p.workflow_id FROM creation_workflow_plans p
WHERE p.workflow_id>$1 AND p.selection ? 'pair'
AND ($2='' OR p.selection->'pair'->>'node_a'=$2 OR p.selection->'pair'->>'node_b'=$2)
AND ($3='' OR strpos(lower(p.workflow_id),lower($3))>0 OR strpos(lower(p.selection->'pair'->>'node_a'),lower($3))>0 OR strpos(lower(p.selection->'pair'->>'node_b'),lower($3))>0)
AND NOT EXISTS(SELECT 1 FROM creation_workflow_plans newer WHERE newer.workflow_id=p.workflow_id AND newer.revision>p.revision)
ORDER BY p.workflow_id LIMIT $4`, p.LastNode, q.Node, q.Search, limit+1)
	if err != nil {
		return out, diagnostic.Wrap("creation.pair.list", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return out, err
		}
		ids = append(ids, id)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	rows.Close()
	for _, id := range ids {
		if int64(len(out.Items)) == limit {
			p.LastNode = out.Items[len(out.Items)-1].WorkflowID
			out.NextCursor, err = cursorEncode(p)
			return out, err
		}
		plans, history, err := s.readCreationPlansFrom(ctx, tx, id)
		if err != nil {
			return out, err
		}
		if len(plans) == 0 || plans[len(plans)-1].Pair == nil {
			return out, creationPlanIntegrity()
		}
		out.Items = append(out.Items, s.creationPairSummary(plans, history, creationPairMembers(plans, history)))
	}
	return out, nil
}

func (s *Store) registerCreationPairOperations(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	m.HandleFunc("POST /v1/creation-plans/pair-preview", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		actor, err := localCreationActor(ctx, owner)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		var draft PairCreationDraft
		if err = localapi.Decode(r, &draft); err != nil {
			s.invalid(w, r, "creation.pair.decode", err, "invalid pair creation draft")
			return
		}
		p, err := draft.submission()
		if err == nil {
			var review CreationOwnerReview
			review, err = s.previewOwnerCreation(ctx, p, actor)
			if err == nil {
				localapi.JSON(w, http.StatusOK, review)
				return
			}
		}
		s.sendError(w, r, err, identityAttrs("", "", draft.WorkflowID)...)
	})
	m.HandleFunc("GET /v1/creation-plans", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if _, err := localCreationActor(ctx, owner); err != nil {
			s.sendError(w, r, err)
			return
		}
		q, err := ParseBrowseQuery("creation_pairs", r.URL.RawQuery)
		if err == nil {
			var page BrowsePage[CreationPairSummary]
			page, err = s.listCreationPairs(ctx, q)
			if err == nil {
				localapi.JSON(w, http.StatusOK, page)
				return
			}
		}
		if errors.Is(err, ErrBrowseQuery) {
			s.invalid(w, r, "creation.pair.query", err, "invalid creation pair query")
			return
		}
		s.sendError(w, r, err)
	})
}
