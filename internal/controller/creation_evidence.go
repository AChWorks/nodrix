package controller

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Explicitly selected connection evidence also works for independently
// created/adopted resources. Never infer peer identity from an instance
// name or an address. No persisted grouping, grant or effect is created.
type CreationEvidenceQuery struct {
	WorkflowID string             `json:"workflow_id,omitempty"`
	Members    []InspectSelection `json:"members,omitempty"`
	Policy     *DiscoveryPolicy   `json:"policy,omitempty"`
}
type CreationEvidenceMember struct {
	CreationPairMember
	Management    *evidence.ManagementHealth `json:"management,omitempty"`
	Runtime       *RuntimeSelection          `json:"runtime,omitempty"`
	RuntimeState  string                     `json:"runtime_state"`
	RuntimeReason string                     `json:"runtime_reason"`
	// A local observation never establishes independent peer or payload
	// evidence. These remain separate native/receiver diagnostic tasks.
	PeerState    string `json:"peer_state"`
	PayloadState string `json:"payload_state"`
	// Optional retained lifecycle inspection for the selected current record.
	// Connection detail includes it only with independent Job-read authority.
	Inspection *ConnectionMemberInspection `json:"inspection,omitempty"`
}
type CreationEvidenceReport struct {
	WorkflowID string                   `json:"workflow_id,omitempty"`
	Pair       *CreationPair            `json:"pair,omitempty"`
	Progress   *CreationPlanProgress    `json:"progress,omitempty"`
	AsOf       time.Time                `json:"as_of"`
	Policy     DiscoveryPolicy          `json:"policy"`
	Members    []CreationEvidenceMember `json:"members"`
}

func (s *Store) readCreationEvidence(ctx context.Context, q CreationEvidenceQuery) (CreationEvidenceReport, error) {
	var out CreationEvidenceReport
	if (q.WorkflowID == "") == (len(q.Members) == 0) || q.WorkflowID != "" && !protocol.ValidID(q.WorkflowID) {
		return out, diagnostic.Known("creation.evidence.selection", "validation", errors.New("select a retained workflow or explicit native records"))
	}
	p := DefaultDiscoveryPolicy()
	if q.Policy != nil {
		p = *q.Policy
	}
	if !validDiscoveryPolicy(p) {
		return out, diagnostic.Known("creation.evidence.policy", "validation", errHistoryQuery)
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out = CreationEvidenceReport{WorkflowID: q.WorkflowID, AsOf: at, Policy: p, Members: []CreationEvidenceMember{}}
	var members []CreationPairMember
	if q.WorkflowID != "" {
		plans, history, err := s.readCreationPlansFrom(ctx, tx, q.WorkflowID)
		if err != nil {
			return out, err
		}
		v, err := s.creationPlanView(plans, history)
		if err != nil {
			return out, err
		}
		out.Pair, out.Progress = v.Plan.Pair, &v.Progress
		members = creationPairMembers(plans, history)
	} else {
		members, err = explicitConnectionMembers(q.Members)
		if err != nil {
			return out, err
		}
	}
	out, err = s.readConnectionEvidenceFrom(ctx, tx, out, members)
	if err != nil {
		return out, err
	}
	return out, tx.Commit(ctx)
}

// Share the same Native projection with retained logical connection detail.
// The caller owns the coherent snapshot and selected membership.
func (s *Store) readConnectionEvidenceFrom(ctx context.Context, tx pgx.Tx, out CreationEvidenceReport, members []CreationPairMember) (CreationEvidenceReport, error) {
	p, at := out.Policy, out.AsOf
	var err error
	management := map[string]evidence.ManagementHealth{}
	expectations := map[string][]evidence.RuntimeExpectation{}
	indices := map[string][]int{}
	for _, m := range members {
		if err = s.readPairMemberRecord(ctx, tx, &m); err != nil {
			return out, err
		}
		member := CreationEvidenceMember{CreationPairMember: m, RuntimeState: "unknown", RuntimeReason: m.RecordState, PeerState: "unmeasured", PayloadState: "unmeasured"}
		if h, ok := management[m.Selection.Node]; ok {
			member.Management = &h
		} else {
			h, err := s.readManagementHealthFrom(ctx, tx, m.Selection.Node, at, p.ContactMaxAge)
			if err != nil {
				if !errors.Is(err, pgx.ErrNoRows) {
					return out, err
				}
			} else {
				management[m.Selection.Node] = h
				member.Management = &h
			}
		}
		// Qualify only the exact current retained record. Keep the
		// original historical selection and state alongside that result.
		if m.Current != nil {
			sel := m.Current.Selection
			switch {
			case m.Current.DesiredLifecycle == protocol.InstanceStopped:
				member.RuntimeReason = "intentionally_stopped"
			case m.Current.DesiredLifecycle == protocol.InstanceDetached:
				member.RuntimeReason = "detached"
			case !m.Current.Present:
				member.RuntimeReason = "managed_configuration_absent"
			default:
				kind := protocol.TelemetryKind(sel.Resource)
				switch kind {
				case protocol.TelemetrySTL, protocol.TelemetryBackhaul, protocol.TelemetryFRP:
					rec, err := s.readInspectionRecordFrom(ctx, tx, sel)
					if err != nil {
						return out, err
					}
					e, err := runtimeExpectationForRecord(sel, rec)
					if err != nil {
						return out, err
					}
					expectations[kind] = append(expectations[kind], e)
					indices[kind] = append(indices[kind], len(out.Members))
				default:
					member.RuntimeReason = "native_runtime_observation_not_applicable"
				}
			}
		}
		out.Members = append(out.Members, member)
	}
	// One coherent snapshot and one batched causal read per applicable
	// native telemetry kind; no per-member history page or extra probe.
	if err = qualifyCreationEvidence[evidence.ManagedLinkEvidence](ctx, s, tx, at, p, expectations[protocol.TelemetrySTL], indices[protocol.TelemetrySTL], out.Members); err != nil {
		return out, err
	}
	if err = qualifyCreationEvidence[evidence.ManagedBackhaulEvidence](ctx, s, tx, at, p, expectations[protocol.TelemetryBackhaul], indices[protocol.TelemetryBackhaul], out.Members); err != nil {
		return out, err
	}
	if err = qualifyCreationEvidence[evidence.ManagedFRPEvidence](ctx, s, tx, at, p, expectations[protocol.TelemetryFRP], indices[protocol.TelemetryFRP], out.Members); err != nil {
		return out, err
	}
	return out, nil
}

func qualifyCreationEvidence[T evidence.TelemetrySample](ctx context.Context, s *Store, tx pgx.Tx, at time.Time, p DiscoveryPolicy, expected []evidence.RuntimeExpectation, indices []int, members []CreationEvidenceMember) error {
	scopes := make([]retainedScope, len(expected))
	for i, e := range expected {
		scopes[i] = retainedScope{e.Node, e.Epoch, e.Resource}
	}
	results, err := readRetainedSelections[T](ctx, s, tx, at, scopes, p.SourceMaxAge, p.ReceiptMaxAge)
	if err != nil {
		return err
	}
	for i, r := range results {
		v, err := qualifyRuntimeSelection(ctx, expected[i], r.selection, r.candidate)
		if err != nil {
			return err
		}
		m := &members[indices[i]]
		m.Runtime = &v
		m.RuntimeState, m.RuntimeReason = "unknown", v.Reason
		switch {
		case v.SelectionStateUnqualified():
		case v.Candidate == nil:
		case v.Candidate.Receipt.State != "recent":
			m.RuntimeReason = "receipt_freshness_unqualified"
		default:
			m.RuntimeState, m.RuntimeReason = v.SelectedRecentLocalState, v.SelectedRecentLocalReason
		}
	}
	return nil
}

func (s *Store) registerCreationEvidence(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	m.HandleFunc("POST /v1/creation-plans/evidence", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if _, err := localCreationActor(ctx, owner); err != nil {
			s.sendError(w, r, err)
			return
		}
		var q CreationEvidenceQuery
		if err := localapi.Decode(r, &q); err != nil {
			s.invalid(w, r, "creation.evidence.decode", err, "invalid connection evidence selection")
			return
		}
		v, err := s.readCreationEvidence(ctx, q)
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, http.StatusNotFound, err, errors.New("unknown creation plan"))
			return
		}
		if err != nil {
			s.sendError(w, r, err, identityAttrs("", "", q.WorkflowID)...)
			return
		}
		localapi.JSON(w, http.StatusOK, v)
	})
}

// A selection names an exact retained record, never a native mutation.
func explicitConnectionMembers(selections []InspectSelection) ([]CreationPairMember, error) {
	out := make([]CreationPairMember, 0, len(selections))
	seen := map[accessPair]bool{}
	for _, sel := range selections {
		key := accessPair{sel.Node, sel.Resource}
		if seen[key] || sel.ID != "" || sel.Lifecycle || !protocol.ValidID(sel.Node) ||
			!accessResource(sel.Resource) || !protocol.ValidID(sel.OperationID) || sel.Fence < 0 ||
			(sel.Source != "central" && sel.Source != "returned") || !protocol.ValidID(sel.Epoch) ||
			!protocol.ValidWriterGeneration(sel.WriterGeneration) {
			return nil, diagnostic.Known("connection.member", "validation", errors.New("select unique exact retained native records"))
		}
		seen[key] = true
		out = append(out, CreationPairMember{Relation: "selected_record", Selection: sel, Admission: "selected_record"})
	}
	return out, nil
}
