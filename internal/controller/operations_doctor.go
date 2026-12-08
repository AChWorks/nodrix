package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Read-only scoped diagnosis. The operator selects an existing record,
// never a silently substituted desired/returned revision. Probe coverage
// is paged and historical associations are explicitly qualified.
type DoctorQuery struct {
	Selection             InspectSelection       `json:"selection"`
	Policy                *DiscoveryPolicy       `json:"policy,omitempty"`
	ProbeCursor           string                 `json:"probe_cursor,omitempty"`
	DiagnosisOperationID  string                 `json:"diagnosis_operation_id,omitempty"`
	ProbeLimit            int64                  `json:"probe_limit,omitempty"`
	ProbeHealthSelections []ProbeHealthSelection `json:"probe_health_selections,omitempty"`
}
type DoctorStep struct {
	Code      string `json:"code"`
	NextCheck string `json:"next_check"`
}
type DoctorReport struct {
	Selection                  InspectSelection
	RecordFence                int64
	Present, LocalAuthority    bool
	DesiredLifecycle           string `json:",omitempty"`
	NativeLifecycle            string `json:",omitempty"`
	Expectation                evidence.RuntimeExpectation
	Policy                     DiscoveryPolicy
	Management                 evidence.ManagementHealth
	Runtime                    *RuntimeSelection
	LocalState                 string
	Probes                     ProbePage
	CurrentProbeHealth         *ProbeHealthSetReport `json:",omitempty"`
	ProbeReadMode, Consistency string
	Findings                   []DoctorStep
	NativeDiagnosis            *LinkDiagnosisHistory `json:",omitempty"`
	RecoveryPlan               DoctorRecoveryPlan
}

func (s *Store) ReadDoctor(ctx context.Context, q DoctorQuery) (DoctorReport, error) {
	return s.readDoctor(ctx, q, nil)
}

// A delegated historical receipt selection must use the same retained
// command as the native history reader, not a second lookup.
func (s *Store) readDoctor(ctx context.Context, q DoctorQuery, allowHistory func(protocol.Command) bool) (DoctorReport, error) {
	var out DoctorReport
	if q.Selection.Epoch == "" || q.Selection.Epoch != s.epoch || q.Selection.WriterGeneration != s.writerGeneration {
		return out, diagnostic.Known("doctor.selection", "conflict", ErrConflict)
	}
	p := DefaultDiscoveryPolicy()
	if q.Policy != nil {
		p = *q.Policy
	}
	if !validDiscoveryPolicy(p) {
		return out, diagnostic.Known("doctor.policy", "validation", errHistoryQuery)
	}
	sel := q.Selection
	sel.ID = "" // selected record is read-only; no action identity is created
	if k := protocol.TelemetryKind(sel.Resource); k != protocol.TelemetrySTL && k != protocol.TelemetryBackhaul && k != protocol.TelemetryFRP {
		return out, diagnostic.Known("doctor.selection", "validation", errors.New("select a supported native link or forwarding engine record"))
	}
	record, err := s.readInspectionRecord(ctx, sel)
	if err != nil {
		return out, err
	}
	e, err := runtimeExpectationForRecord(sel, record)
	if err != nil {
		return out, err
	}
	management, err := s.ReadManagementHealth(ctx, sel.Node, p.ContactMaxAge)
	if err != nil {
		return out, err
	}
	out = DoctorReport{Selection: sel, RecordFence: record.RecordedFence, Present: record.Present, LocalAuthority: record.LocalAuthority, Expectation: e, Policy: p, Management: management, LocalState: "unknown", DesiredLifecycle: record.DesiredLifecycle, NativeLifecycle: record.NativeLifecycle, Findings: []DoctorStep{}}
	add := func(code, next string) { out.Findings = append(out.Findings, DoctorStep{code, next}) }
	if management.State != "recent" {
		add("doctor_contact_unqualified", "check_management_separately")
	}
	if record.RecordedFence != sel.Fence {
		add("doctor_historical_record", "reconcile_selected_revision")
	}
	if record.DesiredLifecycle == protocol.InstanceStopped {
		add("doctor_intentionally_stopped", "review_explicit_lifecycle")
	} else if record.DesiredLifecycle == protocol.InstanceDetached {
		add("doctor_detached", "review_explicit_lifecycle")
	} else if !record.Present {
		add("doctor_record_absent", "review_desired_presence")
	} else {
		runtime, err := s.ReadRuntimeSelection(ctx, e, p.SourceMaxAge, p.ReceiptMaxAge)
		if err != nil {
			return DoctorReport{}, err
		}
		out.Runtime = &runtime
		// Do not confuse unique local requirements with a usable service.
		// For a recommendation, also require fresh receipt (separate from
		// the source-age proof), and the selected record's current fence.
		if runtime.Candidate == nil || runtime.Candidate.Receipt.State != "recent" || runtime.SelectionStateUnqualified() || record.RecordedFence != sel.Fence {
			add("doctor_runtime_unqualified", "inspect_exact_native_record")
		} else {
			out.LocalState = runtime.SelectedRecentLocalState
			switch out.LocalState {
			case "local_ready":
				add("doctor_local_observed", "verify_independent_payload")
			case "local_not_ready":
				add("doctor_local_fault", "inspect_failed_native_component")
			default:
				add("doctor_runtime_unqualified", "inspect_exact_native_record")
			}
		}
	}
	dependency := evidence.DependencyFor(e)
	out.Consistency = "independent_reads"
	out.ProbeReadMode = "retained_history"
	// An explicit current configured selection replaces the default
	// historical discovery read unless pagination is also requested.
	// The nested report has its own coherent snapshot; do not imply
	// simultaneous observations with the preceding native runtime read.
	if len(q.ProbeHealthSelections) != 0 {
		health, err := s.ReadProbeHealthSet(ctx, ProbeHealthSetQuery{Selections: q.ProbeHealthSelections, Dependencies: []protocol.ProbeDependency{dependency}, Policy: &p})
		if err != nil {
			return DoctorReport{}, err
		}
		out.CurrentProbeHealth = &health
		out.ProbeReadMode = "selected_configured_health"
		if health.Coverage != "complete_selected_observations" {
			add("doctor_current_probe_coverage_unqualified", "check_selected_probe_evidence")
		}
	}
	if out.CurrentProbeHealth == nil || q.ProbeCursor != "" || q.ProbeLimit != 0 {
		out.Probes, err = s.listProbes(ctx, ProbeQuery{Cursor: q.ProbeCursor, Limit: q.ProbeLimit, Policy: p}, &dependency)
		if err != nil {
			return DoctorReport{}, err
		}
		if out.CurrentProbeHealth != nil {
			out.ProbeReadMode = "both"
		}
		if len(out.Probes.Items) == 0 {
			add("doctor_probe_coverage_unknown", "configure_exact_dependency_probe")
		}
	} else {
		out.Probes = ProbePage{Epoch: s.epoch, Items: []ProbeReport{}}
	}
	if q.DiagnosisOperationID != "" {
		history, err := s.readLinkDiagnosisHistory(ctx, q.DiagnosisOperationID, e, p, allowHistory)
		if err != nil {
			return DoctorReport{}, err
		}
		out.NativeDiagnosis = &history
	}
	// Each probe is interpreted separately in its own scope. Do not
	// aggregate a paged set into a global tunnel verdict or an effect.
	add("doctor_verification_required", "verify_service_after_change")
	out.RecoveryPlan = planDoctorRecovery(out)
	return out, ctx.Err()
}
func (r RuntimeSelection) SelectionStateUnqualified() bool {
	return r.State != "unique_retained" || !r.NodeEnrolled || r.NodeRevoked
}

// Shared exact native intent projection for Doctor and connection evidence.
func runtimeExpectationForRecord(sel InspectSelection, record inspectionRecord) (evidence.RuntimeExpectation, error) {
	raw, err := json.Marshal(record.Spec)
	if err != nil {
		return evidence.RuntimeExpectation{}, err
	}
	e := evidence.RuntimeExpectation{Node: sel.Node, Epoch: sel.Epoch, Resource: sel.Resource, Fence: record.RecordedFence, SpecSHA256: protocol.Digest(raw)}
	if b := record.Spec.Backhaul; b != nil {
		e.BackhaulRole, e.RequireUDP = b.Role, b.UDP
		e.BackhaulTransport = b.EvidenceTransport()
		e.BackhaulControlOnly = b.Role == protocol.BackhaulServer && b.Native != nil && len(b.Native.Mappings) == 0
	}
	if f := record.Spec.FRP; f != nil {
		if f.Server != nil {
			e.FRPRole = "server"
		} else {
			e.FRPRole = "client"
		}
	}
	if err = e.Validate(); err != nil {
		return evidence.RuntimeExpectation{}, diagnostic.Known("doctor.expectation", "integrity", err)
	}
	return e, nil
}
