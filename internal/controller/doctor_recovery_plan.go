package controller

import (
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A scoped, advisory plan is not a prepared command, a grant, or an
// operation admission. Existing native operations must re-read ownership,
// intent, authority, claims and pending effects before changing anything.
type DoctorRecoveryStep struct {
	Scope             string                 `json:"scope"`
	Code              string                 `json:"code"`
	NextCheck         string                 `json:"next_check"`
	Component         string                 `json:"component,omitempty"`
	Observed          string                 `json:"observed,omitempty"`
	Observation       *CounterObservationRef `json:"observation,omitempty"`
	ProbeNode         string                 `json:"probe_node,omitempty"`
	ProbeID           string                 `json:"probe_id,omitempty"`
	ProbeLayer        string                 `json:"probe_layer,omitempty"`
	ExistingOperation string                 `json:"existing_operation_to_review,omitempty"`
	RepairRevision    string                 `json:"repair_revision,omitempty"`
}
type DoctorRecoveryPlan struct {
	Mode         string               `json:"mode"`
	State        string               `json:"state"`
	Authority    string               `json:"authority"`
	Admission    string               `json:"admission"`
	Steps        []DoctorRecoveryStep `json:"steps"`
	Verification []string             `json:"verification"`
	Limitations  []string             `json:"limitations"`
}

func planDoctorRecovery(r DoctorReport) DoctorRecoveryPlan {
	p := DoctorRecoveryPlan{Mode: "assisted", State: "needs_evidence", Authority: "central_record", Admission: "not_attempted",
		Steps: []DoctorRecoveryStep{}, Verification: []string{
			"reinspect_exact_native_revision_and_pending_effects",
			"verify_affected_local_components_after_change",
			"verify_selected_peer_and_application_separately",
			"verify_both_selected_payload_directions_and_unrelated_resources",
		}, Limitations: []string{
			"independent_read_boundaries_not_a_current_state_lease",
			"declared_probe_association_does_not_prove_traversal",
			"local_recovery_does_not_prove_peer_or_service_recovery",
			"no_effect_admitted_no_automatic_restart_or_switch",
		}}
	add := func(scope, code, next string) {
		p.Steps = append(p.Steps, DoctorRecoveryStep{Scope: scope, Code: code, NextCheck: next})
	}
	if r.LocalAuthority {
		p.Authority = "local_record"
		add("authority", "local_authority_recorded", "review_through_local_authority")
	}
	if r.Management.State != "recent" {
		add("management", "contact_unqualified", "check_management_separately")
	}
	scopeCurrent := r.RecordFence == r.Selection.Fence
	if scopeCurrent && (r.DesiredLifecycle == protocol.InstanceStopped || r.DesiredLifecycle == protocol.InstanceDetached) {
		if r.DesiredLifecycle == protocol.InstanceStopped {
			p.State = "review_intentional_stop"
			add("native", "doctor_intentionally_stopped", "review_explicit_lifecycle")
		} else {
			p.State = "review_detached"
			add("native", "doctor_detached", "review_explicit_lifecycle")
		}
		return p
	}

	if !scopeCurrent {
		p.State = "reconcile_selected_scope"
		add("scope", "historical_record", "reconcile_selected_revision")
	} else if !r.Present {
		p.State = "review_intended_absence"
		add("scope", "selected_record_absent", "review_desired_presence")
	}
	qualified := scopeCurrent && r.Present && r.Runtime != nil && !r.Runtime.SelectionStateUnqualified() &&
		r.Runtime.Candidate != nil && r.Runtime.Candidate.Source.State == "recent" && r.Runtime.Candidate.Receipt.State == "recent"
	var localFault, reviewEnsure, exactRepair bool
	if scopeCurrent && r.Present {
		if !qualified || r.LocalState == "unknown" {
			add("native", "local_evidence_unqualified", "inspect_exact_native_resource")
		} else {
			c := r.Runtime.Candidate
			localFault = r.LocalState == "local_not_ready"
			// Preserve each independently observed local requirement.
			// A present-but-down STL interface may be an exact readback;
			// ordinary ensure may be a no-op. Do not promise it repairs
			// admin/operational state or a path problem.
			for _, v := range c.Local.Components {
				if v.State != "unsatisfied" {
					continue
				}
				s := recoveryComponentStep(v)
				s.Observation = &c.Reference
				p.Steps = append(p.Steps, s)
			}
			reviewEnsure = localFault && doctorOwnedEnsureCandidate(r.Expectation, c)
			if reviewEnsure {
				step := DoctorRecoveryStep{Scope: "native", Code: "owned_ensure_candidate", NextCheck: "confirm_exact_owned_revision_absence_or_stopped_service", Observation: &c.Reference}
				if !r.LocalAuthority && r.Management.State == "recent" {
					step.ExistingOperation = "ensure"
				} else {
					step.NextCheck = "confirm_exact_owned_revision_under_available_local_authority"
				}
				if revision := nativeRepairRevision(c.Observation); protocol.ValidDigest(revision) {
					step.Code = "owned_repair_candidate"
					exactRepair = true
					step.RepairRevision = revision
					step.NextCheck = "review_current_owned_native_repair"
					if !r.LocalAuthority && r.Management.State == "recent" {
						step.ExistingOperation = "repair"
					}
				}
				p.Steps = append(p.Steps, step)
			}
			if r.LocalState == "local_ready" {
				add("native", "local_requirements_observed", "verify_independent_peer_and_service")
			}
		}
		switch {
		case r.LocalAuthority:
			p.State = "review_local_authority"
		case r.Management.State != "recent":
			p.State = "management_unqualified"
		case exactRepair:
			p.State = "review_owned_native_repair"
		case reviewEnsure:
			p.State = "review_owned_native_ensure"
		case localFault:
			p.State = "investigate_native_component"
		case qualified && r.LocalState == "local_ready":
			p.State = "verify_peer_and_service"
		}
	}
	// Only explicitly selected, current configured probes can contribute
	// response hypotheses here. Paged historical associations remain in
	// Doctor.Probes, not a second source of active repair suggestions.
	if r.CurrentProbeHealth != nil {
		response, issue := false, false
		for _, m := range r.CurrentProbeHealth.Members {
			if m.ScopeState != "declared_exact" || m.Target == nil ||
				m.Health.RetainedProbe == nil || !m.Health.RetainedProbe.Qualified {
				continue
			}
			switch m.State {
			case "response_observed", "response_issue_observed", "response_unconfirmed":
			default:
				continue
			}
			response = response || m.State == "response_observed"
			issue = issue || m.State != "response_observed"
			p.Steps = append(p.Steps, DoctorRecoveryStep{Scope: "selected_probe", Code: m.Finding.Code, NextCheck: m.Finding.NextCheck,
				Observation: m.Health.RetainedProbe.Reference, ProbeNode: m.Selection.Node, ProbeID: m.Selection.ID, ProbeLayer: m.Target.Layer})
		}
		if response && (localFault || issue) {
			add("correlation", "mixed_scoped_observations", "compare_exact_scope_acquisition_and_actual_traversal")
		}
		if issue && p.State == "verify_peer_and_service" {
			p.State = "investigate_scoped_response"
		}
		if r.CurrentProbeHealth.Coverage != "complete_selected_observations" {
			add("coverage", "selected_probe_coverage_unqualified", "obtain_missing_exact_observations")
		}
	} else {
		add("coverage", "current_configured_probe_selection_absent", "select_independent_directional_and_service_checks")
	}
	if r.NativeDiagnosis != nil && r.NativeDiagnosis.Attempt != nil {
		// This history lacks a proven current source age. Even a
		// completed round-trip sample cannot localize one-way failure.
		add("native_diagnosis", "retained_native_diagnosis", "compare_with_fresh_exact_directional_evidence")
	}
	return p
}

func recoveryComponentStep(v evidence.RuntimeComponent) DoctorRecoveryStep {
	s := DoctorRecoveryStep{Scope: "native", Code: "local_requirement_not_met", NextCheck: "inspect_exact_native_component", Component: v.Name, Observed: v.Observed}
	switch v.Name {
	case "interface_presence":
		s.Code, s.NextCheck = "native_interface_absent", "inspect_owned_saved_state_and_kernel_identity"
	case "interface_admin":
		s.Code, s.NextCheck = "native_interface_admin_down", "inspect_native_link_activation"
	case "interface_oper":
		s.Code, s.NextCheck = "native_interface_oper_not_ready", "inspect_link_transport_and_lower_layer"
	case "configuration":
		s.Code, s.NextCheck = "native_configuration_absent", "inspect_owned_configuration_and_removal_state"
	case "unit_active", "process":
		s.Code, s.NextCheck = "native_process_not_ready", "inspect_owned_unit_and_process"
	case "control_listener", "entry_tcp", "entry_udp", "tunnel_udp":
		if v.Observed == "conflict" {
			s.Code, s.NextCheck = "native_listener_conflict", "inspect_listener_owner_and_bind_claims"
		} else {
			s.Code, s.NextCheck = "native_listener_absent", "inspect_listener_configuration_and_bind"
		}
	}
	return s
}

// Reuse only actually supported ensure cases as candidates for explicit
// inspection/authorization, never as a generic restart. A stale selected
// record is not an authorization to recreate an intentionally removed
// resource. Agent native admission remains the authoritative check.
func doctorOwnedEnsureCandidate(e evidence.RuntimeExpectation, c *RuntimeObservationHealth) bool {
	component := func(name, state, observed string) bool {
		for _, v := range c.Local.Components {
			if v.Name == name && v.State == state && v.Observed == observed {
				return true
			}
		}
		return false
	}
	switch protocol.TelemetryKind(e.Resource) {
	case protocol.TelemetrySTL:
		return component("interface_presence", "unsatisfied", "absent")
	case protocol.TelemetryBackhaul, protocol.TelemetryFRP:
		return component("configuration", "satisfied", "verified") &&
			(component("unit_active", "unsatisfied", "inactive") || component("unit_active", "unsatisfied", "failed")) &&
			component("process", "unsatisfied", "no_main_pid")
	}
	return false
}

func nativeRepairRevision(sample evidence.TelemetrySample) string {
	switch v := sample.(type) {
	case evidence.ManagedBackhaulEvidence:
		return v.RepairRevision
	case evidence.ManagedFRPEvidence:
		return v.RepairRevision
	}
	return ""
}
