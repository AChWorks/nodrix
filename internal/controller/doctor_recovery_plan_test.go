package controller

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func doctorPlanFixture(resource, state string, components ...evidence.RuntimeComponent) DoctorReport {
	return DoctorReport{Selection: InspectSelection{Fence: 1}, RecordFence: 1, Present: true,
		Expectation: evidence.RuntimeExpectation{Resource: resource}, LocalState: state,
		Management: evidence.ManagementHealth{State: "recent"},
		Runtime: &RuntimeSelection{RetainedSelection: RetainedSelection{State: "unique_retained", NodeEnrolled: true},
			Candidate: &RuntimeObservationHealth{SourceObservationAssessment: SourceObservationAssessment{
				Source: evidence.SourceFreshness{State: "recent"}, Receipt: evidence.ReceiptFreshness{State: "recent"},
			}, Local: evidence.LocalRuntimeAssessment{State: state, Components: components}}}}
}
func planHas(p DoctorRecoveryPlan, code, operation string) bool {
	for _, s := range p.Steps {
		if s.Code == code && s.ExistingOperation == operation {
			return true
		}
	}
	return false
}
func TestDoctorRecoveryPlanCauseSpecificNativeEvidence(t *testing.T) {
	r := doctorPlanFixture("stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "local_not_ready", evidence.RuntimeComponent{Name: "interface_presence", State: "unsatisfied", Observed: "absent"})
	p := planDoctorRecovery(r)
	if p.State != "review_owned_native_ensure" || p.Admission != "not_attempted" || !planHas(p, "native_interface_absent", "") || !planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal(p)
	}
	for _, tc := range []struct {
		name, state string
		change      func(*DoctorReport)
	}{
		{"local-authority", "review_local_authority", func(r *DoctorReport) { r.LocalAuthority = true }},
		{"management-lost", "management_unqualified", func(r *DoctorReport) { r.Management.State = "stale" }},
		{"historical", "reconcile_selected_scope", func(r *DoctorReport) { r.RecordFence++ }},
		{"intended-absence", "review_intended_absence", func(r *DoctorReport) { r.Present = false }},
		{"old-source", "needs_evidence", func(r *DoctorReport) { r.Runtime.Candidate.Source.State = "stale" }},
		{"old-receipt", "needs_evidence", func(r *DoctorReport) { r.Runtime.Candidate.Receipt.State = "stale" }},
		{"ambiguous", "needs_evidence", func(r *DoctorReport) { r.Runtime.State = "ambiguous_retained" }},
		{"revoked", "needs_evidence", func(r *DoctorReport) { r.Runtime.NodeRevoked = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := doctorPlanFixture("stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "local_not_ready", evidence.RuntimeComponent{Name: "interface_presence", State: "unsatisfied", Observed: "absent"})
			tc.change(&r)
			p := planDoctorRecovery(r)
			if p.State != tc.state || planHas(p, "owned_ensure_candidate", "ensure") {
				t.Fatal(p)
			}
		})
	}
	r = doctorPlanFixture("stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "local_not_ready", evidence.RuntimeComponent{Name: "interface_presence", State: "satisfied", Observed: "verified"}, evidence.RuntimeComponent{Name: "interface_admin", State: "unsatisfied", Observed: "down"})
	p = planDoctorRecovery(r)
	if p.State != "investigate_native_component" || !planHas(p, "native_interface_admin_down", "") || planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal("ensure may be a no-op for admin down", p)
	}
	r = doctorPlanFixture("backhaul:owned", "local_not_ready", evidence.RuntimeComponent{Name: "configuration", State: "satisfied", Observed: "verified"}, evidence.RuntimeComponent{Name: "unit_active", State: "unsatisfied", Observed: "failed"}, evidence.RuntimeComponent{Name: "process", State: "unsatisfied", Observed: "no_main_pid"})
	p = planDoctorRecovery(r)
	if p.State != "review_owned_native_ensure" || !planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal(p)
	}
	r.Runtime.Candidate.Observation = evidence.ManagedBackhaulEvidence{RepairRevision: protocol.Digest([]byte("exact-owned-revision"))}
	p = planDoctorRecovery(r)
	if p.State != "review_owned_native_repair" || !planHas(p, "owned_repair_candidate", "repair") || planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal("capable native repair not selected", p)
	}
	r.Runtime.Candidate.Local.Components = []evidence.RuntimeComponent{{Name: "entry_tcp", State: "unsatisfied", Observed: "conflict"}}
	p = planDoctorRecovery(r)
	if p.State != "investigate_native_component" || !planHas(p, "native_listener_conflict", "") || planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal("listener conflict is not a reason to restart", p)
	}
}

func TestDoctorRecoveryPlanIndependentProbeScopes(t *testing.T) {
	r := doctorPlanFixture("backhaul:owned", "local_ready")
	member := func(id, state, code, check, scope string, qualified bool) ProbeHealthMember {
		return ProbeHealthMember{Selection: ProbeHealthSelection{Node: "probe-node", ID: id}, ScopeState: scope, State: state,
			Target: &ProbeTestTarget{Layer: "service"}, Health: ConfiguredProbeHealth{RetainedProbe: &ProbeReport{Qualified: qualified}},
			Finding: evidence.ProbeFinding{Code: code, NextCheck: check}}
	}
	r.CurrentProbeHealth = &ProbeHealthSetReport{Coverage: "partial", Members: []ProbeHealthMember{
		member("working", "response_observed", "probe_observed_response", "continue_monitoring", "declared_exact", true),
		member("tls", "response_issue_observed", "probe_tls_issue", "check_tls_identity_and_service", "declared_exact", true),
		member("timeout", "response_unconfirmed", "probe_response_unconfirmed", "compare_independent_directions", "declared_exact", true),
		member("stale", "response_issue_observed", "probe_http_issue", "check_application_response", "declared_exact", false),
		member("changed", "response_issue_observed", "probe_endpoint_refused", "check_listener_and_policy", "different_declared_scope", true),
	}}
	p := planDoctorRecovery(r)
	if p.State != "investigate_scoped_response" || !planHas(p, "probe_tls_issue", "") || !planHas(p, "mixed_scoped_observations", "") ||
		!planHas(p, "selected_probe_coverage_unqualified", "") || planHas(p, "probe_http_issue", "") || planHas(p, "probe_endpoint_refused", "") ||
		planHas(p, "owned_ensure_candidate", "ensure") {
		t.Fatal(p)
	}
}
