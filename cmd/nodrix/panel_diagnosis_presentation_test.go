package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestDoctorProbeNavigationRequiresIndependentDependencyScope(t *testing.T) {
	dep := protocol.ProbeDependency{Node: "node-b", Resource: "stl:link"}
	report := controller.ProbeReport{
		Node: "node-a", Resource: "probe:test", ID: "test",
		Observation: &evidence.ProbeEvidence{Spec: protocol.NativeProbeSpec{Dependency: &dep}},
	}
	account := &controller.HumanAccount{Grants: []controller.AccessGrant{
		{Operation: "diagnosis", Node: "node-a", Resource: "probe:test"},
		{Operation: "diagnosis", Node: "node-b", Resource: "stl:link"},
		{Operation: "probe", Node: "node-a", Resource: "probe:test"},
	}}
	if humanCanReadProbe(nil, report) || humanCanReadProbe(account, report) {
		t.Fatal("diagnosis or partial probe grant exposed navigation")
	}
	account.Grants = append(account.Grants, controller.AccessGrant{Operation: "probe", Node: "node-b", Resource: "stl:link"})
	if !humanCanReadProbe(account, report) {
		t.Fatal("exact probe and dependency grants should expose navigation")
	}
	report.Observation.Spec.Dependencies = []protocol.ProbeDependency{{Node: "node-c", Resource: "frp:other"}}
	if humanCanReadProbe(account, report) {
		t.Fatal("additional dependency must also be authorized")
	}
}

func TestDoctorProbeURLAndPaginationPreserveScope(t *testing.T) {
	form := map[string]string{"source_age": "10m", "receipt_age": "20m", "contact_age": "3m", "node": "ignored"}
	raw := probeDetailURL(true, "node-a", "test", form)
	u, err := url.Parse(raw)
	if err != nil || u.Path != "/human/monitoring/reachability/node-a/test" || u.Query().Get("contact_age") != "3m" || u.Query().Get("source_age") != "10m" || u.Query().Has("node") {
		t.Fatalf("probe URL lost scope or policy: %q %v", raw, err)
	}
	incident, err := url.Parse(doctorIncidentsURL(true, "node-a", "stl:link"))
	if err != nil || incident.Path != "/human/monitoring" || incident.Query().Get("view") != "incidents" || incident.Query().Get("state") != "active" || incident.Query().Get("node") != "node-a" || incident.Query().Get("resource") != "stl:link" {
		t.Fatalf("recorded findings URL lost exact scope: %v %v", incident, err)
	}
	values := url.Values{"node": {"node-a"}, "resource": {"stl:link"}, "source": {"central"}, "operation": {"job-a"}, "fence": {"3"}, "epoch": {"epoch"}, "writer_generation": {"writer"}, "source_age": {"10m"}, "receipt_age": {"20m"}, "contact_age": {"3m"}, "diagnosis_operation_id": {"run-a"}}
	ops := &panelOperations{Form: map[string]string{}}
	_, err = doctorQuery(httptest.NewRequest("GET", "/human/diagnosis?"+values.Encode(), nil), ops, &controller.Store{})
	if err != nil {
		t.Fatal(err)
	}
	setDoctorReport(ops, controller.DoctorReport{Probes: controller.ProbePage{NextCursor: "next"}})
	next, err := url.Parse(ops.Next)
	if err != nil || next.Query().Get("probe_cursor") != "next" || next.Query().Get("resource") != "stl:link" || next.Query().Get("diagnosis_operation_id") != "run-a" || !strings.HasPrefix(next.Query().Get("source_age"), "10m") {
		t.Fatalf("Doctor pagination lost selection: %q %v", ops.Next, err)
	}
}

func TestDoctorScopedFindings(t *testing.T) {
	sel := controller.InspectSelection{Node: "edge", Resource: "backhaul:demo", Fence: 2}
	report := controller.DoctorReport{Selection: sel, Findings: []controller.DoctorStep{
		{Code: "doctor_local_observed"}, {Code: "doctor_verification_required"},
	}}
	for _, code := range []string{"doctor_intentionally_stopped", "doctor_detached"} {
		report.Findings = append(report.Findings, controller.DoctorStep{Code: code})
	}
	if v := doctorPresentationFor(report); len(v.Rows) != 0 {
		t.Fatal("advice counted as a failure", v.Rows)
	}
	at := time.Unix(12345, 0).UTC()
	report.Management.LastContact = &at
	report.Findings = []controller.DoctorStep{
		{Code: "doctor_contact_unqualified"}, {Code: "doctor_local_fault"}, {Code: "doctor_probe_coverage_unknown"},
	}
	probe := controller.ProbeReport{Node: "origin", Resource: "probe:http", Correlation: "declared_exact", Qualified: true,
		Observation: &evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{ObservedAt: at}, Outcome: "timeout"}}
	probe.Finding = evidence.InterpretProbe(probe.Observation, true)
	stale, other, success := probe, probe, probe
	stale.Qualified, other.Correlation = false, "different_revision"
	stale.Finding = evidence.InterpretProbe(stale.Observation, false)
	success.Observation = &evidence.ProbeEvidence{Outcome: "success"}
	report.Probes.Items = []controller.ProbeReport{stale, other, success, probe}
	rows := doctorPresentationFor(report).Rows
	if len(rows) != 5 || rows[0].Observed != at || rows[0].Resource != "" ||
		rows[1].Tone != "failed" || !rows[1].Observed.IsZero() || rows[2].Tone == "failed" ||
		rows[3].Code != "probe_evidence_unqualified" || rows[3].Tone != "uncertain" || rows[3].Observed != at || rows[3].Target != "doctor-probe-0" ||
		rows[4].Resource != probe.Resource || rows[4].Node != probe.Node || rows[4].Observed != at || rows[4].Code != "probe_response_unconfirmed" || rows[4].Target != "doctor-probe-3" {
		t.Fatal(rows)
	}
}

func TestDoctorProbeCoverageAndScopedNavigation(t *testing.T) {
	v := panelPresentationFixture("en", "diagnosis_selected")
	d := *v.Ops.Doctor
	d.Findings = nil
	for _, probe := range []controller.ProbeReport{
		{Correlation: "unqualified"},
		{Correlation: "different_revision", Observation: &evidence.ProbeEvidence{Outcome: "timeout"}},
	} {
		d.Probes.Items = []controller.ProbeReport{probe}
		if rows := doctorPresentationFor(d).Rows; len(rows) != 1 || rows[0].Code != "dr_no_exact" || rows[0].Tone != "uncertain" {
			t.Fatal(rows)
		}
	}
	d.Probes.Items = nil
	for _, outcome := range []string{"timeout", "success", "refused"} {
		o := &evidence.ProbeEvidence{Outcome: outcome}
		probe := controller.ProbeReport{Node: "fixture-node", ID: outcome, Resource: "probe:" + outcome, Correlation: "declared_exact", Qualified: true, Observation: o, Finding: evidence.InterpretProbe(o, true)}
		d.Probes.Items = append(d.Probes.Items, probe)
	}
	setDoctorReport(v.Ops, d)
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	v.Human = true
	for _, node := range []string{"other", d.Selection.Node} {
		v.HumanView = &panelHumanView{CanResources: true, Selected: &controller.HumanAccount{Enabled: true, Grants: []controller.AccessGrant{
			{Operation: "diagnosis", Node: d.Selection.Node, Resource: d.Selection.Resource},
			{Operation: "resources", Node: node, Resource: d.Selection.Resource},
		}}}
		var out strings.Builder
		if err := tpl.ExecuteTemplate(&out, "diagnosis", v); err != nil {
			t.Fatal(err)
		}
		html := out.String()
		if strings.Contains(html, "/human/resources?node=fixture-node") != (node == d.Selection.Node) || strings.Contains(html, "repair-preview") {
			t.Fatal("incorrect scoped actions", node)
		}
		for _, id := range []string{"doctor-probe-0", "doctor-probe-2"} {
			if !strings.Contains(html, `href="#`+id+`"`) || strings.Count(html, `id="`+id+`"`) != 1 {
				t.Fatal("missing probe target", id)
			}
		}
		if strings.Contains(html, `href="#doctor-probe-1"`) {
			t.Fatal("successful probe counted")
		}
	}
}

func TestDoctorPeerUsesExactCurrentPair(t *testing.T) {
	sel := controller.InspectSelection{Node: "edge", Resource: "backhaul:a", OperationID: "one", Fence: 1, Epoch: "test"}
	other := controller.InspectSelection{Node: "origin", Resource: "backhaul:b", OperationID: "two", Fence: 1, Epoch: "test"}
	var d controller.ConnectionDetail
	for _, s := range []controller.InspectSelection{sel, other} {
		m := controller.CreationPairMember{Selection: s, Relation: "operation", RecordState: "retained_match"}
		d.Evidence.Members = append(d.Evidence.Members, controller.CreationEvidenceMember{CreationPairMember: m})
	}
	d.Kind = "workflow"
	if doctorPeer(sel, d) != nil {
		t.Fatal("inferred peer without an explicit pair")
	}
	d.Evidence.Pair = &controller.CreationPair{NodeA: "edge", NodeB: "other"}
	if doctorPeer(sel, d) != nil {
		t.Fatal("inferred peer outside explicit pair")
	}
	d.Evidence.Pair.NodeB = "origin"
	d.Kind = "group"
	if doctorPeer(sel, d) != nil {
		t.Fatal("group membership inferred a peer")
	}
	d.Kind = "workflow"
	if got := doctorPeer(sel, d); got == nil || *got != other {
		t.Fatal("missing peer", got)
	}
	historical := sel
	historical.Fence++
	if doctorPeer(historical, d) != nil {
		t.Fatal("mixed revisions")
	}
	d.Evidence.Members[1].RecordState = "selection_changed"
	if doctorPeer(sel, d) != nil {
		t.Fatal("substituted another revision")
	}
	d.Evidence.Members[1].RecordState = "retained_match"
	d.Evidence.Members = append(d.Evidence.Members, d.Evidence.Members[1])
	if doctorPeer(sel, d) != nil {
		t.Fatal("inferred peer in multi-member group")
	}
}
