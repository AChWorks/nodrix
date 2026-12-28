package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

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
	_, err = doctorQuery(httptest.NewRequest("GET", "/human/diagnosis?"+values.Encode(), nil), ops)
	if err != nil {
		t.Fatal(err)
	}
	setDoctorReport(ops, controller.DoctorReport{Probes: controller.ProbePage{NextCursor: "next"}})
	next, err := url.Parse(ops.Next)
	if err != nil || next.Query().Get("probe_cursor") != "next" || next.Query().Get("resource") != "stl:link" || next.Query().Get("diagnosis_operation_id") != "run-a" || !strings.HasPrefix(next.Query().Get("source_age"), "10m") {
		t.Fatalf("Doctor pagination lost selection: %q %v", ops.Next, err)
	}
}
