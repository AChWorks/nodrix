package controller

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestProbeDefinitionKey(t *testing.T) {
	d := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "check", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 443}, Interval: "1m"}
	for _, origin := range []string{"local", "managed"} {
		c := protocol.ProbeConfiguration{State: origin, Effective: &d, Revision: protocol.Digest([]byte("job"))}
		revision := c.Revision
		if origin == "local" {
			revision = d.Digest()
		}
		sample := evidence.ProbeEvidence{ConfigurationOrigin: origin, ConfigurationRevision: revision, SpecSHA256: d.Spec.Revision()}
		key := definitionKey(&c)
		if !key.matches(&sample) || key.matches(nil) || definitionKey(nil).matches(&sample) {
			t.Fatal(origin)
		}
		for _, field := range []*string{&sample.ConfigurationOrigin, &sample.ConfigurationRevision, &sample.SpecSHA256} {
			old := *field
			*field = "different"
			if key.matches(&sample) {
				t.Fatal("mismatched definition", origin)
			}
			*field = old
		}
	}
}

func TestConfiguredProbeHealthClassification(t *testing.T) {
	known := true
	def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "fixture", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 443}, Interval: "1m"}
	rev := protocol.Digest([]byte("configuration-revision"))
	makeRow := func() ProbeDefinitionRow {
		d := def.Clone()
		return ProbeDefinitionRow{Active: true, ReportKnown: &known, Actual: &protocol.ProbeConfiguration{ID: d.Spec.ID, Revision: rev, State: "managed", ScheduledCollection: true, Effective: &d, Managed: &d}, Desired: &ProbeIntent{Present: true, Revision: rev, Definition: d}}
	}
	for _, tc := range []struct {
		name                           string
		change                         func(*ProbeDefinitionRow)
		contact, receipt, want, reason string
	}{
		{"exact", func(*ProbeDefinitionRow) {}, "recent", "recent", "scheduled", "reported_scheduled_configuration"},
		{"stale management", func(*ProbeDefinitionRow) {}, "stale", "recent", "unknown", "management_contact_unqualified"},
		{"stale catalog", func(*ProbeDefinitionRow) {}, "recent", "stale", "unknown", "catalog_receipt_unqualified"},
		{"missing catalog", func(v *ProbeDefinitionRow) { v.ReportKnown = nil }, "recent", "recent", "unknown", "catalog_unavailable"},
		{"missing configured report", func(v *ProbeDefinitionRow) { v.Actual = nil }, "recent", "recent", "unknown", "verified_configuration_not_reported"},
		{"changed revision", func(v *ProbeDefinitionRow) { v.Desired.Revision = protocol.Digest([]byte("new")) }, "recent", "recent", "unknown", "verified_configuration_differs"},
		{"authority changed", func(v *ProbeDefinitionRow) { v.Fence = 1 }, "recent", "recent", "unknown", "configuration_authority_changed"},
		{"conflict", func(v *ProbeDefinitionRow) { v.Actual.State = "conflict" }, "recent", "recent", "unknown", "configuration_conflict"},
		{"paused", func(v *ProbeDefinitionRow) {
			v.Actual.Effective.Paused = true
			v.Actual.ScheduledCollection = false
			v.Desired.Definition.Paused = true
		}, "recent", "recent", "paused", "schedule_paused"},
		{"collection disabled", func(v *ProbeDefinitionRow) { v.Actual.ScheduledCollection = false }, "recent", "recent", "not_collecting", "scheduled_collection_unavailable"},
		{"retired", func(v *ProbeDefinitionRow) {
			v.Actual.State = "retired"
			v.Actual.Effective = nil
			v.Actual.Managed = nil
			v.Actual.ScheduledCollection = false
			v.Desired.Present = false
		}, "recent", "recent", "not_configured", "configuration_retired"},
		{"local only", func(v *ProbeDefinitionRow) {
			v.Actual.State = "local"
			v.Actual.Local = v.Actual.Effective
			v.Actual.Managed = nil
			v.Actual.Revision = ""
			v.Desired = nil
		}, "recent", "recent", "scheduled", "reported_scheduled_configuration"},
		{"unverified managed", func(v *ProbeDefinitionRow) { v.Desired = nil }, "recent", "recent", "unknown", "managed_revision_unverified"},
		{"local managed authority", func(v *ProbeDefinitionRow) { v.LocalAuthority = true; v.Actual.LocalAuthority = true; v.Desired = nil }, "recent", "recent", "scheduled", "reported_scheduled_configuration"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := makeRow()
			tc.change(&row)
			got, reason := configuredProbeState(row, tc.contact, tc.receipt)
			if got != tc.want || reason != tc.reason {
				t.Fatalf("got %s/%s want %s/%s", got, reason, tc.want, tc.reason)
			}
		})
	}
	c := makeRow().Actual
	for _, tc := range []struct{ outcome, want string }{
		{"success", "response_observed"}, {"refused", "response_issue_observed"}, {"unexpected_response", "response_issue_observed"},
		{"timeout", "response_unconfirmed"}, {"no_reply", "response_unconfirmed"}, {"unavailable", "unknown"}, {"canceled", "unknown"},
	} {
		p := ProbeReport{Qualified: true, Observation: &evidence.ProbeEvidence{SpecSHA256: def.Spec.Revision(), ConfigurationOrigin: "managed", ConfigurationRevision: rev, Outcome: tc.outcome}}
		if state, _ := classifyConfiguredProbe(c, p); state != tc.want {
			t.Fatalf("%s: %s", tc.outcome, state)
		}
		p.Observation.ConfigurationRevision = protocol.Digest([]byte("different-revision-same-spec"))
		if state, reason := classifyConfiguredProbe(c, p); state != "unknown" || reason != "measurement_configuration_mismatch" {
			t.Fatal("old revision promoted", state, reason)
		}
		p.Observation.ConfigurationRevision = rev
		p.Qualified = false
		if state, _ := classifyConfiguredProbe(c, p); state != "unknown" {
			t.Fatal("unqualified probe promoted", state)
		}
		p.Qualified = true
		p.Observation.ConfigurationOrigin = "local"
		if state, _ := classifyConfiguredProbe(c, p); state != "unknown" {
			t.Fatal("different origin promoted", state)
		}
	}
}

func TestMonitoringOwnerAPIValidation(t *testing.T) {
	s := &Store{epoch: "epoch-a"}
	h := s.Local(time.Second)
	for _, tc := range []struct {
		path, method, body string
		status             int
	}{
		{"/v1/nodes/a/probes/b/health?source_age=0s", "GET", "", 400},
		{"/v1/monitoring/alert-deliveries?state=invalid", "GET", "", 400},
		{"/v1/monitoring/alert-deliveries/bad?after_attempt=1", "GET", "", 400},
		{"/v1/monitoring/alert-deliveries/bad/resolve", "POST", "{}", 400},
		{"/v1/monitoring/probe-health/evaluate", "POST", "{}", 422},
		{"/v1/monitoring/probe-health/evaluate", "POST", "{\"extra\":true}", 400},
		{"/v1/monitoring/probe-health-set", "POST", "{}", 400},
		{"/v1/monitoring/frp-registration", "POST", "{}", 409},
		{"/v1/monitoring/frp-registration", "POST", "{\"extra\":true}", 400},
		{"/v1/monitoring/incidents?limit=0", "GET", "", 400},
		{"/v1/monitoring/incidents?node=a&node=b", "GET", "", 400},
		{"/v1/monitoring/incident-transitions?policy=x&revision=r&domain=bad", "GET", "", 400},
		{"/v1/monitoring/incidents/reconcile", "POST", "{}", 422},
		{"/v1/monitoring/incidents/reconcile", "POST", "{\"unexpected\":true}", 400},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if w.Code != tc.status {
			t.Fatal(tc.path, w.Code, w.Body.String())
		}
	}
	if _, err := s.EvaluateIncident(context.Background(), IncidentEvaluationRequest{Link: &CounterHistoryQuery{}, Node: &NodeResourceHistoryQuery{}}); err == nil {
		t.Fatal("ambiguous scope accepted")
	}
	encoded, err := json.Marshal(incidentEvaluationResult(IncidentReconciliation{Transitions: []IncidentTransition{{Sequence: 9, EvidenceMode: "historical"}}}))
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ Transitions []IncidentTimelineEvent }
	if json.Unmarshal(encoded, &v) != nil || len(v.Transitions) != 1 || v.Transitions[0].Sequence != 9 || v.Transitions[0].Event.EvidenceMode != "historical" {
		t.Fatal("missing sequence", string(encoded))
	}
}
