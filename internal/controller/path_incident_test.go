package controller

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPathIncidentScopeAndCorrelation(t *testing.T) {
	rule := sampledFixtureRule()
	for _, scope := range []PathIncidentScope{{"other", "x", 1}, {"workflow", "", 2}, {"group", "a", 0}} {
		rule.Connection = &scope
		if rule.Validate() == nil {
			t.Fatal("inexact path", scope)
		}
	}
	scope := PathIncidentScope{"workflow", "a", 2}
	rule.Connection = &scope
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(100, 0).UTC()
	x := PathIncidentEvidence{Connection: scope, ServiceSHA256: protocol.Digest([]byte("shared")), Method: "http", Outcome: "unexpected_response", HTTPStatus: 503, MeasuredAt: at, Samples: 2}
	v := IncidentTransition{State: "open", Path: &x, Probe: &ProbeHealthRun{Samples: 2}}
	if !validPathEvidence(v, &scope) || validPathEvidence(v, nil) {
		t.Fatal("evidence binding")
	}
	other := scope
	other.Revision++
	if validPathEvidence(v, &other) {
		t.Fatal("stale revision")
	}
	a := AlertMessage{Path: &x, Epoch: "e", Node: "observer", Resource: "probe:a", Event: "open", ObservedAt: at, Severity: "warning"}
	y := x
	y.Connection.ID = "b"
	b := a
	b.Path = &y
	b.Resource = "probe:b"
	if !relatedPathAlerts(a, b) {
		t.Fatal("shared service")
	}
	for _, change := range []func(*AlertMessage){
		func(m *AlertMessage) { m.Path.ServiceSHA256 = "" },
		func(m *AlertMessage) { m.Path.Method = "https" },
		func(m *AlertMessage) { m.Path.HTTPStatus = 502 },
		func(m *AlertMessage) { m.Path.Outcome = "refused" },
		func(m *AlertMessage) { m.Severity = "critical" },
		func(m *AlertMessage) { m.Event = "resolved" },
		func(m *AlertMessage) { m.ObservedAt = at.Add(time.Second) },
		func(m *AlertMessage) { m.Path = nil },
	} {
		z := b
		p := y
		z.Path = &p
		change(&z)
		if relatedPathAlerts(a, z) {
			t.Fatal("unrelated delivery grouped", z)
		}
	}
}

func TestPathIncidentRejectsEndpointOnlyAndMissingDelivery(t *testing.T) {
	c := incidentConnection{row: ConnectionSummary{Kind: "group", ID: "a", Revision: 1}}
	d := protocol.ProbeDefinition{Interval: "1s", Spec: protocol.NativeProbeSpec{Kind: "tcp", Layer: "endpoint", PathRef: &protocol.ProbeObjectRef{ID: "a", Revision: "1"}}}
	for _, node := range []string{"sender", "peer"} {
		d.Spec.Dependencies = append(d.Spec.Dependencies, protocol.ProbeDependency{Node: node, Resource: "backhaul:fixture"})
		c.members = append(c.members, CreationPairMember{Selection: InspectSelection{Node: node, Resource: "backhaul:fixture"}})
	}
	h := ConfiguredProbeHealth{Node: "sender", ConfigurationState: "scheduled", Configuration: &protocol.ProbeConfiguration{Effective: &d}, State: "response_observed", Composition: &ProbeCompositionReport{State: "exact_records"}}
	m := ProbeHealthMember{Health: h, State: h.State, Selection: ProbeHealthSelection{Node: h.Node}}
	c.qualify(&m)
	if m.State != "unknown" {
		t.Fatal("socket proved application response")
	}
	d.Spec.Kind, d.Spec.Layer = "http", "application"
	m.State = h.State
	c.qualify(&m)
	if m.State != "unknown" || m.Reason != "measurement_unavailable" {
		t.Fatal("missing measurement accepted", m.Reason)
	}
}

func TestLongTelegramPathAlert(t *testing.T) {
	id := strings.Repeat("receiver", 700)
	m := AlertMessage{ID: "exact-delivery", Incident: "exact-incident", Event: "open", Node: id, Severity: strings.Repeat("هشدار", 800), Resource: "probe:" + id, Path: &PathIncidentEvidence{Connection: PathIncidentScope{Kind: "group", ID: id, Revision: 2}}}
	text := telegramText(m)
	if !utf8.ValidString(text) || len(text) > telegramTextBudget || !strings.Contains(text, m.Incident) || !strings.Contains(text, m.ID) || m.Path.Connection.ID != id {
		t.Fatal("oversized or lossy Telegram rendering")
	}
}
