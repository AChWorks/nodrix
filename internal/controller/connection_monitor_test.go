package controller

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestConnectionCheckIdentity(t *testing.T) {
	row := ConnectionSummary{ID: "path", Revision: 2}
	spec := protocol.NativeProbeSpec{Kind: "http", Layer: "application", PathRef: &protocol.ProbeObjectRef{ID: "path", Revision: "2"}}
	var group []CreationPairMember
	for _, node := range []string{"a", "b"} {
		group = append(group, CreationPairMember{Selection: InspectSelection{Node: node, Epoch: "e", Fence: 3, Resource: "backhaul:x"}})
		spec.Dependencies = append(spec.Dependencies, protocol.ProbeDependency{Node: node, Epoch: "e", Fence: 3, Resource: "backhaul:x"})
	}
	match := func() bool { return matchesConnectionCheck(row, group, "a", spec) }
	if !match() || matchesConnectionCheck(row, group, "other", spec) {
		t.Fatal("origin")
	}
	row.Revision++
	if match() {
		t.Fatal("historical")
	}
	row.Revision--
	spec.Kind = "tcp"
	if match() {
		t.Fatal("handshake is not an application response")
	}
	spec.Kind = "http"
	group[0].Selection.Fence++
	if match() {
		t.Fatal("fence")
	}
	group[0].Selection.Fence--
	spec.Dependencies = spec.Dependencies[:1]
	if match() {
		t.Fatal("partial")
	}
}

func TestDeliveryCheckFreshnessAndFailure(t *testing.T) {
	age := time.Second
	p := &ProbeReport{Qualified: true, Source: &evidence.SourceFreshness{State: "recent", UpperAge: &age}, Observation: &evidence.ProbeEvidence{}}
	d := protocol.ProbeDefinition{Interval: "10s", Spec: protocol.NativeProbeSpec{Kind: "http"}}
	v := ConfiguredProbeHealth{Configuration: &protocol.ProbeConfiguration{Effective: &d}, ConfigurationState: "scheduled", Composition: &ProbeCompositionReport{State: "exact_records"}, RetainedProbe: p}
	p.Observation.ConfigurationOrigin = v.Configuration.EffectiveOrigin()
	p.Observation.ConfigurationRevision = v.Configuration.EffectiveRevision()
	p.Observation.SpecSHA256 = d.Spec.Revision()
	check := func(want string) {
		t.Helper()
		if got := projectCheck(v, nil); got.State != want {
			t.Fatalf("%+v want %s", got, want)
		}
	}
	v.State = "response_observed"
	check("delivery_reply")
	age = 31 * time.Second
	check("delivery_stale")
	age = time.Second
	v.State = "response_issue_observed"
	check("delivery_issue")
	v.State = "response_unconfirmed"
	check("delivery_no_reply")
	v.State = "unknown"
	check("delivery_unknown")
	p.Observation.Connected = true
	p.Observation.Reason = "http_response_unavailable"
	v.Reason = "measurement_acquisition_unavailable"
	check("delivery_http_absent")
	v.Reason = "measurement_configuration_mismatch"
	check("delivery_unknown")
	p.Observation.SpecSHA256 = protocol.Digest([]byte("previous target"))
	p.Source.State = "stale"
	if c := projectCheck(v, nil); c.State != "delivery_unknown" || c.Reason != "configuration_unqualified" || !c.ObservedAt.IsZero() {
		t.Fatal(c)
	}
	p.Observation.SpecSHA256 = d.Spec.Revision()
	p.Source.State = "recent"
	v.State = "response_observed"
	v.Composition.State = "unresolved"
	check("delivery_unknown")
	v.Composition.State = "exact_records"
	v.ConfigurationState = "paused"
	check("delivery_unknown")
}

func TestReviewedMemberRebind(t *testing.T) {
	a := InspectSelection{Node: "a", Resource: "frp:one", Epoch: "e", Source: "central", OperationID: "create"}
	b := InspectSelection{Node: "b", Resource: "frp:two", Epoch: "e", Source: "central", OperationID: "client"}
	group := []CreationPairMember{{Selection: a}, {Selection: b}}
	next := a
	next.OperationID = "restart"
	def := protocol.ProbeDefinition{Interval: "30s", Spec: protocol.NativeProbeSpec{ID: "web", Kind: "http", Layer: "application", Address: "192.0.2.1", Port: 443, PathRef: &protocol.ProbeObjectRef{ID: "one", Revision: "1"}}}
	var records []ProbeComponentRecord
	for _, s := range []InspectSelection{next, b} {
		d := protocol.ProbeDependency{Node: s.Node, Epoch: s.Epoch, Resource: s.Resource, SpecSHA256: protocol.Digest([]byte(s.Resource))}
		def.Spec.Dependencies = append(def.Spec.Dependencies, d)
		records = append(records, ProbeComponentRecord{Dependency: d, OperationID: s.OperationID, Source: s.Source})
	}
	age := time.Second
	obs := &evidence.ProbeEvidence{ConfigurationOrigin: "managed", ConfigurationRevision: "before", SpecSHA256: def.Spec.Revision()}
	obs.ObservedAt = time.Now().UTC()
	v := ConfiguredProbeHealth{Node: "b", ID: "web", Configuration: &protocol.ProbeConfiguration{State: "managed", Revision: "before", Effective: &def}, ConfigurationState: "scheduled", State: "response_observed", Composition: &ProbeCompositionReport{State: "exact_records", Components: records}, RetainedProbe: &ProbeReport{Qualified: true, Source: &evidence.SourceFreshness{State: "recent", UpperAge: &age}, Observation: obs}}
	unknown := func(want string, members []CreationPairMember) {
		t.Helper()
		c := projectCheck(v, members)
		raw, err := json.Marshal(c)
		if err != nil || c.Reason != want || c.State != "delivery_unknown" || bytes.Contains(raw, []byte("observed_at")) {
			t.Fatal(string(raw), err)
		}
	}
	unknown("dependency_changed", group)
	v.binding = &probeBinding{Kind: "workflow", Selections: []InspectSelection{next, b}}
	rebound := probeMembers("workflow", group, v.binding)
	if len(rebound) != 2 || group[0].Selection != a {
		t.Fatal("historical selection overwritten")
	}
	v.Configuration.Revision = "after"
	unknown("configuration_unqualified", rebound)
	obs.ConfigurationRevision = "after"
	if c := projectCheck(v, rebound); c.State != "delivery_reply" || c.ObservedAt.IsZero() {
		t.Fatal(c)
	}
	qualify := func(kind, rev, want string) {
		t.Helper()
		member := assessProbeHealthMember(ProbeHealthSetQuery{}, ProbeHealthSelection{Node: "b", ID: "web", Origin: "managed", Revision: rev}, v)
		path := incidentConnection{row: ConnectionSummary{Kind: kind, ID: "one", Revision: 1}, members: group}
		path.qualify(&member)
		if member.State != want {
			t.Fatal(kind, rev, member.State, member.Reason)
		}
	}
	obs.HTTPStatus = 503
	v.State = "response_issue_observed"
	qualify("workflow", "after", v.State)
	qualify("group", "after", "unknown")
	qualify("workflow", "before", "unknown")
	obs.HTTPStatus = 200
	v.State = "response_observed"
	qualify("workflow", "after", v.State)
	records[0].OperationID = "replacement"
	qualify("workflow", "after", "unknown")
	unknown("dependency_changed", rebound)
	for _, invalid := range [][]InspectSelection{{next}, {b, b}, {next, {Node: "b", Resource: "frp:other", Epoch: "e"}}, {next, {Node: "b", Resource: b.Resource, Epoch: "foreign"}}} {
		if probeMembers("workflow", group, &probeBinding{Kind: "workflow", Selections: invalid}) != nil {
			t.Fatal("unrelated record matched")
		}
	}
}
