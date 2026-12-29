package controller

import (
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
