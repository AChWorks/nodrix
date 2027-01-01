package controller

import (
	"context"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestProbeHealthSetQueryValidation(t *testing.T) {
	good := ProbeHealthSelection{Node: "a", ID: "test", Origin: "local", Revision: protocol.Digest([]byte("revision"))}
	for _, tc := range []struct {
		name  string
		q     ProbeHealthSetQuery
		valid bool
	}{
		{"one", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{good}}, true},
		{"empty", ProbeHealthSetQuery{}, false},
		{"duplicate", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{good, good}}, false},
		{"origin", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{{Node: "a", ID: "test", Revision: good.Revision}}}, false},
		{"revision", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{{Node: "a", ID: "test", Origin: "managed", Revision: "bad"}}}, false},
		{"freshness", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{good}, Policy: &DiscoveryPolicy{SourceMaxAge: time.Second}}, false},
		{"service revision", ProbeHealthSetQuery{Selections: []ProbeHealthSelection{good}, Service: &protocol.ProbeObjectRef{ID: "a"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.q.validate(DefaultDiscoveryPolicy())
			if (err == nil) != tc.valid {
				t.Fatal(err)
			}
		})
	}
}

func TestProbeHealthCounts(t *testing.T) {
	for _, tc := range []struct {
		states            []string
		coverage, pattern string
	}{
		{[]string{"unknown"}, "unavailable", "unknown"},
		{[]string{"response_observed"}, "complete_selected_observations", "responses_observed"},
		{[]string{"response_observed", "unknown"}, "partial", "responses_observed"},
		{[]string{"response_unconfirmed", "unknown"}, "partial", "responses_unconfirmed"},
		{[]string{"response_observed", "response_unconfirmed"}, "complete_selected_observations", "mixed_observed_outcomes"},
		{[]string{"response_issue_observed", "response_unconfirmed"}, "complete_selected_observations", "issues_and_unconfirmed"},
		{[]string{"response_issue_observed"}, "complete_selected_observations", "response_issues_observed"},
	} {
		var c ProbeHealthCounts
		for _, s := range tc.states {
			c.add(s)
		}
		if c.coverage() != tc.coverage || c.pattern() != tc.pattern {
			t.Fatal(tc, c)
		}
	}
	// A changed declaration is not evidence for the requested revision.
	q := ProbeHealthSetQuery{Selections: []ProbeHealthSelection{{Node: "a", ID: "x", Origin: "managed", Revision: protocol.Digest([]byte("old"))}}}
	h := ConfiguredProbeHealth{Node: "a", ID: "x", Configuration: &protocol.ProbeConfiguration{State: "managed", Revision: protocol.Digest([]byte("new")), Effective: &protocol.ProbeDefinition{}}, State: "response_observed"}
	var report ProbeHealthSetReport
	if err := summarizeProbeHealthSet(context.Background(), &report, q, []ConfiguredProbeHealth{h}); err != nil {
		t.Fatal(err)
	}
	if report.Ungrouped != 1 || report.Counts.Unknown != 1 || report.Members[0].ScopeState != "different_configuration" || len(report.Groups) != 0 {
		t.Fatal(report)
	}
}
