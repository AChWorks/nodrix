package controller

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/evidence"
)

func TestLocalRuntimeReasonUsesNodeStatusBeforeSampleOrder(t *testing.T) {
	for _, tc := range []struct {
		enrolled, revoked, sample bool
		want                      string
	}{
		{true, true, true, "node_revoked"},
		{false, true, false, "node_revoked"},
		{false, false, true, "node_not_enrolled"},
		{false, false, false, "node_not_enrolled"},
		{true, false, false, "no_retained_observation"},
		{true, false, true, "receipt_freshness_unqualified"},
	} {
		v := RuntimeSelection{RetainedSelection: RetainedSelection{NodeEnrolled: tc.enrolled, NodeRevoked: tc.revoked, State: "no_retained", Reason: "no_retained_observation"}}
		if tc.sample {
			v.State, v.Reason = "unique_retained", "only_retained_observation"
			v.Candidate = &RuntimeObservationHealth{}
			v.Candidate.Receipt.State = "stale"
			if tc.revoked {
				ordered := v
				ordered.Reason, ordered.RetainedCount = "serial_acquisition_order", 2
				if state, reason := selectedLocalRuntime(ordered); state != "unknown" || reason != "node_revoked" {
					t.Fatalf("ordering superseded revocation: %s / %s", state, reason)
				}
			}
		}
		if state, reason := selectedLocalRuntime(v); state != "unknown" || reason != tc.want {
			t.Errorf("%+v: got %s / %s", tc, state, reason)
		}
	}
}

func TestConnectionListExactRecord(t *testing.T) {
	present := true
	sel := InspectSelection{Node: "node", Resource: "frp:one", Source: "central", OperationID: "job", Fence: 3, Epoch: "epoch", WriterGeneration: "writer"}
	record := connectionListRecord{fence: 3, writer: "writer", current: currentResourceRecord{present: &present, source: "central", operation: "job"}, receiptExists: true}
	for _, tc := range []struct {
		name  string
		edit  func(*InspectSelection, *connectionListRecord)
		match bool
	}{
		{"exact", func(*InspectSelection, *connectionListRecord) {}, true},
		{"inspection flags", func(s *InspectSelection, _ *connectionListRecord) { s.ID, s.Lifecycle = "inspect", true }, true},
		{"fence", func(s *InspectSelection, _ *connectionListRecord) { s.Fence-- }, false},
		{"operation", func(s *InspectSelection, _ *connectionListRecord) { s.OperationID = "old" }, false},
		{"source", func(s *InspectSelection, _ *connectionListRecord) { s.Source = "returned" }, false},
		{"epoch", func(s *InspectSelection, _ *connectionListRecord) { s.Epoch = "old" }, false},
		{"writer", func(s *InspectSelection, _ *connectionListRecord) { s.WriterGeneration = "old" }, false},
		{"node writer", func(_ *InspectSelection, r *connectionListRecord) { r.writer = "old" }, false},
		{"missing record", func(_ *InspectSelection, r *connectionListRecord) { r.current.present = nil }, false},
		{"missing receipt", func(_ *InspectSelection, r *connectionListRecord) { r.receiptExists = false }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r := sel, record
			tc.edit(&s, &r)
			if got := connectionListRecordMatches(s, "epoch", "writer", r); got != tc.match {
				t.Fatalf("match = %v", got)
			}
		})
	}
}

func TestConnectionListIndependentGrants(t *testing.T) {
	sel := InspectSelection{Node: "node", Resource: "frp:one"}
	for _, tc := range []struct {
		name   string
		grants []AccessGrant
		want   bool
	}{
		{"connection only", []AccessGrant{{Operation: "connections", Node: "node", Resource: "frp:one"}}, false},
		{"resources only", []AccessGrant{{Operation: "resources", Node: "node", Resource: "frp:one"}}, false},
		{"diagnosis only", []AccessGrant{{Operation: "diagnosis", Node: "node", Resource: "frp:one"}}, false},
		{"different resource", []AccessGrant{{Operation: "resources", Node: "node", Resource: "frp:one"}, {Operation: "diagnosis", Node: "node", Resource: "frp:other"}}, false},
		{"both", []AccessGrant{{Operation: "resources", Node: "node", Resource: "frp:one"}, {Operation: "diagnosis", Node: "node", Resource: "frp:one"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := accessPrincipal{ID: "fixture", Revision: "revision", Grants: tc.grants}
			if got := p.connectionListEvidenceAllowed(sel); got != tc.want {
				t.Fatalf("allowed = %v", got)
			}
		})
	}
}

func TestConnectionListCandidateRevision(t *testing.T) {
	fence := int64(4)
	expected := evidence.RuntimeExpectation{Node: "node", Epoch: "epoch", Resource: "backhaul:one", Fence: fence, SpecSHA256: "digest"}
	sample := evidence.ManagedBackhaulEvidence{Node: expected.Node, Epoch: expected.Epoch, Resource: expected.Resource, Fence: &fence, SpecSHA256: expected.SpecSHA256}
	runtime := RuntimeSelection{Expectation: expected, Candidate: &RuntimeObservationHealth{SourceObservationAssessment: SourceObservationAssessment{Observation: sample}}}
	if !connectionListCandidateMatches(runtime) {
		t.Fatal("matching candidate rejected")
	}
	sample.SpecSHA256 = "old"
	runtime.Candidate.Observation = sample
	if connectionListCandidateMatches(runtime) {
		t.Fatal("different revision candidate accepted")
	}
	sample.SpecSHA256, sample.Fence = expected.SpecSHA256, nil
	runtime.Candidate.Observation = sample
	if connectionListCandidateMatches(runtime) {
		t.Fatal("unfenced candidate accepted")
	}
}

// Uses the existing isolated fleet fixture's retained records and observations.
func checkConnectionListEvidence(t *testing.T, ctx context.Context, s *Store, bh, frp InspectSelection) {
	t.Helper()
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	changed := bh
	changed.Fence--
	groups := [][]CreationPairMember{
		{{Selection: bh}, {Selection: frp}},
		{{Selection: bh}, {Selection: changed}},
	}
	rows := make([]ConnectionSummary, len(groups))
	counted := &instanceGroupCountingTx{Tx: tx}
	if err = s.fillConnectionListEvidence(ctx, counted, at, rows, groups, nil); err != nil {
		t.Fatal(err)
	}
	first := rows[0].NativeEvidence
	if len(first) != 2 || first[0].Mode != "tcp" || first[0].Role != "client" || first[0].State != "local_not_ready" ||
		first[0].SourceFreshness == "" || first[0].ReceiptFreshness != "recent" ||
		first[1].Role != "server" || first[1].State != "local_ready" {
		t.Fatalf("incorrect exact native evidence: %+v", first)
	}
	drift := rows[1].NativeEvidence[1]
	if drift.Reason != "selection_changed" || drift.Mode != "" || drift.Role != "" || drift.SourceFreshness != "" {
		t.Fatalf("replaced member disclosed: %+v", drift)
	}
	queries := counted.queries
	many := make([][]CreationPairMember, 40)
	for i := range many {
		many[i] = groups[0]
	}
	counted.queries = 0
	if err = s.fillConnectionListEvidence(ctx, counted, at, make([]ConnectionSummary, len(many)), many, nil); err != nil || counted.queries != queries {
		t.Fatalf("batch query count: %d vs %d: %v", counted.queries, queries, err)
	}
	denied := make([]ConnectionSummary, 1)
	counted.queries = 0
	if err = s.fillConnectionListEvidence(ctx, counted, at, denied, groups[:1], func(InspectSelection) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if counted.queries != 0 || denied[0].NativeEvidence[0].State != "not_read" || denied[0].NativeEvidence[0].Mode != "" || denied[0].NativeEvidence[0].SourceFreshness != "" {
		t.Fatalf("denied evidence read: %+v, queries=%d", denied, counted.queries)
	}
	partial := make([]ConnectionSummary, 1)
	if err = s.fillConnectionListEvidence(ctx, counted, at, partial, groups[:1], func(sel InspectSelection) bool { return sel.Resource == bh.Resource }); err != nil {
		t.Fatal(err)
	}
	if partial[0].NativeEvidence[0].State != "local_not_ready" || partial[0].NativeEvidence[1].State != "not_read" ||
		partial[0].NativeEvidence[1].Role != "" || partial[0].NativeEvidence[1].ReceiptFreshness != "" {
		t.Fatalf("partial evidence grants: %+v", partial)
	}
}
