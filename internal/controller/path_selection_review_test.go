package controller

import (
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPathSelectionReview(t *testing.T) {
	at := time.Now().UTC()
	base := rankFixture("base", "baseline", 100, 100, at)
	alt := rankFixture("alt", "alternate", 150, 90, at)
	same := rankFixture("same", "baseline", 200, 200, at)
	partial := rankFixture("partial", "partial", 200, 200, at)
	partial.View.Directions[1].State, partial.View.Directions[1].Receiver = "partial", nil
	dep := protocol.ProbeDependency{Node: "node-a", Epoch: "epoch", Resource: "stl:shared", Fence: 1, SpecSHA256: protocol.Digest([]byte("old"))}
	base.View.Intent.Directions[0].Sender.Dependencies = []protocol.ProbeDependency{dep}
	same.View.Intent.Directions[0].Sender.Dependencies = []protocol.ProbeDependency{dep}
	// The same native resource under a different revision is still a
	// shared declared dependency, not a proven independent standby.
	dep.Fence++
	dep.SpecSHA256 = protocol.Digest([]byte("new"))
	alt.View.Intent.Directions[0].Sender.Dependencies = []protocol.ProbeDependency{dep}
	reads := map[string]pathRankingRead{"base": base, "alt": alt, "same": same, "partial": partial}
	q := PathRankingQuery{ReferenceRunID: "base", ComparisonContext: "fixture", Review: &PathSelectionQuery{ActiveID: "current", PrimaryID: "standby"},
		Candidates: []PathRankingSelection{
			{"current", []string{"base"}}, {"standby", []string{"alt"}}, {"duplicate-attachment", []string{"same"}}, {"partial", []string{"partial"}}, {"missing", []string{"missing"}},
		}}
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	out := rankRetainedPaths(q, reads, at, "epoch", "writer").Review
	if out == nil || out.State != "compare_active_and_recheck_alternatives" || out.PrimaryReview != "primary_tradeoff_review" ||
		!reflect.DeepEqual(out.RecheckCandidates, []string{"standby"}) {
		t.Fatalf("unexpected selection: %+v", out)
	}
	v := out.Candidates[1]
	if v.ComparisonToActive != "tradeoff" || v.RelationToActive != "different_declared_attachments" ||
		v.PairEvidence != "qualified_retained_pair" || !reflect.DeepEqual(v.SharedNodes, []string{"node-a", "node-b"}) ||
		!reflect.DeepEqual(v.SharedDependencies, []PathReviewDependency{{"node-a", "stl:shared"}}) {
		t.Fatalf("shared dependencies or directional tradeoff lost: %+v", v)
	}
	if out.Candidates[2].NextCheck != "same_attachment_not_distinct_standby" ||
		out.Candidates[3].PairEvidence != "unqualified" || out.Candidates[4].RelationToActive != "unknown" {
		t.Fatalf("invalid standby qualification: %+v", out.Candidates)
	}
	// A failed active run does not prevent independent alternatives
	// from being ranked against a separate qualified reference. It is
	// not itself evidence of an outage or a reason to execute a switch.
	q.ReferenceRunID = "alt"
	q.Review.ActiveID, q.Review.PrimaryID = "partial", "standby"
	out = rankRetainedPaths(q, reads, at, "epoch", "writer").Review
	if out.State != "active_unqualified_alternatives_for_recheck" ||
		out.PrimaryReview != "requalify_primary_and_active" || out.Candidates[1].ComparisonToActive != "unknown" {
		t.Fatalf("unqualified active: %+v", out)
	}
	q.Review.PrimaryID = "not-selected"
	if q.Validate() == nil {
		t.Fatal("unselected primary accepted")
	}
}

func TestPathSelectionReviewDirectionalOnlyAndFailback(t *testing.T) {
	at := time.Now().UTC()
	base := rankFixture("base", "baseline", 100, 100, at)
	alt := rankFixture("alt", "alternate", 200, 200, at)
	q := PathRankingQuery{ReferenceRunID: "base", ComparisonContext: "fixture", Review: &PathSelectionQuery{"active", "primary"},
		Candidates: []PathRankingSelection{{"active", []string{"base"}}, {"primary", []string{"alt"}}}}
	reads := map[string]pathRankingRead{"base": base, "alt": alt}
	out := rankRetainedPaths(q, reads, at, "epoch", "writer").Review
	if out.PrimaryReview != "primary_recheck_candidate" || out.Candidates[1].ComparisonToActive != "dominates_active" {
		t.Fatal(out)
	}
	// A single direction must not qualify whole-pair failback.
	for id, r := range reads {
		r.View.Intent.Directions = r.View.Intent.Directions[:1]
		r.View.Directions = r.View.Directions[:1]
		r.View.Children = r.View.Children[:2]
		reads[id] = r
	}
	out = rankRetainedPaths(q, reads, at, "epoch", "writer").Review
	if len(out.RecheckCandidates) != 0 || out.Candidates[1].PairEvidence != "directional_only" ||
		out.PrimaryReview != "qualify_complete_pair" {
		t.Fatal(out)
	}
}
