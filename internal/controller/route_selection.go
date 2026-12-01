package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
)

// RetainedRouteSelection keeps the candidate's historical assessment
// distinct from proof of ordering and source recency. Even a unique recent
// retained observation is not a lease on current FIB state or flow use.
type RetainedRouteSelection struct {
	Intent evidence.DirectedRouteIntent
	RetainedSelection
	Candidate                                           *SourceObservationAssessment
	CandidateAssessment                                 evidence.DirectionAssessment
	SelectedRecentRouteState, SelectedRecentRouteReason string
}

// ReadRouteSelection applies the existing managed runtime selection proof
// to the complete retained history of a directed route. An older matching
// revision must never replace a newer partial or mismatching observation.
// Receipt freshness is exposed independently of source recency.
func (s *Store) ReadRouteSelection(ctx context.Context, intent evidence.DirectedRouteIntent, sourceMaxAge, receiptMaxAge time.Duration) (RetainedRouteSelection, error) {
	if err := intent.Validate(); err != nil || intent.Node.Epoch != s.epoch || sourceMaxAge <= 0 || receiptMaxAge <= 0 {
		return RetainedRouteSelection{}, diagnostic.Known("route_selection.validate", "validation", errors.New("exact directed route intent, current epoch and positive age policies required"))
	}
	scope := retainedScope{intent.Node.Node, intent.Node.Epoch, intent.Resource.Key()}
	selection, candidate, err := readRetainedSelection[evidence.ManagedRouteEvidence](ctx, s, scope, sourceMaxAge, receiptMaxAge)
	if err != nil {
		return RetainedRouteSelection{}, err
	}
	out := RetainedRouteSelection{Intent: intent, RetainedSelection: selection, Candidate: candidate,
		CandidateAssessment:      evidence.DirectionAssessment{State: "unknown", Reason: "retained_candidate_unavailable"},
		SelectedRecentRouteState: "unknown", SelectedRecentRouteReason: "retained_selection_unqualified"}
	if candidate == nil {
		return out, ctx.Err()
	}
	sample, ok := candidate.Observation.(evidence.ManagedRouteEvidence)
	if !ok {
		return RetainedRouteSelection{}, diagnostic.Known("route_selection.type", "integrity", errors.New("unexpected retained route observation type"))
	}
	out.CandidateAssessment, err = intent.AssessRetainedRoute(&sample)
	if err != nil {
		return RetainedRouteSelection{}, err
	}
	if selection.State == "unique_retained" {
		switch {
		case selection.NodeRevoked:
			out.SelectedRecentRouteReason = "node_revoked"
		case !selection.NodeEnrolled:
			out.SelectedRecentRouteReason = "node_not_enrolled"
		case candidate.Source.State != "recent":
			out.SelectedRecentRouteReason = "source_freshness_unqualified"
		default:
			out.SelectedRecentRouteState = out.CandidateAssessment.State
			out.SelectedRecentRouteReason = out.CandidateAssessment.Reason
		}
	}
	return out, ctx.Err()
}
