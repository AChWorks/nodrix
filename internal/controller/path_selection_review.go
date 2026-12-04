package controller

import (
	"reflect"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Selection review is operator-declared intent, not a routing policy or
// observed activation. It consumes the same retained ranking snapshot.
// Never choose a different baseline silently when the primary is impaired.
type PathSelectionQuery struct {
	ActiveID  string `json:"active_id"`
	PrimaryID string `json:"primary_id"`
}

type PathReviewDependency struct {
	Node     string `json:"node"`
	Resource string `json:"resource"`
}
type PathReviewDirection struct {
	Direction string `json:"direction"`
	Relation  string `json:"declared_attachment_relation"`
}
type PathCandidateReview struct {
	ID                 string                 `json:"id"`
	Role               string                 `json:"role"`
	RankingState       string                 `json:"ranking_state"`
	RelationToActive   string                 `json:"relation_to_active"`
	ComparisonToActive string                 `json:"comparison_to_active"`
	PairEvidence       string                 `json:"pair_evidence"`
	SharedNodes        []string               `json:"shared_declared_nodes"`
	SharedDependencies []PathReviewDependency `json:"shared_declared_dependencies"`
	Directions         []PathReviewDirection  `json:"directions"`
	NextCheck          string                 `json:"next_check"`
}
type PathSelectionReview struct {
	PathSelectionQuery
	State             string                `json:"state"`
	PrimaryReview     string                `json:"primary_review"`
	Candidates        []PathCandidateReview `json:"candidates"`
	RecheckCandidates []string              `json:"recheck_candidates"`
	Limitations       []string              `json:"limitations"`
}

// All selected repeats must actually have the same retained intent. Use
// this even for an unqualified sample: failed evidence cannot imply the
// candidate was not configured or that a different attachment is safe.
func reviewIntent(c PathRankingCandidate) *protocol.PathRun {
	var first *protocol.PathRun
	var scope string
	for _, s := range c.Samples {
		if s.Intent == nil || s.ScopeSHA256 == "" {
			return nil
		}
		if first == nil {
			first, scope = s.Intent, s.ScopeSHA256
		} else if scope != s.ScopeSHA256 {
			return nil
		}
	}
	return first
}

type reviewEndpoint struct {
	Node, Address, Interface string
	Dependencies             []PathReviewDependency
}

func reviewDeps(e protocol.PathEndpoint) []PathReviewDependency {
	out := make([]PathReviewDependency, 0, len(e.Dependencies))
	for _, d := range e.Dependencies {
		// A new fence/spec of the same native resource is not an
		// independent failure domain. Keep overlap across revisions.
		out = append(out, PathReviewDependency{d.Node, d.Resource})
	}
	slices.SortFunc(out, compareReviewDep)
	return slices.Compact(out)
}
func compareReviewDep(a, b PathReviewDependency) int {
	if n := strings.Compare(a.Node, b.Node); n != 0 {
		return n
	}
	return strings.Compare(a.Resource, b.Resource)
}

func reviewAttachment(e protocol.PathEndpoint) reviewEndpoint {
	address := e.Address
	if a, err := protocol.ParseProbeAddress(address); err == nil {
		address = a.String()
	}
	return reviewEndpoint{e.Node, address, e.Interface, reviewDeps(e)}
}

func reviewTopology(r *protocol.PathRun) (map[string]bool, map[PathReviewDependency]bool) {
	nodes, deps := map[string]bool{}, map[PathReviewDependency]bool{}
	if r != nil {
		for _, d := range r.Directions {
			for _, ep := range []protocol.PathEndpoint{d.Sender, d.Receiver} {
				nodes[ep.Node] = true
				for _, key := range reviewDeps(ep) {
					deps[key] = true
				}
			}
		}
	}
	return nodes, deps
}
func reviewDirection(r *protocol.PathRun, name string) *protocol.PathDirection {
	if r != nil {
		for i := range r.Directions {
			if r.Directions[i].Direction == name {
				return &r.Directions[i]
			}
		}
	}
	return nil
}

func reviewPathRelations(out *PathCandidateReview, active, candidate *protocol.PathRun) {
	out.RelationToActive = "unknown"
	if active == nil || candidate == nil {
		return
	}
	aNodes, aDeps := reviewTopology(active)
	bNodes, bDeps := reviewTopology(candidate)
	for n := range bNodes {
		if aNodes[n] {
			out.SharedNodes = append(out.SharedNodes, n)
		}
	}
	for d := range bDeps {
		if aDeps[d] {
			out.SharedDependencies = append(out.SharedDependencies, d)
		}
	}
	slices.Sort(out.SharedNodes)
	slices.SortFunc(out.SharedDependencies, compareReviewDep)
	names := map[string]bool{}
	for _, r := range []*protocol.PathRun{active, candidate} {
		for _, d := range r.Directions {
			names[d.Direction] = true
		}
	}
	unknown, same, different := false, false, false
	for name := range names {
		a, b := reviewDirection(active, name), reviewDirection(candidate, name)
		relation := "unknown"
		switch {
		case a == nil || b == nil:
			unknown = true
		case reflect.DeepEqual(reviewAttachment(a.Sender), reviewAttachment(b.Sender)) &&
			reflect.DeepEqual(reviewAttachment(a.Receiver), reviewAttachment(b.Receiver)) &&
			reflect.DeepEqual(a.Service, b.Service):
			same, relation = true, "same_declared_attachment"
		default:
			different, relation = true, "different_declared_attachment"
		}
		out.Directions = append(out.Directions, PathReviewDirection{name, relation})
	}
	slices.SortFunc(out.Directions, func(a, b PathReviewDirection) int { return strings.Compare(a.Direction, b.Direction) })
	if !unknown {
		switch {
		case same && different:
			out.RelationToActive = "partly_shared_declared_attachment"
		case same:
			out.RelationToActive = "same_declared_attachment"
		case different:
			out.RelationToActive = "different_declared_attachments"
		}
	}
}

func reviewComparison(a, b PathRankingCandidate, objectives []PathRankingMetric) string {
	if a.State != "qualified" || b.State != "qualified" || len(objectives) == 0 {
		return "unknown"
	}
	if rankDominates(a, b, objectives) {
		return "dominates_active"
	}
	if rankDominates(b, a, objectives) {
		return "dominated_by_active"
	}
	for _, o := range objectives {
		if rankCandidateDirection(&a, o.Direction).Metrics[o.Metric] != rankCandidateDirection(&b, o.Direction).Metrics[o.Metric] {
			return "tradeoff"
		}
	}
	return "equal_selected_objectives"
}

func reviewPairEvidence(c PathRankingCandidate) string {
	if c.State != "qualified" {
		return "unqualified"
	}
	if len(c.Directions) != 2 || rankCandidateDirection(&c, "a_to_b") == nil || rankCandidateDirection(&c, "b_to_a") == nil {
		return "directional_only"
	}
	return "qualified_retained_pair"
}

func reviewPathSelection(q PathSelectionQuery, ranking PathRankingResult) PathSelectionReview {
	out := PathSelectionReview{PathSelectionQuery: q, State: "active_evidence_unqualified", PrimaryReview: "primary_evidence_unqualified",
		Candidates: []PathCandidateReview{}, RecheckCandidates: []string{}, Limitations: []string{
			"active_and_primary_roles_are_operator_declared_not_observed_route_state",
			"declared_attachment_and_dependency_overlap_do_not_prove_independent_failure_domains",
			"retained_samples_do_not_establish_current_health_or_authorize_switching",
			"recheck_active_primary_and_alternatives_independently_before_any_effect",
			"no_automatic_selection_failover_failback_or_route_change",
		}}
	var active PathRankingCandidate
	for _, c := range ranking.Candidates {
		if c.ID == q.ActiveID {
			active = c
			break
		}
	}
	intent := reviewIntent(active)
	for _, c := range ranking.Candidates {
		v := PathCandidateReview{ID: c.ID, Role: "alternative", RankingState: c.State, PairEvidence: reviewPairEvidence(c),
			SharedNodes: []string{}, SharedDependencies: []PathReviewDependency{}, Directions: []PathReviewDirection{}}
		reviewPathRelations(&v, intent, reviewIntent(c))
		v.ComparisonToActive = reviewComparison(c, active, ranking.Objectives)
		if c.ID == q.PrimaryID {
			v.Role = "primary"
		}
		switch {
		case c.ID == q.ActiveID:
			if c.ID == q.PrimaryID {
				v.Role = "active_primary"
			} else {
				v.Role = "active"
			}
			v.NextCheck = "verify_active_path_independently"
		case v.PairEvidence != "qualified_retained_pair":
			v.NextCheck = "qualify_complete_pair"
		case v.RelationToActive == "unknown":
			v.NextCheck = "resolve_declared_attachment"
		case v.RelationToActive == "same_declared_attachment":
			v.NextCheck = "same_attachment_not_distinct_standby"
		default:
			// Even a slower qualified alternative can be useful during
			// a failure. Ranking does not impose a failover threshold.
			v.NextCheck = "independently_requalify_alternative_and_shared_dependencies"
			out.RecheckCandidates = append(out.RecheckCandidates, c.ID)
		}
		if c.ID == q.PrimaryID {
			switch {
			case c.ID == q.ActiveID:
				out.PrimaryReview = "primary_is_declared_active"
			case v.NextCheck != "independently_requalify_alternative_and_shared_dependencies":
				out.PrimaryReview = v.NextCheck
			case v.ComparisonToActive == "dominates_active" || v.ComparisonToActive == "equal_selected_objectives":
				out.PrimaryReview = "primary_recheck_candidate"
			case v.ComparisonToActive == "unknown":
				out.PrimaryReview = "requalify_primary_and_active"
			case v.ComparisonToActive == "tradeoff":
				out.PrimaryReview = "primary_tradeoff_review"
			default:
				out.PrimaryReview = "primary_dominated_by_active"
			}
		}
		out.Candidates = append(out.Candidates, v)
	}
	switch {
	case reviewPairEvidence(active) != "qualified_retained_pair":
		if len(out.RecheckCandidates) != 0 {
			out.State = "active_unqualified_alternatives_for_recheck"
		}
	case len(out.RecheckCandidates) == 0:
		out.State = "active_pair_observed_no_distinct_qualified_alternative"
	default:
		out.State = "compare_active_and_recheck_alternatives"
	}
	return out
}
