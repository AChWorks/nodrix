package controller

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Ranking is an owner-selected, read-only comparison of retained runs.
// No discovery scan, workload admission, desired state or effect follows.
type PathRankingQuery struct {
	ReferenceRunID       string                  `json:"reference_run_id"`
	ComparisonContext    string                  `json:"comparison_context,omitempty"`
	Candidates           []PathRankingSelection  `json:"candidates"`
	Objectives           []PathRankingMetric     `json:"objectives,omitempty"`
	Constraints          []PathRankingConstraint `json:"constraints,omitempty"`
	ReceiptMaxAgeSeconds *float64                `json:"receipt_max_age_seconds,omitempty"`
	MinimumSamples       uint                    `json:"minimum_samples,omitempty"`
	Review               *PathSelectionQuery     `json:"selection_review,omitempty"`
}

type PathRankingSelection struct {
	ID     string   `json:"id"`
	RunIDs []string `json:"run_ids"`
}

type PathRankingMetric struct {
	Direction string `json:"direction"`
	Metric    string `json:"metric"`
}

type PathRankingConstraint struct {
	PathRankingMetric
	Minimum *float64 `json:"minimum,omitempty"`
	Maximum *float64 `json:"maximum,omitempty"`
}

type PathRankingObservation struct {
	Direction        string                        `json:"direction"`
	State            string                        `json:"state"`
	EvidenceState    string                        `json:"evidence_state"`
	EvidenceReason   string                        `json:"evidence_reason,omitempty"`
	Comparison       string                        `json:"comparison,omitempty"`
	Attachment       string                        `json:"attachment,omitempty"`
	AttachmentSHA256 string                        `json:"attachment_sha256,omitempty"`
	ReceiptCount     int                           `json:"receipt_count"`
	OldestReceiptAt  *time.Time                    `json:"oldest_receipt_at,omitempty"`
	NewestReceiptAt  *time.Time                    `json:"newest_receipt_at,omitempty"`
	Receiver         *evidence.ReceiverMeasurement `json:"receiver,omitempty"`
}

type PathRankingSample struct {
	RunID       string                   `json:"run_id"`
	State       string                   `json:"state"`
	Scope       string                   `json:"current_retained_scope"`
	ScopeSHA256 string                   `json:"scope_sha256,omitempty"`
	Intent      *protocol.PathRun        `json:"intent,omitempty"`
	CreatedAt   *time.Time               `json:"created_at,omitempty"`
	Directions  []PathRankingObservation `json:"directions"`
}

type PathRankingDirection struct {
	Direction        string             `json:"direction"`
	State            string             `json:"state"`
	QualifiedSamples int                `json:"qualified_samples"`
	Metrics          map[string]float64 `json:"metrics"`
	ParetoFront      *bool              `json:"pareto_front,omitempty"`
}

type PathRankingCandidate struct {
	ID          string                 `json:"id"`
	State       string                 `json:"state"`
	Samples     []PathRankingSample    `json:"samples"`
	Directions  []PathRankingDirection `json:"directions"`
	ParetoFront *bool                  `json:"pareto_front,omitempty"`
}

type PathRankingResult struct {
	AsOf                 time.Time               `json:"as_of"`
	Epoch                string                  `json:"epoch"`
	WriterGeneration     string                  `json:"writer_generation,omitempty"`
	ReferenceRunID       string                  `json:"reference_run_id"`
	BaselineCandidateID  string                  `json:"baseline_candidate_id"`
	ComparisonContext    string                  `json:"comparison_context,omitempty"`
	Objectives           []PathRankingMetric     `json:"objectives"`
	Constraints          []PathRankingConstraint `json:"constraints"`
	ReceiptMaxAgeSeconds *float64                `json:"receipt_max_age_seconds,omitempty"`
	MinimumSamples       uint                    `json:"minimum_samples,omitempty"`
	State                string                  `json:"state"`
	Candidates           []PathRankingCandidate  `json:"candidates"`
	Limitations          []string                `json:"limitations"`
	Review               *PathSelectionReview    `json:"selection_review,omitempty"`
}

func rankFinite(n float64) bool { return n >= 0 && !math.IsInf(n, 0) && !math.IsNaN(n) }

func (m PathRankingMetric) valid() bool {
	return slices.Contains([]string{"a_to_b", "b_to_a"}, m.Direction) &&
		slices.Contains([]string{"goodput_median_bps", "goodput_min_bps", "goodput_spread_bps", "udp_loss_median_percent", "udp_jitter_median_ms"}, m.Metric)
}

func (q PathRankingQuery) Validate() error {
	if !protocol.ValidID(q.ReferenceRunID) || len(q.Candidates) == 0 {
		return errors.New("select a reference run and candidate run groups")
	}
	ids, runs := map[string]bool{}, map[string]bool{}
	for _, c := range q.Candidates {
		if !protocol.ValidID(c.ID) || ids[c.ID] || len(c.RunIDs) == 0 {
			return errors.New("candidate IDs must be distinct and have selected runs")
		}
		ids[c.ID] = true
		for _, id := range c.RunIDs {
			if !protocol.ValidID(id) || runs[id] {
				return errors.New("a selected run must have one unique candidate membership")
			}
			runs[id] = true
		}
	}
	if q.Review != nil && (!ids[q.Review.ActiveID] || !ids[q.Review.PrimaryID]) {
		return errors.New("selection review requires an explicitly selected active and primary candidate")
	}
	if !runs[q.ReferenceRunID] {
		return errors.New("reference run must belong to a selected candidate")
	}
	seen := map[PathRankingMetric]bool{}
	for _, m := range q.Objectives {
		if !m.valid() || seen[m] {
			return errors.New("invalid or duplicate ranking objective")
		}
		seen[m] = true
	}
	for _, c := range q.Constraints {
		if !c.PathRankingMetric.valid() || c.Minimum == nil && c.Maximum == nil ||
			c.Minimum != nil && !rankFinite(*c.Minimum) || c.Maximum != nil && !rankFinite(*c.Maximum) ||
			c.Minimum != nil && c.Maximum != nil && *c.Minimum > *c.Maximum {
			return errors.New("invalid ranking metric constraint")
		}
	}
	if q.ReceiptMaxAgeSeconds != nil && !rankFinite(*q.ReceiptMaxAgeSeconds) {
		return errors.New("invalid receipt age selection")
	}
	return nil
}

func pathRankingScope(r protocol.PathRun) string {
	// The run ID and coordination-window budget are not path identity.
	// Preserve exact declared revisions, direction membership, endpoints,
	// selected dependency fences, workload and listener/entry identity.
	r.ID = ""
	r.WindowSeconds = 0
	r.Directions = slices.Clone(r.Directions)
	for i := range r.Directions {
		d := &r.Directions[i]
		for _, e := range []*protocol.PathEndpoint{&d.Sender, &d.Receiver} {
			e.Dependencies = slices.Clone(e.Dependencies)
			slices.SortFunc(e.Dependencies, func(a, b protocol.ProbeDependency) int { return strings.Compare(a.Key(), b.Key()) })
		}
	}
	slices.SortFunc(r.Directions, func(a, b protocol.PathDirection) int { return strings.Compare(a.Direction, b.Direction) })
	raw, _ := json.Marshal(r)
	return protocol.Digest(raw)
}

func rankingObservation(v PathRunView, d PathDirectionResult) PathRankingObservation {
	o := PathRankingObservation{Direction: d.Direction, State: d.State, EvidenceState: d.State, EvidenceReason: d.Reason, Receiver: d.Receiver, Attachment: "not_selected"}
	// Only compare the exact boundary attachment metadata; acquisition
	// wall timestamps are retained in the underlying run, not this key.
	type attachment struct {
		Role, Name string
		Index, MTU int
	}
	attachments := []attachment{}
	for _, c := range v.Children {
		t := c.Command.Path
		if t == nil || t.Direction.Direction != d.Direction {
			continue
		}
		if c.FinishedAt != nil {
			o.ReceiptCount++
			if o.OldestReceiptAt == nil || c.FinishedAt.Before(*o.OldestReceiptAt) {
				o.OldestReceiptAt = c.FinishedAt
			}
			if o.NewestReceiptAt == nil || c.FinishedAt.After(*o.NewestReceiptAt) {
				o.NewestReceiptAt = c.FinishedAt
			}
		}
		if t.Endpoint().Interface == "" {
			continue
		}
		state := "unknown"
		if c.Receipt != nil && c.Receipt.PathResult != nil {
			native := c.Receipt.PathResult.Native
			state = native.InterfaceState(t.Endpoint())
			if state == "observed_at_boundaries" {
				attachments = append(attachments, attachment{t.Role, native.Before.Name, native.Before.Index, native.Before.MTU})
			}
		}
		switch {
		case o.Attachment == "changed" || state == "changed":
			o.Attachment = "changed"
		case o.Attachment == "unknown" || state == "unknown":
			o.Attachment = "unknown"
		default:
			o.Attachment = state
		}
	}
	if o.Attachment == "observed_at_boundaries" {
		slices.SortFunc(attachments, func(a, b attachment) int { return strings.Compare(a.Role, b.Role) })
		raw, _ := json.Marshal(attachments)
		o.AttachmentSHA256 = protocol.Digest(raw)
	}
	return o
}

type pathRankingRead struct {
	View  PathRunView
	Scope string
}

// Verify current retained management identity in the same snapshot as
// the runs. These are control-plane records, not present native liveness.
func (s *Store) pathRankingRetainedScope(ctx context.Context, tx pgx.Tx, v PathRunView, nodes map[string]bool, deps map[protocol.ProbeDependency]bool) (string, error) {
	hasDeps := false
	for _, c := range v.Children {
		if c.Command.Epoch != s.epoch || c.Command.WriterGeneration != s.writerGeneration {
			return "historical_writer", nil
		}
		active, ok := nodes[c.Command.Node]
		if !ok {
			err := tx.QueryRow(ctx, `SELECT enrolled AND NOT revoked AND writer_generation=$2 AND EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2) FROM nodes WHERE id=$1`, c.Command.Node, s.writerGeneration).Scan(&active)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return "", err
			}
			nodes[c.Command.Node] = active
		}
		if !active {
			return "node_not_current", nil
		}
		for _, d := range c.Command.Path.Endpoint().Dependencies {
			hasDeps = true
			match, ok := deps[d]
			if !ok {
				current, err := s.resolvePathDependency(ctx, tx, d.Node, d.Resource)
				if err != nil && !errors.Is(err, ErrConflict) {
					return "", err
				}
				match = err == nil && current == d
				deps[d] = match
			}
			if !match {
				return "dependency_changed_or_unverified", nil
			}
		}
	}
	if !hasDeps {
		return "current_nodes_no_managed_dependencies_selected", nil
	}
	return "current_retained_dependencies_match", nil
}

func (s *Store) RankPaths(ctx context.Context, q PathRankingQuery) (PathRankingResult, error) {
	if err := q.Validate(); err != nil {
		return PathRankingResult{}, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return PathRankingResult{}, err
	}
	defer tx.Rollback(ctx)
	reads, err := s.readRankingRuns(ctx, tx, q.Candidates)
	if err != nil {
		return PathRankingResult{}, err
	}
	return rankRetainedPaths(q, reads, at, s.epoch, s.writerGeneration), nil
}

// All consumers share exact retained run/dependency verification and a
// single read snapshot. The comparison baseline remains consumer-specific.
func (s *Store) readRankingRuns(ctx context.Context, tx pgx.Tx, groups []PathRankingSelection) (map[string]pathRankingRead, error) {
	reads := map[string]pathRankingRead{}
	nodes := map[string]bool{}
	deps := map[protocol.ProbeDependency]bool{}
	for _, group := range groups {
		for _, id := range group.RunIDs {
			v, err := s.readPathRun(ctx, tx, id)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			scope, err := s.pathRankingRetainedScope(ctx, tx, v, nodes, deps)
			if err != nil {
				return nil, err
			}
			reads[id] = pathRankingRead{v, scope}
		}
	}
	return reads, nil
}

func rankDirectionNames(v PathRunView) []string {
	out := []string{}
	for _, d := range v.Intent.Directions {
		out = append(out, d.Direction)
	}
	slices.Sort(out)
	return out
}

func rankCurrentScope(scope string) bool {
	return scope == "current_retained_dependencies_match" || scope == "current_nodes_no_managed_dependencies_selected"
}

func rankObservationState(o PathRankingObservation, scope string, at time.Time, maxAge *float64) string {
	if o.State != "observed" || o.Receiver == nil {
		return "receiver_evidence_unqualified"
	}
	if !rankCurrentScope(scope) {
		return "historical_or_unverified_scope"
	}
	if o.Attachment == "unknown" || o.Attachment == "changed" {
		return "attachment_" + o.Attachment
	}
	if o.ReceiptCount != 2 || o.OldestReceiptAt == nil || o.NewestReceiptAt == nil || o.NewestReceiptAt.After(at) || o.OldestReceiptAt.After(*o.NewestReceiptAt) {
		return "receipt_time_unknown"
	}
	if maxAge != nil && at.Sub(*o.OldestReceiptAt).Seconds() > *maxAge {
		return "receipt_stale"
	}
	if !rankFinite(o.Receiver.GoodputBPS) || !evidence.ReceiverRankingParametersKnown(*o.Receiver) {
		return "unknown_parameters"
	}
	return "qualified"
}

func rankRetainedPaths(q PathRankingQuery, reads map[string]pathRankingRead, at time.Time, epoch, writer string) PathRankingResult {
	return rankRetainedPathSamples(q, reads, at, epoch, writer, false)
}

// Recovery independently checks positive retained samples within one exact
// selected scope; it does not assert matching external conditions between
// different paths. Keep the normal comparative ranking contract unchanged.
func rankRetainedPathSamples(q PathRankingQuery, reads map[string]pathRankingRead, at time.Time, epoch, writer string, withinRecoveryScope bool) PathRankingResult {
	out := PathRankingResult{AsOf: at, Epoch: epoch, WriterGeneration: writer, ReferenceRunID: q.ReferenceRunID, ComparisonContext: q.ComparisonContext, Objectives: slices.Clone(q.Objectives), Constraints: q.Constraints, ReceiptMaxAgeSeconds: q.ReceiptMaxAgeSeconds, MinimumSamples: q.MinimumSamples, State: "reference_unavailable", Candidates: []PathRankingCandidate{}, Limitations: []string{
		"comparison_context_is_operator_asserted_not_measured_external_conditions",
		"receipt_age_is_not_source_freshness_or_current_liveness",
		"retained_identity_and_boundary_attachment_do_not_prove_current_route_or_uninterrupted_traversal",
		"same_coordinated_run_does_not_prove_synchronized_payload_windows",
		"finite_selected_samples_do_not_prove_peak_capacity_or_independent_failure_domains",
		"ranking_is_advisory_and_does_not_activate_or_synthesize_a_pair",
	}}
	ref, hasRef := reads[q.ReferenceRunID]
	refDirs := rankDirectionNames(ref.View)
	refObs := map[string]PathRankingObservation{}
	// A repeated exact receiver report across run identities must not
	// increase sample count or give either candidate an advantage.
	reportCounts := map[string]int{}
	for _, r := range reads {
		for _, d := range r.View.Directions {
			if d.Receiver != nil && d.Receiver.ReportSHA256 != "" {
				reportCounts[d.Receiver.ReportSHA256]++
			}
		}
	}
	for _, d := range ref.View.Directions {
		o := rankingObservation(ref.View, d)
		o.State = rankObservationState(o, ref.Scope, at, q.ReceiptMaxAgeSeconds)
		if o.Receiver != nil && reportCounts[o.Receiver.ReportSHA256] > 1 {
			o.State = "duplicate_receiver_capture"
		}
		refObs[d.Direction] = o
	}
	if len(out.Objectives) == 0 {
		for _, d := range refDirs {
			out.Objectives = append(out.Objectives, PathRankingMetric{d, "goodput_median_bps"})
		}
	}
	for _, g := range q.Candidates {
		c := PathRankingCandidate{ID: g.ID, State: "not_ranked", Samples: []PathRankingSample{}, Directions: []PathRankingDirection{}}
		var scope string
		consistent := true
		values := map[string][]evidence.ReceiverMeasurement{}
		attachmentKeys := map[string]string{}
		attachmentChanged := map[string]bool{}
		for _, id := range g.RunIDs {
			if id == q.ReferenceRunID {
				out.BaselineCandidateID = g.ID
			}
			r, ok := reads[id]
			s := PathRankingSample{RunID: id, State: "not_found", Scope: "unknown", Directions: []PathRankingObservation{}}
			if ok {
				s.Intent = &r.View.Intent
				s.CreatedAt = &r.View.CreatedAt
				s.Scope = r.Scope
				s.ScopeSHA256 = pathRankingScope(r.View.Intent)
				if scope == "" {
					scope = s.ScopeSHA256
				} else if scope != s.ScopeSHA256 {
					consistent = false
				}
				s.State = "retained"
				if !slices.Equal(rankDirectionNames(r.View), refDirs) {
					s.State = "different_direction_membership"
				}
				for _, d := range r.View.Directions {
					o := rankingObservation(r.View, d)
					o.State = rankObservationState(o, r.Scope, at, q.ReceiptMaxAgeSeconds)
					ro, hasDirection := refObs[d.Direction]
					switch {
					case o.State != "qualified":
					case reportCounts[o.Receiver.ReportSHA256] > 1:
						o.State = "duplicate_receiver_capture"
					case !hasDirection || ro.State != "qualified":
						o.State = "reference_direction_unqualified"
					case s.State != "retained":
						o.State = "different_direction_membership"
					case !withinRecoveryScope && strings.TrimSpace(q.ComparisonContext) == "":
						o.State = "comparison_context_unasserted"
					default:
						if id == q.ReferenceRunID {
							o.Comparison = "reference_capture"
						} else {
							o.Comparison = evidence.ReceiverPathRankingComparison(*ro.Receiver, *o.Receiver)
						}
						if o.Comparison != "reference_capture" && o.Comparison != "matching_parameters" && o.Comparison != "matching_workload_distinct_path_endpoints" {
							o.State = o.Comparison
						}
					}
					if o.State == "qualified" {
						key, ok := attachmentKeys[d.Direction]
						if ok && key != o.AttachmentSHA256 {
							attachmentChanged[d.Direction] = true
						}
						attachmentKeys[d.Direction] = o.AttachmentSHA256
						values[d.Direction] = append(values[d.Direction], *o.Receiver)
					}
					s.Directions = append(s.Directions, o)
				}
			}
			c.Samples = append(c.Samples, s)
		}
		c.State = "qualified"
		if len(refDirs) == 0 {
			c.State = "reference_unavailable"
		}
		for _, dir := range refDirs {
			m := values[dir]
			d := PathRankingDirection{Direction: dir, State: "qualified", QualifiedSamples: len(m), Metrics: rankMetrics(m)}
			switch {
			case !consistent:
				d.State = "mixed_candidate_scope"
				d.Metrics = map[string]float64{}
			case attachmentChanged[dir]:
				d.State = "attachment_changed_between_samples"
				d.Metrics = map[string]float64{}
			case len(m) != len(g.RunIDs):
				d.State = "partial_or_incomparable"
			case uint(len(m)) < q.MinimumSamples:
				d.State = "insufficient_selected_samples"
			default:
				for _, constraint := range q.Constraints {
					if constraint.Direction != dir {
						continue
					}
					v, ok := d.Metrics[constraint.Metric]
					if !ok {
						d.State = "constraint_metric_unknown"
						break
					}
					if constraint.Minimum != nil && v < *constraint.Minimum || constraint.Maximum != nil && v > *constraint.Maximum {
						d.State = "constraint_not_met"
						break
					}
				}
				if d.State == "qualified" {
					for _, objective := range out.Objectives {
						if objective.Direction == dir {
							if _, ok := d.Metrics[objective.Metric]; !ok {
								d.State = "objective_metric_unknown"
								break
							}
						}
					}
				}
			}
			if d.State != "qualified" && c.State == "qualified" {
				c.State = d.State
			}
			c.Directions = append(c.Directions, d)
		}
		if !consistent {
			c.State = "mixed_candidate_scope"
		}
		for _, m := range out.Objectives {
			if !slices.Contains(refDirs, m.Direction) {
				c.State = "objective_direction_unavailable"
			}
		}
		for _, m := range q.Constraints {
			if !slices.Contains(refDirs, m.Direction) {
				c.State = "constraint_direction_unavailable"
			}
		}
		out.Candidates = append(out.Candidates, c)
	}
	// Direction frontiers are independent advisory results. Pair ranking
	// requires all selected directions to qualify in every same-run sample.
	for _, dir := range refDirs {
		objectives := []PathRankingMetric{}
		for _, m := range out.Objectives {
			if m.Direction == dir {
				objectives = append(objectives, m)
			}
		}
		if len(objectives) == 0 {
			continue
		}
		for i := range out.Candidates {
			d := rankCandidateDirection(&out.Candidates[i], dir)
			if d.State != "qualified" {
				continue
			}
			front := true
			for j := range out.Candidates {
				other := rankCandidateDirection(&out.Candidates[j], dir)
				if other.State == "qualified" && rankDominates(out.Candidates[j], out.Candidates[i], objectives) {
					front = false
					break
				}
			}
			d.ParetoFront = &front
		}
	}
	if hasRef {
		out.State = "no_qualified_candidates"
	}
	for i := range out.Candidates {
		c := &out.Candidates[i]
		if c.State != "qualified" || len(out.Objectives) == 0 {
			continue
		}
		front := true
		for j := range out.Candidates {
			if out.Candidates[j].State == "qualified" && rankDominates(out.Candidates[j], *c, out.Objectives) {
				front = false
				break
			}
		}
		c.ParetoFront = &front
		out.State = "advisory_frontier"
	}
	if q.Review != nil {
		review := reviewPathSelection(*q.Review, out)
		out.Review = &review
	}
	return out
}

func rankCandidateDirection(c *PathRankingCandidate, dir string) *PathRankingDirection {
	for i := range c.Directions {
		if c.Directions[i].Direction == dir {
			return &c.Directions[i]
		}
	}
	return nil
}

func rankDominates(a, b PathRankingCandidate, objectives []PathRankingMetric) bool {
	better := false
	for _, o := range objectives {
		x := rankCandidateDirection(&a, o.Direction).Metrics[o.Metric]
		y := rankCandidateDirection(&b, o.Direction).Metrics[o.Metric]
		if o.Metric == "goodput_median_bps" || o.Metric == "goodput_min_bps" {
			if x < y {
				return false
			}
			better = better || x > y
		} else {
			if x > y {
				return false
			}
			better = better || x < y
		}
	}
	return better
}

func rankMedian(v []float64) float64 {
	slices.Sort(v)
	n := len(v) / 2
	if len(v)%2 == 1 {
		return v[n]
	}
	return v[n-1]/2 + v[n]/2
}

func rankMetrics(m []evidence.ReceiverMeasurement) map[string]float64 {
	out := map[string]float64{}
	if len(m) == 0 {
		return out
	}
	goodput, loss, jitter := []float64{}, []float64{}, []float64{}
	for _, v := range m {
		goodput = append(goodput, v.GoodputBPS)
		if v.Workload.Protocol == "UDP" && v.Packets != nil && *v.Packets > 0 && v.LostPackets != nil && *v.LostPackets <= *v.Packets {
			loss = append(loss, float64(*v.LostPackets)/float64(*v.Packets)*100)
		}
		if v.Workload.Protocol == "UDP" && v.JitterMS != nil && rankFinite(*v.JitterMS) {
			jitter = append(jitter, *v.JitterMS)
		}
	}
	out["goodput_median_bps"] = rankMedian(goodput)
	out["goodput_min_bps"] = goodput[0]
	if len(goodput) > 1 {
		out["goodput_spread_bps"] = goodput[len(goodput)-1] - goodput[0]
	}
	if len(loss) == len(m) {
		out["udp_loss_median_percent"] = rankMedian(loss)
	}
	if len(jitter) == len(m) {
		out["udp_jitter_median_ms"] = rankMedian(jitter)
	}
	return out
}
