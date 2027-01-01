package controller

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A decision is a read-only assessment of operator-selected intent. It
// neither changes the active binding nor admits an effect. Future execution
// must requalify the exact plan and authority atomically before submission.
type RecoveryHealthBinding struct {
	Direction string
	Policy    ProbeHealthPolicy
}
type RecoveryPolicyCandidate struct {
	Path       RecoveryPathSelection
	ScheduleID string // optional existing schedule instead of explicit run IDs
	Health     []RecoveryHealthBinding
}
type RecoveryMaintenance struct{ From, Until time.Time }

type RecoveryPolicy struct {
	ID, Revision        string
	Service             protocol.ProbeObjectRef
	ActiveID, PrimaryID string
	Candidates          []RecoveryPolicyCandidate // declared order is the priority order
	MaxAge              time.Duration
	MinimumSamples      uint
	Constraints         []PathRankingConstraint
	Objectives          []PathRankingMetric // ordered priorities; empty = declared order
	Failback, Paused    bool
	Maintenance         []RecoveryMaintenance
}
type RecoveryHealthEvidence struct {
	Direction, PolicyID, Revision, DomainKey string
	Version                                  int64
	State, Reason                            string
	Proof                                    *ProbeHealthRun `json:",omitempty"`
}
type RecoveryCandidateDecision struct {
	ID, HealthState string
	Health          []RecoveryHealthEvidence
	Payload         RecoveryPathEvidence
}
type RecoveryDecision struct {
	ID, Revision, ActiveID, PrimaryID string
	AsOf                              time.Time
	Epoch, WriterGeneration           string
	State, Reason, SelectedID         string
	PolicySHA256                      string
	Service                           protocol.ProbeObjectRef
	Candidates                        []RecoveryCandidateDecision
}

func (p RecoveryPolicy) validate() error {
	if !protocol.ValidID(p.ID) || !incidentText(p.Revision) || !protocol.ValidID(p.Service.ID) || !incidentText(p.Service.Revision) {
		return errors.New("select policy and stable service identities with exact revisions")
	}
	q := RecoveryPathEvidenceQuery{MaxAge: p.MaxAge, MinimumSamples: p.MinimumSamples, Constraints: p.Constraints}
	ids, schedules, policies := map[string]bool{}, map[string]bool{}, map[string]bool{}
	paths := map[protocol.ProbeObjectRef]bool{}
	for _, c := range p.Candidates {
		q.Candidates = append(q.Candidates, c.Path)
		ids[c.Path.ID] = true
		ref := protocol.ProbeObjectRef{ID: c.Path.Expected.PlanID, Revision: strconv.FormatUint(c.Path.Expected.Revision, 10)}
		if paths[ref] {
			return errors.New("one declared path revision cannot identify distinct recovery candidates")
		}
		paths[ref] = true
		if c.ScheduleID != "" {
			if !protocol.ValidID(c.ScheduleID) || schedules[c.ScheduleID] || len(c.Path.RunIDs) != 0 {
				return errors.New("select one distinct schedule or explicit runs per candidate")
			}
			schedules[c.ScheduleID] = true
		}
		dirs := map[string]bool{}
		for _, h := range c.Health {
			if h.Policy.Validate() != nil || policies[h.Policy.ID] || recoveryDirection(c.Path.Expected, h.Direction) == nil {
				return errors.New("select distinct exact health policies for the candidate directions")
			}
			policies[h.Policy.ID] = true
			dirs[h.Direction] = true
		}
		for _, d := range c.Path.Expected.Directions {
			if !dirs[d.Direction] {
				return errors.New("select independent health evidence for each intended direction")
			}
		}
	}
	if err := q.validate(); err != nil {
		return err
	}
	if !ids[p.ActiveID] || !ids[p.PrimaryID] {
		return errors.New("select declared active and primary candidates")
	}
	for _, w := range p.Maintenance {
		if w.From.IsZero() || !w.Until.After(w.From) {
			return errors.New("valid selected maintenance interval required")
		}
	}
	seen := map[PathRankingMetric]bool{}
	for _, o := range p.Objectives {
		if !o.valid() || seen[o] {
			return errors.New("invalid or duplicate recovery objective")
		}
		seen[o] = true
	}
	return nil
}
func recoveryDirection(r protocol.PathRun, dir string) *protocol.PathDirection {
	for i := range r.Directions {
		if r.Directions[i].Direction == dir {
			return &r.Directions[i]
		}
	}
	return nil
}
func recoveryProbeScope(p RecoveryPolicy, c RecoveryPolicyCandidate, h RecoveryHealthBinding) ProbeHealthSetQuery {
	d := recoveryDirection(c.Path.Expected, h.Direction)
	deps := slices.Clone(d.Sender.Dependencies)
	for _, dep := range d.Receiver.Dependencies {
		if !slices.Contains(deps, dep) {
			deps = append(deps, dep)
		}
	}
	path := protocol.ProbeObjectRef{ID: c.Path.Expected.PlanID, Revision: strconv.FormatUint(c.Path.Expected.Revision, 10)}
	return ProbeHealthSetQuery{Selections: []ProbeHealthSelection{h.Policy.Rule.Selection}, Service: &p.Service, Path: &path, Dependencies: deps, Policy: &h.Policy.Rule.Freshness}
}
func recoveryProbeEndpointMatches(d *protocol.PathDirection, sel ProbeHealthSelection, c *protocol.ProbeConfiguration) bool {
	if d == nil || c == nil || c.Effective == nil || d.Service != nil || sel.Node != d.Sender.Node {
		return false
	}
	spec := c.Effective.Spec
	source, se := protocol.ParseProbeAddress(spec.BindAddress)
	wantSource, we := protocol.ParseProbeAddress(d.Sender.Address)
	dest, de := protocol.ParseProbeAddress(spec.Address)
	wantDest, wd := protocol.ParseProbeAddress(d.Receiver.Address)
	return se == nil && we == nil && de == nil && wd == nil && source == wantSource && dest == wantDest && spec.Interface == d.Sender.Interface
}

// Read only the latest selected number of admitted runs, including pending
// and failed attempts; never skip an inconvenient recent attempt to reuse an
// older success. Existing schedule ownership and job records are canonical.
func (s *Store) recoveryScheduleRuns(ctx context.Context, tx pgx.Tx, c RecoveryPolicyCandidate, at time.Time, age time.Duration, count uint) ([]string, error) {
	if c.ScheduleID == "" {
		return slices.Clone(c.Path.RunIDs), nil
	}
	rows, err := tx.Query(ctx, `SELECT command->'path_workload'->>'run_id' FROM jobs
 WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->>'actor'=$1
 AND coalesce(command->>'writer_generation','')=$2 AND created_at >= $3
 GROUP BY command->'path_workload'->>'run_id' ORDER BY max(seq) DESC LIMIT $4`, "path-schedule:"+c.ScheduleID, s.writerGeneration, at.Add(-age), count)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Reuse the existing configured-probe reader, grouping exact selections
// by their operator-selected freshness policy within the same snapshot.
func (s *Store) recoveryHealthMembers(ctx context.Context, tx pgx.Tx, at time.Time, p RecoveryPolicy) (map[string]ProbeHealthMember, error) {
	type input struct {
		c RecoveryPolicyCandidate
		h RecoveryHealthBinding
	}
	groups := map[DiscoveryPolicy][]input{}
	for _, c := range p.Candidates {
		for _, h := range c.Health {
			f := h.Policy.Rule.Freshness
			groups[f] = append(groups[f], input{c, h})
		}
	}
	out := map[string]ProbeHealthMember{}
	for freshness, group := range groups {
		keys := []configuredProbeKey{}
		positions := map[configuredProbeKey]int{}
		scopes := map[configuredProbeKey][]input{}
		for _, v := range group {
			sel := v.h.Policy.Rule.Selection
			k := configuredProbeKey{sel.Node, sel.ID}
			if _, ok := positions[k]; !ok {
				positions[k] = len(keys)
				keys = append(keys, k)
			}
			scopes[k] = append(scopes[k], v)
		}
		health, err := s.readConfiguredProbeHealth(ctx, tx, at, keys, freshness, func(i int, c *protocol.ProbeConfiguration, _ *probeBinding) bool {
			for _, v := range scopes[keys[i]] {
				sel := v.h.Policy.Rule.Selection
				q := recoveryProbeScope(p, v.c, v.h)
				state, _ := q.matchConfiguration(sel, c)
				if state == "declared_exact" && recoveryProbeEndpointMatches(recoveryDirection(v.c.Path.Expected, v.h.Direction), sel, c) {
					return true
				}
			}
			return false
		})
		if err != nil {
			return nil, err
		}
		for _, v := range group {
			sel := v.h.Policy.Rule.Selection
			q := recoveryProbeScope(p, v.c, v.h)
			h := health[positions[configuredProbeKey{sel.Node, sel.ID}]]
			m := assessProbeHealthMember(q, sel, h)
			if path := v.h.Policy.Rule.Connection; path != nil && m.State != "unknown" {
				current, err := s.incidentConnection(ctx, tx, *path)
				if err != nil {
					return nil, err
				}
				current.qualify(&m)
			}
			if !recoveryProbeEndpointMatches(recoveryDirection(v.c.Path.Expected, v.h.Direction), sel, h.Configuration) {
				m.State = "unknown"
				m.Reason = "directed_endpoint_scope_unqualified"
				m.Health.position = nil
			}
			out[v.h.Policy.ID] = m
		}
	}
	return out, nil
}

func recoveryHealthProof(rule ProbeHealthRule, cp IncidentCheckpoint, m ProbeHealthMember, writer, clock string) (string, string, *ProbeHealthRun) {
	if m.State == "unknown" || !validProbeHealthCheckpoint(cp, rule, false) {
		return "unknown", "current_health_unqualified", nil
	}
	v := cp.Probe
	e := probeHealthMemberEndpoint(m, writer, clock)
	if e == nil || !e.valid() || v.CurrentRun == nil || v.Last == nil || v.ClockDomain != clock || v.WriterGeneration != writer || !sameProbeHealthEndpoint(*v.Last, *e) {
		return "unknown", "current_sample_not_confirmed", nil
	}
	r := v.CurrentRun
	switch r.Condition {
	case "response":
		if r.confirms(rule.RecoverySamples, rule.RecoveryFor) {
			return "response_confirmed", "distinct_responses_confirmed", r
		}
	case "issue":
		if r.confirms(rule.OpenSamples, rule.OpenFor) {
			return "issue_confirmed", "distinct_issues_confirmed", r
		}
	}
	return "unknown", "confirmation_pending", r
}
func (s *Store) readRecoveryHealthProof(ctx context.Context, tx pgx.Tx, h RecoveryHealthBinding, m ProbeHealthMember) (RecoveryHealthEvidence, error) {
	p := h.Policy
	out := RecoveryHealthEvidence{Direction: h.Direction, PolicyID: p.ID, Revision: p.Revision, State: "unknown", Reason: "policy_not_evaluated"}
	// The same immutable definition and native domain used by the incident writer.
	domain := incidentDomain{Mode: probeHealthEvidenceMode}
	raw, _ := json.Marshal(domain)
	out.DomainKey = protocol.Digest(raw)
	v, err := scanIncidentDomain(tx.QueryRow(ctx, "SELECT "+incidentDomainFields+incidentDomainJoin+" WHERE d.policy_id=$1 AND d.revision=$2 AND d.domain_key=$3", p.ID, p.Revision, out.DomainKey))
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if v.Definition.ProbeHealth == nil || !reflect.DeepEqual(*v.Definition.ProbeHealth, p.Rule) || v.Definition.Epoch != s.epoch {
		out.Reason = "policy_revision_scope_changed"
		return out, nil
	}
	out.Version = v.Version
	out.State, out.Reason, out.Proof = recoveryHealthProof(p.Rule, v.Checkpoint, m, s.writerGeneration, s.probeHealthClockDomain())
	return out, nil
}

func aggregateRecoveryHealth(health []RecoveryHealthEvidence) string {
	// One confirmed directed issue does not become a whole-node outage.
	// A direction is actionable only when all its selected sources agree.
	groups := map[string][]RecoveryHealthEvidence{}
	for _, h := range health {
		groups[h.Direction] = append(groups[h.Direction], h)
	}
	ready := len(groups) > 0
	issue := false
	for _, g := range groups {
		allGood, allIssue := true, true
		for _, h := range g {
			allGood = allGood && h.State == "response_confirmed"
			allIssue = allIssue && h.State == "issue_confirmed"
		}
		ready = ready && allGood
		issue = issue || allIssue
	}
	if issue {
		return "directed_issue_confirmed"
	}
	if ready {
		return "responses_confirmed"
	}
	return "unknown_or_mixed"
}

// A candidate-local payload proof is NOT proof of cross-node or service
// equivalence. Only comparable directed workload evidence may be optimized.
func recoveryComparable(a, b RecoveryPathEvidence) bool {
	if a.Evidence == nil || b.Evidence == nil || len(a.Evidence.Directions) != len(b.Evidence.Directions) {
		return false
	}
	for _, d := range a.Evidence.Directions {
		x, y := recoveryReceiver(a, d.Direction), recoveryReceiver(b, d.Direction)
		if x == nil || y == nil {
			return false
		}
		state := evidence.ReceiverPathRankingComparison(*x, *y)
		if state != "matching_parameters" && state != "matching_workload_distinct_path_endpoints" {
			return false
		}
	}
	return true
}
func recoveryReceiver(v RecoveryPathEvidence, dir string) *evidence.ReceiverMeasurement {
	for _, s := range v.Evidence.Samples {
		for _, d := range s.Directions {
			if d.Direction == dir && d.State == "qualified" {
				return d.Receiver
			}
		}
	}
	return nil
}
func recoveryObjectivesKnown(a RecoveryPathEvidence, objectives []PathRankingMetric) bool {
	if a.Evidence == nil {
		return false
	}
	for _, o := range objectives {
		d := rankCandidateDirection(a.Evidence, o.Direction)
		if d == nil {
			return false
		}
		if _, ok := d.Metrics[o.Metric]; !ok {
			return false
		}
	}
	return true
}
func recoveryObjectiveBetter(a, b RecoveryPathEvidence, objectives []PathRankingMetric) (bool, bool) {
	if !recoveryComparable(a, b) {
		return false, false
	}
	for _, o := range objectives {
		x, y := rankCandidateDirection(a.Evidence, o.Direction), rankCandidateDirection(b.Evidence, o.Direction)
		if x == nil || y == nil {
			return false, false
		}
		av, aok := x.Metrics[o.Metric]
		bv, bok := y.Metrics[o.Metric]
		if !aok || !bok {
			return false, false
		}
		if av == bv {
			continue
		}
		if o.Metric == "goodput_median_bps" || o.Metric == "goodput_min_bps" {
			return av > bv, true
		}
		return av < bv, true
	}
	return false, true
}
func chooseRecoveryCandidate(p RecoveryPolicy, out *RecoveryDecision) {
	if p.Paused {
		out.State, out.Reason = "paused", "policy_paused"
		return
	}
	for _, w := range p.Maintenance {
		if !out.AsOf.Before(w.From) && out.AsOf.Before(w.Until) {
			out.State, out.Reason = "paused", "maintenance_active"
			return
		}
	}
	var active, primary *RecoveryCandidateDecision
	for i := range out.Candidates {
		c := &out.Candidates[i]
		if c.ID == p.ActiveID {
			active = c
		}
		if c.ID == p.PrimaryID {
			primary = c
		}
	}
	ready := func(c *RecoveryCandidateDecision) bool {
		return c != nil && c.HealthState == "responses_confirmed" && c.Payload.State == "payload_qualified"
	}
	if active == nil || primary == nil {
		out.State, out.Reason = "unqualified", "candidate_identity_missing"
		return
	}
	if active.HealthState == "directed_issue_confirmed" {
		var best *RecoveryCandidateDecision
		for i := range out.Candidates {
			c := &out.Candidates[i]
			if c.ID == p.ActiveID || !ready(c) {
				continue
			}
			if len(p.Objectives) > 0 && !recoveryObjectivesKnown(c.Payload, p.Objectives) {
				out.State, out.Reason = "review_required", "objective_metric_unavailable"
				return
			}
			if best == nil {
				best = c
				continue
			}
			if len(p.Objectives) > 0 {
				better, comparable := recoveryObjectiveBetter(c.Payload, best.Payload, p.Objectives)
				if !comparable {
					out.State, out.Reason = "review_required", "objectives_not_comparable"
					return
				}
				if better {
					best = c
				}
			}
		}
		if best == nil {
			out.State, out.Reason = "no_qualified_alternative", "no_independently_confirmed_payload_candidate"
			return
		}
		out.State, out.Reason, out.SelectedID = "candidate_selected_for_review", "confirmed_active_direction_issue", best.ID
		return
	}
	if active.HealthState != "responses_confirmed" {
		out.State, out.Reason = "unqualified", "active_health_unknown_or_mixed"
		return
	}
	if p.Failback && p.ActiveID != p.PrimaryID && ready(primary) {
		out.State, out.Reason, out.SelectedID = "candidate_selected_for_review", "independently_confirmed_primary", primary.ID
		return
	}
	out.State, out.Reason = "retain_active", "no_qualified_recovery_trigger"
}

func (s *Store) EvaluateRecoveryPolicy(ctx context.Context, p RecoveryPolicy) (RecoveryDecision, error) {
	if err := p.validate(); err != nil {
		return RecoveryDecision{}, err
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return RecoveryDecision{}, err
	}
	defer tx.Rollback(ctx)
	return s.evaluateRecoveryPolicyTx(ctx, tx, at, p)
}
func (s *Store) evaluateRecoveryPolicyTx(ctx context.Context, tx pgx.Tx, at time.Time, p RecoveryPolicy) (RecoveryDecision, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return RecoveryDecision{}, err
	}
	out := RecoveryDecision{PolicySHA256: protocol.Digest(raw), Service: p.Service, ID: p.ID, Revision: p.Revision, ActiveID: p.ActiveID, PrimaryID: p.PrimaryID, AsOf: at, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
	q := RecoveryPathEvidenceQuery{MaxAge: p.MaxAge, MinimumSamples: p.MinimumSamples, Constraints: p.Constraints}
	groups := []PathRankingSelection{}
	for _, c := range p.Candidates {
		sel := c.Path
		sel.RunIDs, err = s.recoveryScheduleRuns(ctx, tx, c, at, p.MaxAge, p.MinimumSamples)
		if err != nil {
			return out, err
		}
		q.Candidates = append(q.Candidates, sel)
		groups = append(groups, PathRankingSelection{ID: sel.ID, RunIDs: sel.RunIDs})
	}
	if err = q.validate(); err != nil {
		return out, err
	}
	reads, err := s.readRankingRuns(ctx, tx, groups)
	if err != nil {
		return out, err
	}
	payload := assessRecoveryPaths(q, reads, at, s.epoch, s.writerGeneration)
	members, err := s.recoveryHealthMembers(ctx, tx, at, p)
	if err != nil {
		return out, err
	}
	for i, c := range p.Candidates {
		v := RecoveryCandidateDecision{ID: c.Path.ID, Payload: payload.Candidates[i]}
		for _, h := range c.Health {
			proof, e := s.readRecoveryHealthProof(ctx, tx, h, members[h.Policy.ID])
			if e != nil {
				return out, e
			}
			v.Health = append(v.Health, proof)
		}
		v.HealthState = aggregateRecoveryHealth(v.Health)
		out.Candidates = append(out.Candidates, v)
	}
	chooseRecoveryCandidate(p, &out)
	return out, nil
}
