package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

const probeHealthEvidenceMode = "sampled_probe_health"

// This policy confirms distinct evaluated observations of one exact
// configuration, not all attempts, uninterrupted reachability or a
// service outage. Freshness and confirmation are operator choices,
// not admission limits on independent probe collection.
type ProbeHealthRule struct {
	Connection *PathIncidentScope   `json:"connection,omitempty"`
	Selection  ProbeHealthSelection `json:"selection"`
	Freshness  DiscoveryPolicy      `json:"freshness"`
	// An unconfirmed response is separately selectable. Acquisition
	// errors, unknown evidence and a missing observer are never issues.
	IncludeUnconfirmed bool          `json:"include_unconfirmed"`
	OpenSamples        int64         `json:"open_samples"`
	RecoverySamples    int64         `json:"recovery_samples"`
	OpenFor            time.Duration `json:"open_for_ns"`
	RecoveryFor        time.Duration `json:"recovery_for_ns"`
	MaxGap             time.Duration `json:"max_gap_ns"`
	Severity           string        `json:"severity"`
}

func (r ProbeHealthRule) Validate() error {
	_, err := (ProbeHealthSetQuery{Selections: []ProbeHealthSelection{r.Selection}}).validate(r.Freshness)
	if r.Connection != nil && !r.Connection.valid() {
		return diagnostic.Known("probe_policy.connection", "validation", errors.New("connection kind, ID and positive revision required"))
	}
	if err != nil || r.OpenSamples <= 0 || r.RecoverySamples <= 0 || r.OpenFor < 0 || r.RecoveryFor < 0 || r.MaxGap <= 0 || !incidentText(r.Severity) {
		return diagnostic.Known("probe_policy.rule", "validation", errors.New("exact configured selection, positive freshness/count/gap, nonnegative confirmation durations and severity required"))
	}
	return nil
}

type ProbeHealthPolicy struct {
	ID       string          `json:"id"`
	Revision string          `json:"revision"`
	Rule     ProbeHealthRule `json:"rule"`
}

func (p ProbeHealthPolicy) Validate() error {
	if !incidentText(p.ID) || !incidentText(p.Revision) {
		return diagnostic.Known("probe_policy.identity", "validation", errors.New("policy identity and immutable revision required"))
	}
	return p.Rule.Validate()
}

// These compact endpoints commit to exact existing publications. The
// elapsed bounds are verified within one Controller clock domain; wall
// time or receipt order alone never proves newer acquisition.
type ProbeHealthEndpoint struct {
	Reference                     CounterObservationRef
	Order                         protocol.RuntimeOrder
	ClockDomain, WriterGeneration string
	BeforeNS, AfterNS             int64
	State                         string
}

func (e ProbeHealthEndpoint) same(other ProbeHealthEndpoint) bool {
	return evidence.SamePublication(e.Reference, other.Reference)
}
func sameProbeHealthEndpoint(a, b ProbeHealthEndpoint) bool {
	return a.same(b) && a.Order == b.Order && a.ClockDomain == b.ClockDomain && a.WriterGeneration == b.WriterGeneration && a.BeforeNS == b.BeforeNS && a.AfterNS == b.AfterNS && a.State == b.State
}

func (e ProbeHealthEndpoint) valid() bool {
	return protocol.ValidID(e.Reference.Stream) && e.Reference.Sequence > 0 && protocol.ValidDigest(e.Reference.PayloadSHA256) && !e.Reference.ReceivedAt.IsZero() && protocol.ValidDigest(e.ClockDomain) && protocol.ValidWriterGeneration(e.WriterGeneration) && e.BeforeNS >= 0 && e.AfterNS >= e.BeforeNS && (e.State == "response_observed" || e.State == "response_issue_observed" || e.State == "response_unconfirmed")
}
func (e ProbeHealthEndpoint) relation(previous ProbeHealthEndpoint) string {
	if e.same(previous) {
		return "same"
	}
	if e.Reference.Stream == previous.Reference.Stream && e.Reference.Sequence == previous.Reference.Sequence {
		return "unqualified"
	}
	if e.Order.Valid() && previous.Order.Valid() && e.Order.Series == previous.Order.Series {
		if e.Order.Sequence > previous.Order.Sequence {
			// Proven reversal contradicts claimed serial order.
			if e.ClockDomain == previous.ClockDomain && e.AfterNS < previous.BeforeNS {
				return "unqualified"
			}
			return "newer"
		}
		return "unqualified"
	}
	if e.ClockDomain == previous.ClockDomain && e.BeforeNS > previous.AfterNS {
		return "newer"
	}
	return "unqualified"
}

type ProbeHealthRun struct {
	Condition   string
	First, Last ProbeHealthEndpoint
	Samples     int64
	ChainSHA256 string
}

func probeHealthAdjacent(previous, e ProbeHealthEndpoint, maxGap time.Duration) bool {
	return previous.WriterGeneration == e.WriterGeneration && previous.ClockDomain == e.ClockDomain &&
		previous.Order.Valid() && e.Order.Valid() && previous.Order.Series == e.Order.Series &&
		e.AfterNS >= previous.BeforeNS && e.AfterNS-previous.BeforeNS <= int64(maxGap)
}

func extendProbeHealthRun(r *ProbeHealthRun, e ProbeHealthEndpoint, condition string, maxGap time.Duration) *ProbeHealthRun {
	// A changed acquisition incarnation, writer, clock, condition or
	// unqualified elapsed gap starts a fresh sampled confirmation.
	if r == nil || r.Condition != condition || !probeHealthAdjacent(r.Last, e, maxGap) {
		r = &ProbeHealthRun{Condition: condition, First: e}
	} else {
		v := *r
		r = &v
	}
	raw, _ := json.Marshal(struct {
		Previous, Condition string
		Endpoint            ProbeHealthEndpoint
	}{r.ChainSHA256, condition, e})
	r.ChainSHA256 = protocol.Digest(raw)
	r.Last = e
	r.Samples++
	return r
}
func (r *ProbeHealthRun) valid(rule ProbeHealthRule) bool {
	if r == nil || r.Samples <= 0 || !protocol.ValidDigest(r.ChainSHA256) ||
		!r.First.valid() || !r.Last.valid() ||
		r.First.ClockDomain != r.Last.ClockDomain || r.First.WriterGeneration != r.Last.WriterGeneration {
		return false
	}
	matches := func(e ProbeHealthEndpoint) bool {
		switch r.Condition {
		case "response":
			return e.State == "response_observed"
		case "issue":
			return e.State == "response_issue_observed" || (rule.IncludeUnconfirmed && e.State == "response_unconfirmed")
		default:
			return false
		}
	}
	if !matches(r.First) || !matches(r.Last) {
		return false
	}
	if r.Samples == 1 {
		return r.First.same(r.Last) && r.First.Order == r.Last.Order && r.First.BeforeNS == r.Last.BeforeNS && r.First.AfterNS == r.Last.AfterNS && r.First.State == r.Last.State
	}
	return r.First.Order.Valid() && r.Last.Order.Valid() &&
		r.First.Order.Series == r.Last.Order.Series && r.Last.relation(r.First) == "newer" &&
		r.Last.Order.Sequence-r.First.Order.Sequence >= uint64(r.Samples-1)
}

func (r *ProbeHealthRun) confirms(samples int64, duration time.Duration) bool {
	if r == nil || r.Samples < samples {
		return false
	}
	// Minimum possible separation between the first and last acquisitions.
	// Passage of time while rereading the same observation proves nothing.
	return duration == 0 || (r.Last.BeforeNS >= r.First.AfterNS && r.Last.BeforeNS-r.First.AfterNS >= int64(duration))
}

type ProbeHealthCheckpoint struct {
	ClockDomain, WriterGeneration string
	BaselineEstablished           bool
	Last                          *ProbeHealthEndpoint `json:",omitempty"`
	Pending                       *ProbeHealthRun      `json:",omitempty"`
	// CurrentRun preserves independent positive/negative confirmation even
	// without an open incident. Old checkpoints may omit it; no backfill.
	CurrentRun                   *ProbeHealthRun `json:",omitempty"`
	State, Reason                string
	ChangedAt, LastObservationAt time.Time
}

// Reject corrupted durable state before it can contribute confirmation.
// Existing historical checkpoint encoding and qualification are unchanged.
func validProbeHealthCheckpoint(c IncidentCheckpoint, rule ProbeHealthRule, allowEmpty bool) bool {
	if c.Last != nil || c.Pending != nil || c.AnchorLost || c.EventSequence < 0 ||
		(c.ActiveID == "" && c.ActiveState != "") ||
		(c.ActiveID != "" && (!protocol.ValidDigest(c.ActiveID) || c.EventSequence == 0 ||
			(c.ActiveState != "open" && c.ActiveState != "unresolved"))) {
		return false
	}
	v := c.Probe
	if v == nil {
		return allowEmpty && c.ActiveID == "" && c.EventSequence == 0
	}
	if !protocol.ValidWriterGeneration(v.WriterGeneration) ||
		(v.ClockDomain != "" && !protocol.ValidDigest(v.ClockDomain)) ||
		v.BaselineEstablished != (v.Last != nil) || v.ChangedAt.IsZero() || v.Reason == "" {
		return false
	}
	if v.Last != nil && (!v.Last.valid() || v.Last.ClockDomain != v.ClockDomain ||
		v.Last.WriterGeneration != v.WriterGeneration || v.LastObservationAt.IsZero()) {
		return false
	}
	if r := v.CurrentRun; r != nil {
		if v.State == "unknown" || v.State == "awaiting_observation" || v.Last == nil || !r.valid(rule) || !sameProbeHealthEndpoint(r.Last, *v.Last) {
			return false
		}
	}
	switch v.State {
	case "unknown", "awaiting_observation":
		if (v.State == "awaiting_observation" && !v.BaselineEstablished) || (c.ActiveID != "" && c.ActiveState != "unresolved") {
			return false
		}
	case "response_observed":
		if c.ActiveID != "" || v.Last == nil || v.Last.State != "response_observed" {
			return false
		}
	case "condition_confirmed":
		if c.ActiveState != "open" || v.Last == nil || (v.Last.State != "response_issue_observed" && !(rule.IncludeUnconfirmed && v.Last.State == "response_unconfirmed")) {
			return false
		}
	case "confirmation_pending", "recovery_pending":
		if v.Pending == nil {
			return false
		}
	default:
		return false
	}
	if v.Pending == nil {
		return v.State != "confirmation_pending" && v.State != "recovery_pending"
	}
	if v.Last == nil || !v.Pending.valid(rule) || !v.Pending.Last.same(*v.Last) ||
		v.Pending.Last.Order != v.Last.Order || v.Pending.Last.BeforeNS != v.Last.BeforeNS ||
		v.Pending.Last.AfterNS != v.Last.AfterNS || v.Pending.Last.State != v.Last.State {
		return false
	}
	if v.Pending.Condition == "response" {
		return v.State == "recovery_pending" && c.ActiveID != "" &&
			!v.Pending.confirms(rule.RecoverySamples, rule.RecoveryFor)
	}
	return v.State == "confirmation_pending" && (c.ActiveID == "" || c.ActiveState == "unresolved") &&
		!v.Pending.confirms(rule.OpenSamples, rule.OpenFor)
}

func validSampledTransition(v IncidentTransition, rule ProbeHealthRule) bool {
	if !validPathEvidence(v, rule.Connection) || v.EvidenceMode != probeHealthEvidenceMode || !protocol.ValidDigest(v.IncidentID) ||
		v.SnapshotAt.IsZero() || v.Reason == "" || v.Run != nil || v.Edge != nil || v.Previous != nil {
		return false
	}
	switch v.State {
	case "open":
		return v.ProbePrevious == nil && v.Probe.valid(rule) && v.Probe.Condition == "issue" &&
			v.Probe.confirms(rule.OpenSamples, rule.OpenFor)
	case "resolved":
		return v.ProbePrevious == nil && v.Probe.valid(rule) && v.Probe.Condition == "response" &&
			v.Probe.confirms(rule.RecoverySamples, rule.RecoveryFor)
	case "unresolved":
		return v.Probe == nil && (v.ProbePrevious == nil || v.ProbePrevious.valid())
	default:
		return false
	}
}

type ProbeHealthEvaluation struct {
	DomainKey        string
	SnapshotAt       time.Time
	Checkpoint       IncidentCheckpoint
	Member           ProbeHealthMember
	Transitions      []IncidentTimelineEvent
	Advanced         bool
	DeliveryEligible bool
	EvidenceMode     string
}

func (s *Store) probeHealthClockDomain() string {
	if s.sourceClock == nil {
		return ""
	}
	return protocol.Digest(s.sourceClock.mac([]byte("nodrix-sampled-health-clock-v1"), s.epoch))
}
func (s *Store) prepareProbeHealth(ctx context.Context, p ProbeHealthPolicy) (incidentPlan, error) {
	if err := p.Validate(); err != nil {
		return incidentPlan{}, err
	}
	rule := p.Rule
	scope := incidentScope{policy: IncidentPolicy{ID: p.ID, Revision: p.Revision}, definition: incidentDefinition{
		Node: rule.Selection.Node, Epoch: s.epoch, Resource: protocol.TelemetryProbePrefix + rule.Selection.ID, ProbeHealth: &rule,
	}, domain: incidentDomain{Mode: probeHealthEvidenceMode}}
	return s.prepareIncidentIdentity(ctx, scope)
}

// Advance a sampled health policy without executing probes or delivering
// alerts. Unknown evidence can invalidate confirmation or mark an open
// incident unresolved; it can never resolve it or open a target outage.
// A fresh policy/writer/clock seeds a baseline rather than backfilling.
func advanceProbeHealth(c IncidentCheckpoint, rule ProbeHealthRule, member ProbeHealthMember, e *ProbeHealthEndpoint, at time.Time, writer, clock string, makeID func(ProbeHealthRun) string) (incidentAdvance, error) {
	out := incidentAdvance{Checkpoint: c, Transitions: []IncidentTransition{}}
	var v ProbeHealthCheckpoint
	if c.Probe != nil {
		v = *c.Probe
	}
	if !validProbeHealthCheckpoint(c, rule, true) {
		return out, diagnostic.Known("probe_policy.checkpoint", "integrity", errors.New("invalid sampled health checkpoint"))
	}
	set := func(state, reason string) {
		if v.State != state || v.Reason != reason {
			v.State, v.Reason = state, reason
			v.ChangedAt = at
		}
	}
	emit := func(state, reason string, proof *ProbeHealthRun) {
		c.EventSequence++
		out.Transitions = append(out.Transitions, IncidentTransition{Sequence: c.EventSequence, IncidentID: c.ActiveID, State: state, Reason: reason, EvidenceMode: probeHealthEvidenceMode, SnapshotAt: at, Probe: proof})
		if proof == nil && v.Last != nil {
			previous := *v.Last
			out.Transitions[len(out.Transitions)-1].ProbePrevious = &previous
		}
		c.ActiveState = state
	}
	unknown := func(reason string) {
		if reason == "" {
			reason = "observation_unqualified"
		}
		v.Pending = nil
		v.CurrentRun = nil
		set("unknown", reason)
		if c.ActiveID != "" && c.ActiveState != "unresolved" {
			emit("unresolved", reason, nil)
		}
	}
	finish := func() (incidentAdvance, error) {
		c.Probe = &v
		if !validProbeHealthCheckpoint(c, rule, false) {
			return incidentAdvance{}, diagnostic.Known("probe_policy.advance_checkpoint", "integrity", errors.New("invalid advanced sampled checkpoint"))
		}
		out.Checkpoint = c
		return out, nil
	}
	if c.Probe == nil || v.WriterGeneration != writer || v.ClockDomain != clock {
		if c.Probe != nil {
			unknown("evaluation_domain_changed")
		}
		v.WriterGeneration, v.ClockDomain = writer, clock
		v.BaselineEstablished = false
		v.Pending = nil
		v.CurrentRun = nil
		v.Last = nil
		v.LastObservationAt = time.Time{}
	}
	if e == nil || !e.valid() || clock == "" || e.ClockDomain != clock || e.WriterGeneration != writer {
		reason := member.Reason
		if clock == "" {
			reason = "source_clock_unavailable"
		} else if member.State != "unknown" {
			reason = "source_order_unqualified"
		}
		unknown(reason)
		return finish()
	}
	if !v.BaselineEstablished {
		v.BaselineEstablished = true
		v.Last = e
		v.LastObservationAt = at
		set("awaiting_observation", "evaluation_baseline_established")
		return finish()
	}
	if v.Last == nil || !v.Last.valid() {
		return out, diagnostic.Known("probe_policy.checkpoint", "integrity", errors.New("invalid sampled baseline"))
	}
	switch e.relation(*v.Last) {
	case "same":
		// Repeated reads never count, including after an unknown period.
		return finish()
	case "unqualified":
		unknown("observation_order_unqualified")
		return finish()
	}
	if !probeHealthAdjacent(*v.Last, *e, rule.MaxGap) {
		unknown("sampled_continuity_unqualified")
	}
	v.Last = e
	v.LastObservationAt = at
	condition := "issue"
	switch member.State {
	case "response_observed":
		condition = "response"
	case "response_issue_observed":
	case "response_unconfirmed":
		if !rule.IncludeUnconfirmed {
			unknown("unconfirmed_response_not_selected")
			return finish()
		}
	default:
		unknown(member.Reason)
		return finish()
	}
	// Use the same sampled ordering, clock bounds and max-gap semantics
	// as incident confirmation, without depending on incident lifecycle.
	v.CurrentRun = extendProbeHealthRun(v.CurrentRun, *e, condition, rule.MaxGap)
	if condition == "response" && c.ActiveID == "" {
		v.Pending = nil
		set("response_observed", "qualified_response")
		return finish()
	}
	if condition == "issue" && c.ActiveID != "" && c.ActiveState != "unresolved" {
		v.Pending = nil
		set("condition_confirmed", "qualified_issue_observed")
		return finish()
	}
	v.Pending = extendProbeHealthRun(v.Pending, *e, condition, rule.MaxGap)
	samples, duration := rule.OpenSamples, rule.OpenFor
	state := "confirmation_pending"
	if condition == "response" {
		samples, duration = rule.RecoverySamples, rule.RecoveryFor
		state = "recovery_pending"
	}
	if !v.Pending.confirms(samples, duration) {
		set(state, "awaiting_distinct_observations")
		return finish()
	}
	proof := v.Pending
	v.Pending = nil
	if condition == "response" {
		emit("resolved", "sampled_response_confirmed", proof)
		c.ActiveID, c.ActiveState = "", ""
		set("response_observed", "sampled_recovery_confirmed")
	} else {
		if c.ActiveID == "" {
			c.ActiveID = makeID(*proof)
			emit("open", "sampled_condition_confirmed", proof)
		} else {
			emit("open", "sampled_condition_reconfirmed", proof)
		}
		set("condition_confirmed", "sampled_condition_confirmed")
	}
	return finish()
}

// Each policy owns its immutable checkpoint. A batch shares only the
// observation read; independent policies never share a write transaction.
type ProbeHealthPolicyResult struct {
	Evaluation ProbeHealthEvaluation
	Err        error
}

func (s *Store) EvaluateProbeHealthPolicy(ctx context.Context, p ProbeHealthPolicy) (ProbeHealthEvaluation, error) {
	v := s.EvaluateProbeHealthPolicies(ctx, []ProbeHealthPolicy{p})[0]
	return v.Evaluation, v.Err
}

func (s *Store) EvaluateProbeHealthPolicies(ctx context.Context, policies []ProbeHealthPolicy) []ProbeHealthPolicyResult {
	return s.evaluateProbeHealthPolicies(ctx, policies, nil)
}

func (s *Store) evaluateProbeHealthPolicies(ctx context.Context, policies []ProbeHealthPolicy, routing *AlertRouting) []ProbeHealthPolicyResult {

	out := make([]ProbeHealthPolicyResult, len(policies))
	plans := make([]incidentPlan, len(policies))
	groups := map[DiscoveryPolicy][]int{}
	for i, p := range policies {
		plan, err := s.prepareProbeHealth(ctx, p)
		if err != nil {
			out[i].Err = err
			continue
		}
		plans[i] = plan
		groups[p.Rule.Freshness] = append(groups[p.Rule.Freshness], i)
	}
	for freshness, indices := range groups {
		members, at, err := s.readProbePolicyMembers(ctx, policies, indices, freshness)
		if err != nil {
			// A corrupt scope must not suppress unrelated policies.
			// The normal path is one batch. Isolate a failed read only
			// when there is more than one selected scope and time remains.
			for _, i := range indices {
				if len(indices) == 1 || ctx.Err() != nil {
					out[i].Err = err
					continue
				}
				one, snapshot, e := s.readProbePolicyMembers(ctx, policies, []int{i}, freshness)
				if e != nil {
					out[i].Err = e
					continue
				}
				out[i].Evaluation, out[i].Err = s.finishProbeHealth(ctx, policies[i], plans[i], one[0], snapshot, routing)
			}
			continue
		}
		for j, i := range indices {
			out[i].Evaluation, out[i].Err = s.finishProbeHealth(ctx, policies[i], plans[i], members[j], at, routing)
		}
	}
	return out
}

func (s *Store) readProbePolicyMembers(ctx context.Context, policies []ProbeHealthPolicy, indices []int, freshness DiscoveryPolicy) ([]ProbeHealthMember, time.Time, error) {
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return nil, at, err
	}
	defer tx.Rollback(ctx)
	keys := []configuredProbeKey{}
	positions := map[configuredProbeKey]int{}
	selections := map[ProbeHealthSelection]bool{}
	for _, i := range indices {
		sel := policies[i].Rule.Selection
		key := configuredProbeKey{sel.Node, sel.ID}
		if _, ok := positions[key]; !ok {
			positions[key] = len(keys)
			keys = append(keys, key)
		}
		selections[sel] = true
	}
	health, err := s.readConfiguredProbeHealth(ctx, tx, at, keys, freshness, func(i int, c *protocol.ProbeConfiguration, _ *probeBinding) bool {
		return selections[ProbeHealthSelection{Node: keys[i].Node, ID: keys[i].ID, Origin: c.EffectiveOrigin(), Revision: c.EffectiveRevision()}]
	})
	if err != nil {
		return nil, at, err
	}
	paths := map[PathIncidentScope]incidentConnection{}
	members := make([]ProbeHealthMember, len(indices))
	for j, i := range indices {
		sel := policies[i].Rule.Selection
		h := health[positions[configuredProbeKey{sel.Node, sel.ID}]]
		q := ProbeHealthSetQuery{Selections: []ProbeHealthSelection{sel}, Policy: &freshness}
		if state, _ := q.matchConfiguration(sel, h.Configuration); state != "declared_exact" && h.ConfigurationState == "scheduled" {
			// A different revision may have qualified for another
			// policy in this batch. Do not expose it as selected evidence.
			h.RetainedProbe, h.Composition, h.position = nil, nil, nil
			h.State, h.Reason = "unknown", "measurement_not_selected"
		}
		members[j] = assessProbeHealthMember(q, sel, h)
		if path := policies[i].Rule.Connection; path != nil && members[j].State != "unknown" {
			current, ok := paths[*path]
			if !ok {
				current, err = s.incidentConnection(ctx, tx, *path)
				if err != nil {
					return nil, at, err
				}
				paths[*path] = current
			}
			current.qualify(&members[j])
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, at, diagnostic.Wrap("probe_policy.snapshot", err)
	}
	return members, at, ctx.Err()
}

// The policy reader and writer use exactly the same retained endpoint
// projection. An unknown observation never supplies a confirmation anchor.
func probeHealthMemberEndpoint(m ProbeHealthMember, writer, clock string) *ProbeHealthEndpoint {
	if m.State == "unknown" || m.Health.position == nil {
		return nil
	}
	pos := m.Health.position
	return &ProbeHealthEndpoint{Reference: pos.ref, Order: pos.order, ClockDomain: clock, WriterGeneration: writer, BeforeNS: pos.before, AfterNS: pos.after, State: m.State}
}

func (s *Store) finishProbeHealth(ctx context.Context, p ProbeHealthPolicy, plan incidentPlan, m ProbeHealthMember, at time.Time, routing *AlertRouting) (ProbeHealthEvaluation, error) {
	rule := p.Rule
	clock := s.probeHealthClockDomain()
	endpoint := probeHealthMemberEndpoint(m, s.writerGeneration, clock)
	advanced, err := advanceProbeHealth(plan.loaded.checkpoint, rule, m, endpoint, at, s.writerGeneration, clock, func(run ProbeHealthRun) string {
		raw, _ := json.Marshal(struct{ Policy, Revision, Domain, Chain string }{p.ID, p.Revision, plan.key, run.ChainSHA256})
		return protocol.Digest(raw)
	})
	if err != nil {
		return ProbeHealthEvaluation{}, err
	}
	out := ProbeHealthEvaluation{DomainKey: plan.key, SnapshotAt: at, Checkpoint: advanced.Checkpoint, Member: m, Transitions: []IncidentTimelineEvent{}, EvidenceMode: probeHealthEvidenceMode}
	previous, _ := json.Marshal(plan.loaded.checkpoint)
	current, _ := json.Marshal(advanced.Checkpoint)
	if bytes.Equal(previous, current) {
		// Repeated reads avoid a write, but do not report an obsolete
		// checkpoint or allow a retired writer to claim a current tick.
		var version int64
		var writer string
		err = s.db.QueryRow(ctx, `SELECT d.version,c.writer_generation FROM incident_domains d CROSS JOIN controller_identity c WHERE c.singleton AND d.policy_id=$1 AND d.revision=$2 AND d.domain_key=$3`, p.ID, p.Revision, plan.key).Scan(&version, &writer)
		if err != nil {
			return ProbeHealthEvaluation{}, diagnostic.Wrap("probe_policy.noop_checkpoint", err)
		}
		if version != plan.loaded.version || writer != s.writerGeneration {
			return ProbeHealthEvaluation{}, diagnostic.Known("probe_policy.concurrent_checkpoint", "conflict", ErrConflict)
		}
		return out, ctx.Err()
	}
	for i, v := range advanced.Transitions {
		advanced.Transitions[i].Path = pathEvidence(rule.Connection, m, v)
	}
	var alerts []alertAdmission
	if routing != nil {
		alerts, err = routing.admissions(s.epoch, plan.key, p, plan.loaded.checkpoint.EventSequence, advanced.Transitions)
		if err != nil {
			return ProbeHealthEvaluation{}, err
		}
	}
	if err = s.commitIncidents(ctx, plan.scope, plan.key, plan.fingerprint, plan.definition, plan.domain, plan.loaded, advanced, alerts...); err != nil {
		return ProbeHealthEvaluation{}, err
	}
	out.Advanced = true
	for _, v := range advanced.Transitions {
		out.Transitions = append(out.Transitions, IncidentTimelineEvent{Sequence: v.Sequence, Event: v})
	}
	return out, nil
}
