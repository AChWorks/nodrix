package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The caller selects exact reported configurations, not an implicit
// fleet scan or a vote across every probe with a matching label.
type ProbeHealthSelection struct {
	Node     string `json:"node"`
	ID       string `json:"id"`
	Origin   string `json:"origin"`
	Revision string `json:"revision"`
}

type ProbeHealthSetQuery struct {
	Selections   []ProbeHealthSelection     `json:"selections"`
	Service      *protocol.ProbeObjectRef   `json:"service,omitempty"`
	Path         *protocol.ProbeObjectRef   `json:"path,omitempty"`
	Dependencies []protocol.ProbeDependency `json:"dependencies,omitempty"`
	Policy       *DiscoveryPolicy           `json:"policy,omitempty"`
}

func (q ProbeHealthSetQuery) validate(p DiscoveryPolicy) (DiscoveryPolicy, error) {
	if q.Policy != nil {
		p = *q.Policy
	}
	if !validDiscoveryPolicy(p) || len(q.Selections) == 0 {
		return p, errHistoryQuery
	}
	for _, ref := range []*protocol.ProbeObjectRef{q.Service, q.Path} {
		if ref != nil && (!protocol.ValidID(ref.ID) || ref.Revision == "") {
			return p, errHistoryQuery
		}
	}
	if len(q.Dependencies) != 0 {
		scope := ProbeAssociationScope{Service: q.Service, Path: q.Path, Dependencies: q.Dependencies}
		if err := scope.Validate(); err != nil {
			return p, errHistoryQuery
		}
	}
	seen := map[configuredProbeKey]bool{}
	for _, v := range q.Selections {
		k := configuredProbeKey{v.Node, v.ID}
		if !protocol.ValidID(v.Node) || !protocol.ValidID(v.ID) || !protocol.ValidDigest(v.Revision) || (v.Origin != "local" && v.Origin != "managed") || seen[k] {
			return p, errHistoryQuery
		}
		seen[k] = true
	}
	return p, nil
}

// Target grouping describes the same declared target/test contract,
// not proof of a shared physical path or independent failure domains.
// Source address, interface, labels, exact native dependency records and
// raw observation provenance remain attached to each member.
type ProbeTestTarget struct {
	TargetID, Layer, Kind, Address string
	Port                           uint16
	Host, Path, DNSQuery           string
	ExpectedStatus                 int
	Service, DeclaredPath          protocol.ProbeObjectRef
	TargetLocation                 protocol.ProbeLocation
}

func probeTestTarget(v protocol.NativeProbeSpec) ProbeTestTarget {
	out := ProbeTestTarget{TargetID: v.TargetID, Layer: v.Layer, Kind: v.Kind, Address: v.Address, Port: v.Port, Host: v.Host, Path: v.Path, DNSQuery: v.DNSQuery, ExpectedStatus: v.ExpectedStatus, TargetLocation: v.TargetLocation}
	if v.Service != nil {
		out.Service = *v.Service
	}
	if v.PathRef != nil {
		out.DeclaredPath = *v.PathRef
	}
	return out
}

type ProbeHealthMember struct {
	Selection                 ProbeHealthSelection
	Health                    ConfiguredProbeHealth
	Target                    *ProbeTestTarget `json:",omitempty"`
	ScopeState, State, Reason string
	Finding                   evidence.ProbeFinding
}

type ProbeHealthCounts struct {
	Selected, ResponseObserved, ResponseIssueObserved, ResponseUnconfirmed, Unknown int
}

func (c *ProbeHealthCounts) add(state string) {
	c.Selected++
	switch state {
	case "response_observed":
		c.ResponseObserved++
	case "response_issue_observed":
		c.ResponseIssueObserved++
	case "response_unconfirmed":
		c.ResponseUnconfirmed++
	default:
		c.Unknown++
	}
}

func (c ProbeHealthCounts) coverage() string {
	switch {
	case c.Selected == 0 || c.Unknown == c.Selected:
		return "unavailable"
	case c.Unknown > 0:
		return "partial"
	default:
		return "complete_selected_observations"
	}
}
func (c ProbeHealthCounts) pattern() string {
	switch {
	case c.ResponseObserved > 0 && (c.ResponseIssueObserved > 0 || c.ResponseUnconfirmed > 0):
		return "mixed_observed_outcomes"
	case c.ResponseIssueObserved > 0 && c.ResponseUnconfirmed > 0:
		return "issues_and_unconfirmed"
	case c.ResponseObserved > 0:
		return "responses_observed"
	case c.ResponseIssueObserved > 0:
		return "response_issues_observed"
	case c.ResponseUnconfirmed > 0:
		return "responses_unconfirmed"
	default:
		return "unknown"
	}
}

type ProbeHealthGroup struct {
	Target                       ProbeTestTarget
	Members                      []int // zero-based indices into the report's ordered Members
	Counts                       ProbeHealthCounts
	SelectedNodes, ObservedNodes int
	Coverage, Pattern, NextCheck string
}

type ProbeHealthSetReport struct {
	Epoch, WriterGeneration string
	AsOf                    time.Time
	Policy                  DiscoveryPolicy
	Service, Path           *protocol.ProbeObjectRef
	Dependencies            []protocol.ProbeDependency `json:",omitempty"`
	Members                 []ProbeHealthMember
	Groups                  []ProbeHealthGroup
	Counts                  ProbeHealthCounts
	Ungrouped               int
	Coverage                string
	EvidenceMode            string
	// Neither source counts nor a declared mapping prove independent
	// failure domains, actual traversal, service availability or continuity.
	ContinuityState string
}

func sameSelectedRef(want, actual *protocol.ProbeObjectRef) bool {
	return want == nil || (actual != nil && *want == *actual)
}

// Scope is matched before reading retained history. The declared native
// components may include more than the selected dependency; the eventual
// composition assessment still qualifies every declared component.
func (q ProbeHealthSetQuery) matchConfiguration(sel ProbeHealthSelection, c *protocol.ProbeConfiguration) (string, string) {
	if c == nil || c.Effective == nil {
		return "unqualified", "configuration_unavailable"
	}
	if c.EffectiveRevision() != sel.Revision || c.EffectiveOrigin() != sel.Origin {
		return "different_configuration", "selected_configuration_changed"
	}
	spec := c.Effective.Spec
	if !sameSelectedRef(q.Service, spec.Service) || !sameSelectedRef(q.Path, spec.PathRef) {
		return "different_declared_scope", "selected_service_or_path_changed"
	}
	for _, d := range q.Dependencies {
		if !spec.HasDependency(d) {
			return "different_declared_scope", "selected_dependency_not_declared"
		}
	}
	return "declared_exact", ""
}

func assessProbeHealthMember(q ProbeHealthSetQuery, sel ProbeHealthSelection, h ConfiguredProbeHealth) ProbeHealthMember {
	out := ProbeHealthMember{Selection: sel, Health: h, State: "unknown", Reason: h.Reason, Finding: evidence.ProbeFinding{Code: "probe_evidence_unqualified", NextCheck: "obtain_recent_observation"}}
	state, reason := q.matchConfiguration(sel, h.Configuration)
	out.ScopeState = state
	switch state {
	case "unqualified":
		out.Finding = evidence.ProbeFinding{Code: "probe_configuration_unavailable", NextCheck: "check_reported_configuration"}
		if h.Management.State != "recent" {
			out.Finding = evidence.ProbeFinding{Code: "probe_contact_unqualified", NextCheck: "check_management_separately"}
		}
		return out
	case "different_configuration":
		out.Reason = reason
		out.Finding = evidence.ProbeFinding{Code: "probe_configuration_changed", NextCheck: "reconcile_selected_revision"}
		return out
	case "different_declared_scope":
		out.Reason = reason
		out.Finding = evidence.ProbeFinding{Code: "probe_scope_changed", NextCheck: "reconcile_selected_scope"}
		return out
	}
	spec := h.Configuration.Effective.Spec
	target := probeTestTarget(spec)
	out.ScopeState, out.Target = "declared_exact", &target
	if h.ConfigurationState != "scheduled" {
		out.Finding = evidence.ProbeFinding{Code: "probe_configuration_unqualified", NextCheck: "check_reported_configuration"}
		if h.Management.State != "recent" {
			out.Finding = evidence.ProbeFinding{Code: "probe_contact_unqualified", NextCheck: "check_management_separately"}
		}
		return out
	}
	// A successful test still exists as a scoped measurement, but it
	// cannot qualify a declared dependency whose record is now different,
	// missing, inactive or under unverified local authority.
	if len(spec.NativeDependencies()) != 0 && (h.Composition == nil || h.Composition.State != "exact_records") {
		out.Reason = "dependency_records_unqualified"
		out.Finding = evidence.ProbeFinding{Code: "probe_dependency_unqualified", NextCheck: "reconcile_native_dependency_records"}
		return out
	}
	out.State, out.Reason = h.State, h.Reason
	if h.State != "unknown" && h.RetainedProbe != nil {
		out.Finding = h.RetainedProbe.Finding
	} else if h.Reason == "measurement_configuration_mismatch" {
		out.Finding = evidence.ProbeFinding{Code: "probe_measurement_revision_mismatch", NextCheck: "obtain_exact_revision_observation"}
	} else if h.RetainedProbe != nil && h.RetainedProbe.Qualified && h.RetainedProbe.Observation != nil && h.Reason == "measurement_acquisition_"+h.RetainedProbe.Observation.Outcome {
		out.Finding = h.RetainedProbe.Finding
	}
	return out
}

func summarizeProbeHealthSet(ctx context.Context, out *ProbeHealthSetReport, q ProbeHealthSetQuery, values []ConfiguredProbeHealth) error {
	type groupState struct{ selected, observed map[string]bool }
	groups := map[ProbeTestTarget]int{}
	var nodeSets []groupState
	for i, h := range values {
		if err := ctx.Err(); err != nil {
			return err
		}
		v := assessProbeHealthMember(q, q.Selections[i], h)
		out.Members = append(out.Members, v)
		out.Counts.add(v.State)
		if v.Target == nil {
			out.Ungrouped++
			continue
		}
		idx, ok := groups[*v.Target]
		if !ok {
			idx = len(out.Groups)
			groups[*v.Target] = idx
			out.Groups = append(out.Groups, ProbeHealthGroup{Target: *v.Target, Members: []int{}})
			nodeSets = append(nodeSets, groupState{map[string]bool{}, map[string]bool{}})
		}
		g := &out.Groups[idx]
		g.Members = append(g.Members, i)
		g.Counts.add(v.State)
		nodeSets[idx].selected[h.Node] = true
		if v.State != "unknown" {
			nodeSets[idx].observed[h.Node] = true
		}
	}
	for i := range out.Groups {
		g := &out.Groups[i]
		g.SelectedNodes, g.ObservedNodes = len(nodeSets[i].selected), len(nodeSets[i].observed)
		g.Coverage, g.Pattern = g.Counts.coverage(), g.Counts.pattern()
		switch g.Pattern {
		case "mixed_observed_outcomes":
			g.NextCheck = "compare_source_context_and_retest"
		case "response_issues_observed", "issues_and_unconfirmed":
			g.NextCheck = "inspect_protocol_specific_response_and_dependencies"
		case "responses_unconfirmed":
			g.NextCheck = "check_observer_and_independent_endpoint_path"
		case "responses_observed":
			g.NextCheck = "continue_scoped_monitoring"
		default:
			g.NextCheck = "obtain_qualified_observations"
		}
	}
	out.Coverage = out.Counts.coverage()
	return ctx.Err()
}

// ReadProbeHealthSet consumes existing scheduled evidence, not new
// traffic. No persisted health vote, external delivery or effect admission.
func (s *Store) ReadProbeHealthSet(ctx context.Context, q ProbeHealthSetQuery) (ProbeHealthSetReport, error) {
	out := ProbeHealthSetReport{Epoch: s.epoch, WriterGeneration: s.writerGeneration, Service: q.Service, Path: q.Path, Dependencies: q.Dependencies, Members: []ProbeHealthMember{}, Groups: []ProbeHealthGroup{}, EvidenceMode: "retained_recent_observations", ContinuityState: "unmeasured"}
	p, err := q.validate(s.DiscoveryPolicy())
	if err != nil {
		return out, err
	}
	out.Policy = p
	for _, d := range q.Dependencies {
		if d.Epoch != s.epoch {
			return out, diagnostic.Known("probe_health_set.dependency_epoch", "conflict", ErrConflict)
		}
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	out.AsOf = at
	keys := make([]configuredProbeKey, len(q.Selections))
	for i, v := range q.Selections {
		keys[i] = configuredProbeKey{v.Node, v.ID}
	}
	values, err := s.readConfiguredProbeHealth(ctx, tx, at, keys, p, func(i int, c *protocol.ProbeConfiguration, _ *probeBinding) bool {
		state, _ := q.matchConfiguration(q.Selections[i], c)
		return state == "declared_exact"
	})
	if err != nil {
		return out, err
	}
	if len(values) != len(keys) {
		return out, diagnostic.Known("probe_health_set.count", "integrity", errors.New("selected health set alignment mismatch"))
	}
	if err = summarizeProbeHealthSet(ctx, &out, q, values); err != nil {
		return out, err
	}
	if err = tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("probe_health_set.snapshot", err)
	}
	return out, ctx.Err()
}
