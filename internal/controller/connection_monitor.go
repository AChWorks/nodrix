package controller

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// A configured application response is scoped to its initiating node and
// endpoint. It cannot establish the route traversed or reverse initiation.
type ConnectionCheck struct {
	SourceLocation protocol.ProbeLocation `json:"source_location,omitzero"`
	TargetLocation protocol.ProbeLocation `json:"target_location,omitzero"`
	Layer          string                 `json:"layer"`
	Target         string                 `json:"target"`
	Reason         string                 `json:"reason"`
	ObserverState  string                 `json:"observer_state"`
	HTTPStatus     int                    `json:"http_status,omitempty"`
	LastFailureAt  *time.Time             `json:"last_failure_at,omitempty"`
	RecoveredAt    *time.Time             `json:"recovered_at,omitempty"`
	Editable       bool                   `json:"editable,omitempty"`
	Node           string                 `json:"node"`
	ID             string                 `json:"id"`
	Kind           string                 `json:"kind"`
	State          string                 `json:"state"`
	ObservedAt     time.Time              `json:"observed_at,omitzero"`
}

// A check may have been explicitly rebound after creation. Never alter
// membership or the service's original selections for other consumers.
func probeMembers(group []CreationPairMember, binding []InspectSelection) []CreationPairMember {
	if len(binding) == 0 {
		return group
	}
	if len(binding) != len(group) {
		return nil
	}
	out := make([]CreationPairMember, len(group))
	for i, m := range group {
		s := m.Selection
		b := binding[i]
		if s.Node != b.Node || s.Resource != b.Resource || s.Epoch != b.Epoch || s.WriterGeneration != b.WriterGeneration {
			return nil
		}
		out[i].Selection = b
	}
	return out
}

func matchesConnectionCheck(row ConnectionSummary, group []CreationPairMember, node string, spec protocol.NativeProbeSpec) bool {
	if row.Retired || spec.PathRef == nil || spec.PathRef.ID != row.ID || spec.PathRef.Revision != strconv.FormatInt(row.Revision, 10) {
		return false
	}
	switch spec.Kind {
	case "http", "https", "udp_echo", "dns":
		if spec.Layer != "application" {
			return false
		}
	case "icmp":
		if spec.Layer != "overlay" {
			return false
		}
	case "tcp", "tls":
		if spec.Layer != "endpoint" {
			return false
		}
	default:
		return false
	}
	deps := spec.NativeDependencies()
	if len(deps) != len(group) || !connectionCheckOrigin(node, deps) {
		return false
	}
	seen := map[accessPair]protocol.ProbeDependency{}
	for _, d := range deps {
		seen[accessPair{d.Node, d.Resource}] = d
	}
	for _, m := range group {
		s := m.Selection
		k := accessPair{s.Node, s.Resource}
		if d, ok := seen[k]; !ok || d.Fence != s.Fence || d.Epoch != s.Epoch {
			return false
		}
		delete(seen, k)
	}
	return true
}

// A projected check needs both the initiating member and a member on
// another node. Other origins can still create independent checks.
func connectionCheckOrigin(node string, deps []protocol.ProbeDependency) bool {
	origin, other := false, false
	for _, d := range deps {
		if d.Node == node {
			origin = true
		} else {
			other = true
		}
	}
	return origin && other
}

func projectCheck(v ConfiguredProbeHealth, group []CreationPairMember) ConnectionCheck {
	c := ConnectionCheck{Node: v.Node, ID: v.ID, State: "delivery_unknown", Reason: "configuration_unqualified", ObserverState: v.Management.State}
	if v.Configuration == nil || v.Configuration.Effective == nil {
		return c
	}
	def := v.Configuration.Effective
	c.SourceLocation, c.TargetLocation = def.Spec.SourceLocation, def.Spec.TargetLocation
	c.Kind, c.Layer, c.Target = def.Spec.Kind, def.Spec.Layer, def.Spec.Address
	if def.Spec.Port != 0 {
		c.Target = net.JoinHostPort(c.Target, strconv.Itoa(int(def.Spec.Port)))
	}
	if c.ObserverState != "" && c.ObserverState != "recent" {
		c.Reason = "contact_unverified"
	}
	c.Editable = v.ConfigurationState != "unknown" && v.Configuration.State == "managed" && !v.Configuration.LocalAuthority
	if v.ConfigurationState == "paused" && def.Paused {
		c.State, c.Reason = "monitor_paused", "paused"
		return c
	}
	p := v.RetainedProbe
	if v.ConfigurationState != "scheduled" {
		return c
	}
	c.Reason = "dependency_changed"
	if v.Composition == nil || v.Composition.State != "exact_records" {
		return c
	}
	for _, r := range v.Composition.Components {
		matched := false
		for _, m := range group {
			a := m.Selection
			if a.Node == r.Dependency.Node && a.Resource == r.Dependency.Resource && a.OperationID == r.OperationID && a.Source == r.Source {
				matched = true
				break
			}
		}
		if !matched {
			return c
		}
	}
	c.Reason = "measurement_unavailable"
	if p == nil || p.Observation == nil || p.Source == nil {
		return c
	}
	if !sameProbeDefinition(v.Configuration, p.Observation) {
		c.Reason = "configuration_unqualified"
		return c
	}
	c.ObservedAt = p.Observation.ObservedAt
	if p.Source.State == "stale" {
		c.State, c.Reason = "delivery_stale", "stale"
		return c
	}
	if !p.Qualified {
		return c
	}
	interval, err := time.ParseDuration(def.Interval)
	// Suppress a positive snapshot after three missed check intervals,
	// even when the general retained history policy has a wider window.
	if err != nil || p.Source.UpperAge == nil || *p.Source.UpperAge/3 > interval {
		c.State, c.Reason = "delivery_stale", "stale"
		return c
	}
	// Only a recent, qualified attempt can establish a local collection
	// problem. Missing contact alone says nothing about a target.
	if v.State == "unknown" {
		o := p.Observation
		switch {
		case v.Reason == "measurement_acquisition_unavailable" && o.Reason == "http_response_unavailable" && o.Connected:
			c.State, c.Reason = "delivery_http_absent", "response_absent"
		case o.Outcome == "unavailable" && o.Stage == "binding":
			c.Reason = "observer_binding_failed"
		case o.Outcome == "unavailable" && o.Reason == "ping_unavailable":
			c.Reason = "observer_tool_unavailable"
		case o.Outcome == "canceled":
			c.Reason = "canceled"
		}
		return c
	}
	c.HTTPStatus = p.Observation.HTTPStatus
	c.Reason = p.Observation.Outcome
	switch v.State {
	case "response_observed":
		c.State = "delivery_reply"
		switch c.Kind {
		case "icmp":
			c.State = "monitor_ping_ok"
		case "tcp":
			c.State = "monitor_tcp_ok"
		case "tls":
			c.State = "monitor_tls_ok"
		}
	case "response_issue_observed":
		c.State = "delivery_issue"
	case "response_unconfirmed":
		c.State = "delivery_no_reply"
	}
	return c
}

// Never infer probe access from a scoped connection grant.
// Search just the visible nodes' current catalogs, then qualify matching
// observations in one batch using the existing causal and authority checks.
func (s *Store) fillConnectionChecks(ctx context.Context, tx pgx.Tx, at time.Time, p DiscoveryPolicy, rows []ConnectionSummary, groups [][]CreationPairMember, principal *accessPrincipal, detail bool) error {
	return s.projectConnectionChecks(ctx, tx, at, p, rows, groups, principal, detail, nil)
}

// A period report may retain the authorized current definition alongside
// the projection. Do not rediscover probes with separate visibility rules.
func (s *Store) projectConnectionChecks(ctx context.Context, tx pgx.Tx, at time.Time, p DiscoveryPolicy, rows []ConnectionSummary, groups [][]CreationPairMember, principal *accessPrincipal, detail bool, selected func(int, ConnectionCheck, *protocol.ProbeConfiguration)) error {
	byID := map[string][]int{}
	var ids, nodes []string
	for i, r := range rows {
		if r.Retired || len(groups[i]) < 2 {
			continue
		}
		ok := true
		for _, m := range groups[i] {
			if m.Selection.Epoch != s.epoch || m.Selection.WriterGeneration != s.writerGeneration {
				ok = false
			}
		}
		if !ok {
			continue
		}
		if principal == nil {
			rows[i].Health = newConnectionHealth()
		}
		byID[r.ID] = append(byID[r.ID], i)
		ids = append(ids, r.ID)
		nodes = append(nodes, r.Nodes...)
	}
	if len(ids) == 0 {
		return nil
	}
	result, err := tx.Query(ctx, `SELECT n.id,d->>'id',d->'effective'->'spec'->'path'->>'id',j.probe_selection FROM nodes n
 CROSS JOIN LATERAL jsonb_array_elements(n.probe_catalog->'definitions') d
 LEFT JOIN desired current_probe ON current_probe.node=n.id AND current_probe.resource='probe:'||(d->>'id')
 LEFT JOIN jobs j ON j.id=current_probe.operation_id AND j.state='verified'
 AND j.fingerprint=d->>'revision' AND d->>'state'='managed' AND current_probe.present
 WHERE n.id=ANY($1::text[]) AND n.writer_generation=$2 AND coalesce(n.probe_catalog->>'writer_generation','')=$2
 AND d->'effective'->'spec'->'path'->>'id'=ANY($3::text[]) ORDER BY 1,2`, nodes, s.writerGeneration, ids)
	if err != nil {
		return err
	}
	var keys []configuredProbeKey
	var paths []string
	var bindings [][]InspectSelection
	for result.Next() {
		var k configuredProbeKey
		var path string
		var binding []InspectSelection
		if err = result.Scan(&k.Node, &k.ID, &path, &binding); err != nil {
			result.Close()
			return err
		}
		if principal != nil && !principal.allows("probe_health", k.Node, protocol.TelemetryProbePrefix+k.ID, "") {
			continue
		}
		keys = append(keys, k)
		paths = append(paths, path)
		bindings = append(bindings, binding)
	}
	result.Close()
	if err = result.Err(); err != nil {
		return err
	}
	reports, err := s.readConfiguredProbeHealth(ctx, tx, at, keys, p, func(j int, c *protocol.ProbeConfiguration) bool {
		if principal != nil && principal.probeConfiguration("probe_health", keys[j].Node, c) != nil {
			return false
		}
		for _, i := range byID[paths[j]] {
			if matchesConnectionCheck(rows[i], probeMembers(groups[i], bindings[j]), keys[j].Node, c.Effective.Spec) {
				return true
			}
		}
		return false
	})
	if err != nil {
		return err
	}
	var history []checkHistory
	for j, v := range reports {
		if principal != nil && principal.probeHealth("probe_health", v) != nil {
			continue
		}
		if v.Configuration == nil || v.Configuration.Effective == nil {
			continue
		}
		for _, i := range byID[paths[j]] {
			group := probeMembers(groups[i], bindings[j])
			if matchesConnectionCheck(rows[i], group, v.Node, v.Configuration.Effective.Spec) {
				row := &rows[i]
				check := projectCheck(v, group)
				if principal != nil {
					check.Editable = false
				}
				if row.Health == nil {
					row.Health = newConnectionHealth()
				}
				row.Health.include(check)
				if detail && canReadCheckHistory(principal, v, check) {
					history = append(history, checkHistory{row: i, index: len(row.Checks), head: v.RetainedProbe.Observation})
				}
				row.Checks = append(row.Checks, check)
				if selected != nil {
					selected(i, check, v.Configuration)
				}
			}
		}
	}
	return s.fillCheckHistory(ctx, tx, rows, history)
}

func assessConnectionPeers(members []CreationEvidenceMember, ends map[int]evidence.BackhaulServiceEnd) {
	if len(ends) != 2 {
		return
	}
	var intent evidence.BackhaulServiceIntent
	intent.ID = "connection"
	intent.Revision = 1
	var server, client *evidence.ManagedBackhaulEvidence
	for i, end := range ends {
		m := members[i]
		if m.RecordState != "retained_match" || m.Runtime == nil || !recentSelected(*m.Runtime) || m.Runtime.Candidate.Receipt.State != "recent" || m.Management == nil || m.Management.State != "recent" {
			return
		}
		if end.Resource.Backhaul.Role == protocol.BackhaulServer {
			intent.Server = end
			server = selectedBackhaul(*m.Runtime)
		} else {
			intent.Client = end
			client = selectedBackhaul(*m.Runtime)
		}
	}
	a, err := intent.AssessPeers(server, client)
	if err != nil {
		return
	}
	switch a.State {
	case "matching_tcp_observations", "no_matching_tcp_observations":
		for i := range ends {
			members[i].PeerState = a.State
		}
	}
}

type ConnectionHealth struct {
	Application string `json:"application"`
	Endpoint    string `json:"endpoint"`
	Overlay     string `json:"overlay"`
	Public      string `json:"public"`
}
