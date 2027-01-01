package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ConfiguredProbeHealth assesses an exact configured probe, not a host,
// service or path health vote. The configuration, contact, and retained
// measurement use one database snapshot. Report freshness is receipt
// freshness; source freshness belongs to the measurement separately.
type ConfiguredProbeHealth struct {
	binding                                 *probeBinding
	Node, Epoch, WriterGeneration, ID       string
	AsOf                                    time.Time
	Policy                                  DiscoveryPolicy
	Management                              evidence.ManagementHealth
	CatalogReceipt                          evidence.ReceiptFreshness
	ConfigurationState, ConfigurationReason string
	Configuration                           *protocol.ProbeConfiguration `json:",omitempty"`
	Composition                             *ProbeCompositionReport      `json:",omitempty"`
	RetainedProbe                           *ProbeReport                 `json:",omitempty"`
	State, Reason                           string
	position                                *runtimePosition
}

// A single read and selected-set reads share exactly the same qualification
// and retained-evidence path. The set may preserve a missing node as an
// unknown source; the existing single-node API retains its validation error.
type configuredProbeKey struct{ Node, ID string }

func (s *Store) ReadConfiguredProbeHealth(ctx context.Context, node, id string, p DiscoveryPolicy) (ConfiguredProbeHealth, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(id) || !validDiscoveryPolicy(p) {
		return ConfiguredProbeHealth{}, errHistoryQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return ConfiguredProbeHealth{}, err
	}
	defer tx.Rollback(ctx)
	values, err := s.readConfiguredProbeHealth(ctx, tx, at, []configuredProbeKey{{node, id}}, p, nil)
	if err != nil {
		return ConfiguredProbeHealth{}, err
	}
	out := values[0]
	if out.ConfigurationReason == "node_unknown" {
		return out, errHistoryQuery
	}
	if err = tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("probe_health.snapshot", err)
	}
	return out, ctx.Err()
}

// All selected definitions, contact timestamps, dependencies and retained
// candidates are read within the caller's single repeatable-read snapshot.
// Never substitute a missing or ambiguous scope with an older success.
func (s *Store) readConfiguredProbeHealth(ctx context.Context, tx pgx.Tx, at time.Time, keys []configuredProbeKey, p DiscoveryPolicy, matchesSelection func(int, *protocol.ProbeConfiguration, *probeBinding) bool) ([]ConfiguredProbeHealth, error) {
	out := make([]ConfiguredProbeHealth, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	nodes, resources := make([]string, len(keys)), make([]string, len(keys))
	for i, k := range keys {
		nodes[i], resources[i] = k.Node, protocol.TelemetryProbePrefix+k.ID
	}
	var currentWriter bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$1)", s.writerGeneration).Scan(&currentWriter); err != nil {
		return nil, diagnostic.Wrap("probe_health.writer", err)
	}
	rows, err := queryProbeDefinitionRows(ctx, tx, selectedProbeDefinitionRowsSQL, nodes, s.writerGeneration, resources)
	if err != nil {
		return nil, diagnostic.Wrap("probe_health.definition", err)
	}
	definitions := make(map[configuredProbeKey]ProbeDefinitionRow, len(rows))
	for _, v := range rows {
		k := configuredProbeKey{v.Node, v.ID}
		if _, exists := definitions[k]; exists {
			return nil, diagnostic.Known("probe_health.definition_duplicate", "integrity", errors.New("duplicate retained definition"))
		}
		definitions[k] = v
	}
	contacts, err := tx.Query(ctx, "SELECT id,enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END FROM nodes WHERE id=ANY($1::text[])", nodes, s.writerGeneration)
	if err != nil {
		return nil, diagnostic.Wrap("probe_health.contact", err)
	}
	management := map[string]evidence.ManagementHealth{}
	for contacts.Next() {
		var inv protocol.NodeInventory
		if err = contacts.Scan(&inv.Node, &inv.Enrolled, &inv.Revoked, &inv.LastSeen); err != nil {
			contacts.Close()
			return nil, diagnostic.Wrap("probe_health.contact", err)
		}
		v, e := evidence.AssessManagementContact(inv, s.epoch, at, p.ContactMaxAge)
		if e != nil {
			contacts.Close()
			return nil, e
		}
		management[inv.Node] = v
	}
	contacts.Close()
	if err = contacts.Err(); err != nil {
		return nil, diagnostic.Wrap("probe_health.contact", err)
	}
	var scopes []retainedScope
	var eligible []int
	var deps []protocol.ProbeDependency
	seenDeps := map[protocol.ProbeDependency]bool{}
	for i, k := range keys {
		v, exists := definitions[k]
		m, known := management[k.Node]
		report := ConfiguredProbeHealth{binding: v.binding, Node: k.Node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ID: k.ID, AsOf: at, Policy: p, Management: m, Configuration: v.Actual}
		if !known {
			report.Management = evidence.ManagementHealth{Node: k.Node, Epoch: s.epoch, EvaluatedAt: at, MaxAge: p.ContactMaxAge, State: "unknown", Reason: "node_unknown"}
		}
		var reported time.Time
		if v.ReportAt != nil {
			reported = *v.ReportAt
		}
		report.CatalogReceipt, err = evidence.AssessReceiptFreshness(reported, at, p.ReceiptMaxAge)
		if err != nil {
			return nil, err
		}
		if known != exists {
			return nil, diagnostic.Known("probe_health.scope", "integrity", errors.New("inconsistent definition and contact scope"))
		}
		if v.Actual != nil && (v.Actual.ID != k.ID || v.Actual.Validate() != nil) {
			return nil, diagnostic.Known("probe_health.definition", "integrity", errors.New("invalid retained probe configuration"))
		}
		report.ConfigurationState, report.ConfigurationReason = configuredProbeState(v, report.Management.State, report.CatalogReceipt.State)
		if !known {
			report.ConfigurationState, report.ConfigurationReason = "unknown", "node_unknown"
		} else if !currentWriter {
			report.ConfigurationState, report.ConfigurationReason = "unknown", "controller_writer_changed"
		}
		report.State, report.Reason = "unknown", report.ConfigurationReason
		out[i] = report
		// Preserve missing/paused/unqualified source rows without scanning
		// historical data which cannot qualify under that configuration.
		if report.ConfigurationState != "scheduled" {
			continue
		}
		// A changed selection must not trigger history reads for a different
		// configuration or unrelated declared service/native scope.
		if matchesSelection != nil && !matchesSelection(i, v.Actual, v.binding) {
			out[i].Reason = "measurement_not_selected"
			continue
		}
		eligible = append(eligible, i)
		scopes = append(scopes, retainedScope{k.Node, s.epoch, resources[i]})
		for _, d := range v.Actual.Effective.Spec.NativeDependencies() {
			if !seenDeps[d] {
				seenDeps[d] = true
				deps = append(deps, d)
			}
		}
	}
	components, err := readProbeComponents(ctx, tx, s.epoch, s.writerGeneration, deps)
	if err != nil {
		return nil, err
	}
	selected, err := readRetainedSelections[evidence.ProbeEvidence](ctx, s, tx, at, scopes, p.SourceMaxAge, p.ReceiptMaxAge)
	if err != nil {
		return nil, err
	}
	for n, i := range eligible {
		v := &out[i]
		composition, e := composeProbe(at, v.Configuration.Effective.Spec, components)
		if e != nil {
			return nil, e
		}
		v.Composition = &composition
		probe := probeReport(scopes[n], selected[n].selection, selected[n].candidate)
		v.RetainedProbe = &probe
		v.position = selected[n].position
		v.State, v.Reason = classifyConfiguredProbe(v.Configuration, probe)
	}
	return out, ctx.Err()
}

// Reported and verified records remain independent. A recent but older
// catalog cannot override a newer verified management revision. A local
// configuration with no authority row is a supported independent case.
func configuredProbeState(v ProbeDefinitionRow, contact, receipt string) (string, string) {
	switch {
	case !v.Active:
		return "unknown", "node_not_currently_admitted"
	case contact != "recent":
		return "unknown", "management_contact_unqualified"
	case receipt != "recent":
		return "unknown", "catalog_receipt_unqualified"
	case v.ReportKnown == nil || !*v.ReportKnown:
		return "unknown", "catalog_unavailable"
	case v.Actual == nil:
		if record := v.currentRecord(); record != nil && record.Present {
			return "unknown", "verified_configuration_not_reported"
		}
		return "not_reported", "probe_not_in_reported_catalog"
	}
	c := v.Actual
	if c.Fence != v.Fence || c.LocalAuthority != v.LocalAuthority {
		return "unknown", "configuration_authority_changed"
	}
	if c.State == "conflict" {
		return "unknown", "configuration_conflict"
	}
	if c.State == "unavailable" {
		return "unknown", "configuration_unavailable"
	}
	if r := v.currentRecord(); r != nil {
		if c.Revision != r.Revision || (c.Effective != nil) != r.Present ||
			(r.Present && c.Effective.Digest() != r.Definition.Digest()) {
			return "unknown", "verified_configuration_differs"
		}
	} else if c.State == "managed" && !v.LocalAuthority {
		return "unknown", "managed_revision_unverified"
	}
	if c.Effective == nil {
		return "not_configured", "configuration_" + c.State
	}
	if c.Effective.Paused {
		return "paused", "schedule_paused"
	}
	if !c.ScheduledCollection {
		return "not_collecting", "scheduled_collection_unavailable"
	}
	return "scheduled", "reported_scheduled_configuration"
}

// Compute once per selected definition when checking a sequence of attempts.
type probeDefinitionKey struct{ origin, revision, spec string }

func definitionKey(c *protocol.ProbeConfiguration) probeDefinitionKey {
	if c == nil || c.Effective == nil {
		return probeDefinitionKey{}
	}
	return probeDefinitionKey{c.EffectiveOrigin(), c.EffectiveRevision(), c.Effective.Spec.Revision()}
}

func (k probeDefinitionKey) matches(o *evidence.ProbeEvidence) bool {
	return o != nil && k.spec != "" && o.ConfigurationOrigin == k.origin && o.ConfigurationRevision == k.revision && o.SpecSHA256 == k.spec
}

func sameProbeDefinition(c *protocol.ProbeConfiguration, o *evidence.ProbeEvidence) bool {
	return o != nil && definitionKey(c).matches(o)
}

func classifyConfiguredProbe(c *protocol.ProbeConfiguration, p ProbeReport) (string, string) {
	if !p.Qualified || p.Observation == nil {
		return "unknown", "measurement_unqualified"
	}
	v := p.Observation
	if !sameProbeDefinition(c, v) {
		return "unknown", "measurement_configuration_mismatch"
	}
	return classifyProbeOutcome(*v)
}

// Shared endpoint outcome vocabulary. The caller qualifies freshness
// and revision separately, according to the current or historical read.
func classifyProbeOutcome(v evidence.ProbeEvidence) (string, string) {
	switch v.Outcome {
	case "success":
		return "response_observed", v.Reason
	case "refused", "unexpected_response":
		return "response_issue_observed", v.Reason
	case "timeout", "no_reply":
		return "response_unconfirmed", v.Reason
	default:
		return "unknown", "measurement_acquisition_" + v.Outcome
	}
}
