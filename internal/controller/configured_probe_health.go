package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ConfiguredProbeHealth assesses an exact configured probe, not a host,
// service or path health vote. The configuration, contact, and retained
// measurement use one database snapshot. Report freshness is receipt
// freshness; source freshness belongs to the measurement separately.
type ConfiguredProbeHealth struct {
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
}

func (s *Store) ReadConfiguredProbeHealth(ctx context.Context, node, id string, p DiscoveryPolicy) (ConfiguredProbeHealth, error) {
	if !protocol.ValidID(node) || !protocol.ValidID(id) || !validDiscoveryPolicy(p) {
		return ConfiguredProbeHealth{}, errHistoryQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return ConfiguredProbeHealth{}, err
	}
	defer tx.Rollback(ctx)
	resource := protocol.TelemetryProbePrefix + id
	rows, err := readProbeDefinitionRows(ctx, tx, node, s.writerGeneration, resource, "", "", "", 1)
	if err != nil {
		return ConfiguredProbeHealth{}, diagnostic.Wrap("probe_health.definition", err)
	}
	if len(rows) != 1 {
		return ConfiguredProbeHealth{}, diagnostic.Known("probe_health.node", "validation", errHistoryQuery)
	}
	v := rows[0]
	out := ConfiguredProbeHealth{Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ID: id, AsOf: at, Policy: p, Configuration: v.Actual}
	inv := protocol.NodeInventory{Node: node}
	var currentWriter bool
	if err = tx.QueryRow(ctx, "SELECT enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END,EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$2) FROM nodes WHERE id=$1", node, s.writerGeneration).Scan(&inv.Enrolled, &inv.Revoked, &inv.LastSeen, &currentWriter); err != nil {
		return out, diagnostic.Wrap("probe_health.contact", err)
	}
	out.Management, err = evidence.AssessManagementContact(inv, s.epoch, at, p.ContactMaxAge)
	if err != nil {
		return out, err
	}
	var reported time.Time
	if v.ReportAt != nil {
		reported = *v.ReportAt
	}
	out.CatalogReceipt, err = evidence.AssessReceiptFreshness(reported, at, p.ReceiptMaxAge)
	if err != nil {
		return out, err
	}
	if v.Actual != nil && v.Actual.Validate() != nil {
		return out, diagnostic.Known("probe_health.definition", "integrity", errors.New("invalid retained probe configuration"))
	}
	out.ConfigurationState, out.ConfigurationReason = configuredProbeState(v, out.Management.State, out.CatalogReceipt.State)
	if !currentWriter {
		out.ConfigurationState, out.ConfigurationReason = "unknown", "controller_writer_changed"
	}
	out.State, out.Reason = "unknown", out.ConfigurationReason
	// No need to traverse historical measurements for an absent, paused,
	// conflicting or unqualified configuration. The existing retained
	// history endpoint remains available independently.
	if out.ConfigurationState == "scheduled" {
		scope := retainedScope{node, s.epoch, resource}
		def := v.Actual.Effective
		composition, e := readProbeComposition(ctx, tx, at, s.epoch, s.writerGeneration, def.Spec)
		if e != nil {
			return out, e
		}
		out.Composition = &composition
		selected, e := readRetainedSelections[evidence.ProbeEvidence](ctx, s, tx, at, []retainedScope{scope}, p.SourceMaxAge, p.ReceiptMaxAge)
		if e != nil {
			return out, e
		}
		probe := probeReport(scope, selected[0].selection, selected[0].candidate)
		out.RetainedProbe = &probe
		out.State, out.Reason = classifyConfiguredProbe(v.Actual, probe)
	}
	if err = tx.Commit(ctx); err != nil {
		return out, diagnostic.Wrap("probe_health.snapshot", err)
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

func classifyConfiguredProbe(c *protocol.ProbeConfiguration, p ProbeReport) (string, string) {
	if !p.Qualified || p.Observation == nil {
		return "unknown", "measurement_unqualified"
	}
	v := p.Observation
	if c == nil || c.Effective == nil || v.ConfigurationOrigin != c.EffectiveOrigin() ||
		v.ConfigurationRevision != c.EffectiveRevision() || v.SpecSHA256 != c.Effective.Spec.Revision() {
		return "unknown", "measurement_configuration_mismatch"
	}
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
