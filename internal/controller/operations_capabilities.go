package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// DiscoveryPolicy defines advisory freshness windows, never an admission rule.
// Defaults are read-view convenience; operators may select any positive duration.
type DiscoveryPolicy struct {
	SourceMaxAge  time.Duration
	ReceiptMaxAge time.Duration
	ContactMaxAge time.Duration
}

func DefaultDiscoveryPolicy() DiscoveryPolicy {
	return DiscoveryPolicy{15 * time.Minute, 15 * time.Minute, 2 * time.Minute}
}

// DiscoveryPolicy is the Controller's default for management contact and
// listener readiness. A per-read override must never change relay selection.
func (s *Store) DiscoveryPolicy() DiscoveryPolicy {
	p := DefaultDiscoveryPolicy()
	p.ContactMaxAge = time.Duration(s.operatingDefaults().ContactAgeSeconds) * time.Second
	return p
}

func (s *Store) ParseDiscoveryPolicy(raw string) (DiscoveryPolicy, error) {
	p := s.DiscoveryPolicy()
	values, err := historyValues(raw, "source_age", "receipt_age", "contact_age")
	if err != nil {
		return p, err
	}
	for key, target := range map[string]*time.Duration{"source_age": &p.SourceMaxAge, "receipt_age": &p.ReceiptMaxAge, "contact_age": &p.ContactMaxAge} {
		if values.Has(key) {
			v, err := time.ParseDuration(values.Get(key))
			if err != nil || v <= 0 {
				return p, errHistoryQuery
			}
			*target = v
		}
	}
	return p, nil
}

// NodeDiscovery keeps separately evaluated management contact and retained
// discovery evidence distinct. A report, including a unique recent report,
// is not a running-process, peer reachability or workload readiness verdict.
type NodeDiscovery struct {
	Node       string
	Epoch      string
	Policy     DiscoveryPolicy
	Management evidence.ManagementHealth
	Selection  RetainedSelection
	Report     *evidence.CapabilityEvidence
	Reference  *CounterObservationRef
	Source     *evidence.SourceFreshness
	Receipt    *evidence.ReceiptFreshness
}

func (s *Store) ReadNodeDiscovery(ctx context.Context, node string, p DiscoveryPolicy) (NodeDiscovery, error) {
	if !protocol.ValidID(node) || p.SourceMaxAge <= 0 || p.ReceiptMaxAge <= 0 || p.ContactMaxAge <= 0 {
		return NodeDiscovery{}, errHistoryQuery
	}
	m, err := s.ReadManagementHealth(ctx, node, p.ContactMaxAge)
	if err != nil {
		return NodeDiscovery{}, err
	}
	selection, candidate, err := readRetainedSelection[evidence.CapabilityEvidence](ctx, s, retainedScope{node, s.epoch, protocol.TelemetryCapabilityResource}, p.SourceMaxAge, p.ReceiptMaxAge)
	if err != nil {
		return NodeDiscovery{}, err
	}
	out := NodeDiscovery{Node: node, Epoch: s.epoch, Policy: p, Management: m, Selection: selection}
	if candidate != nil {
		report := candidate.Observation.(evidence.CapabilityEvidence)
		out.Report = &report
		out.Reference = &candidate.Reference
		out.Source = &candidate.Source
		out.Receipt = &candidate.Receipt
	}
	return out, nil
}
