package controller

import (
	"context"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// MonitoringRates is an on-demand exact-resource presentation projection.
// One snapshot binds the selected receipt page and the full retained
// resource source. It does not expose node-wide stream metadata, compute
// live health, or require a new access operation. The selected anchor
// chooses a historical clock domain, never the current native identity.
type MonitoringRates struct {
	Page                    TelemetryHistoryPage
	AsOf                    time.Time
	Resource, State, Anchor string
	Rows                    []MonitoringRateRow
}

type MonitoringRateInterval[T any] struct {
	From               *CounterObservationRef
	Elapsed            *evidence.ElapsedBounds
	Reading            *T
	Reason             string
	WallClockRegressed bool
}

type MonitoringRateRow struct {
	To                                 CounterObservationRef
	CPU                                *MonitoringRateInterval[evidence.CPUUtilization]
	Network                            *MonitoringRateInterval[[]evidence.NodeInterfaceRates]
	Link                               *MonitoringRateInterval[evidence.LinkCounterInterval]
	LinkIdentity, LinkPreviousIdentity *MonitoringLinkIdentity
}

// MonitoringLinkIdentity binds each endpoint of an interval to native intent.
// It is not a health or freshness assertion.
type MonitoringLinkIdentity struct {
	Node, Epoch, Resource, SpecSHA256 string
	Fence                             *int64
}

func monitoringLinkIdentity(v evidence.ManagedLinkEvidence) *MonitoringLinkIdentity {
	return &MonitoringLinkIdentity{Node: v.Node, Epoch: v.Epoch, Resource: v.Resource, SpecSHA256: v.SpecSHA256, Fence: v.Fence}
}

func MonitoringRateAnchor(row TelemetryHistoryRow) string {
	return fmt.Sprintf("%s/%d/%s", row.Stream, row.Sequence, row.PayloadSHA256)
}

func (s *Store) ReadMonitoringRates(ctx context.Context, node, raw, anchor string) (MonitoringRates, error) {
	return s.readMonitoringRates(ctx, node, raw, anchor, nil)
}

func (h *HumanAccess) ReadMonitoringRates(ctx context.Context, session HumanAccessSession, node, raw, anchor string) (MonitoringRates, error) {
	return h.store.readMonitoringRates(ctx, node, raw, anchor, &session)
}

func (s *Store) readMonitoringRates(ctx context.Context, node, raw, anchor string, session *HumanAccessSession) (MonitoringRates, error) {
	var out MonitoringRates
	scope, _, _, err := parseHistory(node, s.epoch, raw)
	kind := protocol.TelemetryKind(scope.Resource)
	if err != nil || scope.Basis != "received" || scope.Stream != "" || (kind != protocol.TelemetryNode && kind != protocol.TelemetrySTL) {
		return out, ErrBrowseQuery
	}
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if session != nil {
		a, e := s.readHumanSession(ctx, tx, *session)
		if e != nil {
			return out, e
		}
		b, e := a.binding("web")
		if e != nil {
			return out, e
		}
		p := a.principal(b, nil)
		if e = p.require("history", node, scope.Resource, ""); e != nil {
			return out, e
		}
	}
	out.AsOf, out.Resource = at, scope.Resource
	out.Page, err = s.historyPageFrom(ctx, tx, node, raw)
	if err != nil {
		return MonitoringRates{}, err
	}
	if len(out.Page.Observations) == 0 {
		out.State = "no_samples"
		return out, diagnostic.Wrap("monitoring.rates.commit", tx.Commit(ctx))
	}
	selected := len(out.Page.Observations) - 1
	if scope.NewestFirst {
		selected = 0
	}
	if anchor != "" {
		selected = -1
		for i, row := range out.Page.Observations {
			if MonitoringRateAnchor(row) == anchor {
				selected = i
				break
			}
		}
		if selected < 0 {
			out.State = "anchor_unavailable"
			return out, diagnostic.Wrap("monitoring.rates.commit", tx.Commit(ctx))
		}
	}
	out.Anchor = MonitoringRateAnchor(out.Page.Observations[selected])
	if kind == protocol.TelemetryNode {
		src, e := readCounterSource[evidence.NodeResourceEvidence](ctx, s, tx, node, scope.Resource)
		if e != nil {
			return MonitoringRates{}, e
		}
		if e = tx.Commit(ctx); e != nil {
			return MonitoringRates{}, diagnostic.Wrap("monitoring.rates.commit", e)
		}
		return projectNodeMonitoringRates(ctx, out, src, scope, selected)
	}
	src, e := readCounterSource[evidence.ManagedLinkEvidence](ctx, s, tx, node, scope.Resource)
	if e != nil {
		return MonitoringRates{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return MonitoringRates{}, diagnostic.Wrap("monitoring.rates.commit", e)
	}
	return projectLinkMonitoringRates(ctx, out, src, scope, selected)
}

type monitoringRefKey struct {
	Stream   string
	Sequence int64
}

func monitoringPagePositions[T evidence.TelemetrySample](out *MonitoringRates, src evidence.RetainedSnapshot[T]) ([]int, error) {
	// Index only the displayed page. The full snapshot is already
	// owned by the analytic consumer; no second history-sized index.
	byPage := make(map[monitoringRefKey]int, len(out.Page.Observations))
	positions := make([]int, len(out.Page.Observations))
	out.Rows = make([]MonitoringRateRow, len(positions))
	for i, row := range out.Page.Observations {
		byPage[monitoringRefKey{row.Stream, row.Sequence}] = i
		positions[i] = -1
	}
	for pos := 0; pos < src.Len(); pos++ {
		ref, _ := src.Reference(pos)
		if i, ok := byPage[monitoringRefKey{ref.Stream, ref.Sequence}]; ok {
			row := out.Page.Observations[i]
			if ref.PayloadSHA256 != row.PayloadSHA256 || !ref.ReceivedAt.Equal(row.ReceivedAt) {
				return nil, diagnostic.Known("monitoring.rates.page_scope", "integrity", fmt.Errorf("history page not bound to retained source"))
			}
			positions[i] = pos
			out.Rows[i].To = ref
		}
	}
	for _, pos := range positions {
		if pos < 0 {
			return nil, diagnostic.Known("monitoring.rates.page_scope", "integrity", fmt.Errorf("history page not bound to retained source"))
		}
	}
	return positions, nil
}

func receiptInScope(t time.Time, scope historyScope) bool {
	return (scope.From.IsZero() || !t.Before(scope.From)) && (scope.Until.IsZero() || t.Before(scope.Until))
}

func rateDisposition(v evidence.SampleDisposition) string {
	if v.Domain != "selected" {
		return "outside_clock_domain"
	}
	return v.Predecessor
}

// Receipt filtering is presentation-only, after native qualification.
// Both endpoints must be in the requested receipt window, but the prior
// endpoint may lie on another page. No fabricated boundary sample.
func monitoringInterval[T any](from CounterObservationRef, elapsed *evidence.ElapsedBounds, reading *T, reason string, regressed bool, scope historyScope) *MonitoringRateInterval[T] {
	if !receiptInScope(from.ReceivedAt, scope) {
		return &MonitoringRateInterval[T]{Reason: "outside_receipt_window"}
	}
	if reason != "" {
		reading = nil
	}
	return &MonitoringRateInterval[T]{From: &from, Elapsed: elapsed, Reading: reading, Reason: reason, WallClockRegressed: regressed}
}

func projectNodeMonitoringRates(ctx context.Context, out MonitoringRates, src evidence.RetainedSnapshot[evidence.NodeResourceEvidence], scope historyScope, selected int) (MonitoringRates, error) {
	positions, err := monitoringPagePositions(&out, src)
	if err != nil {
		return MonitoringRates{}, err
	}
	anchor, _ := src.Observation(positions[selected])
	domain, ok := evidence.NodeCounterDomain(anchor)
	if !ok {
		out.State = "domain_unverified"
		return out, nil
	}
	qualified, err := evidence.QualifyNodeHistory(ctx, src, &domain)
	if err != nil {
		return MonitoringRates{}, err
	}
	analysis := qualified.Analysis()
	out.State = "historical"
	displayed := make(map[int]bool, len(positions))
	for _, pos := range positions {
		displayed[pos] = true
	}
	cpu := make(map[int]evidence.NodeCounterInterval[evidence.CPUUtilization], len(positions))
	for _, v := range analysis.CPU.Intervals {
		if displayed[v.To] {
			cpu[v.To] = v
		}
	}
	network := make(map[int]evidence.NodeCounterInterval[[]evidence.NodeInterfaceRates])
	if analysis.Network != nil {
		for _, v := range analysis.Network.Intervals {
			if displayed[v.To] {
				network[v.To] = v
			}
		}
	}
	for i, pos := range positions {
		row := &out.Rows[i]
		row.CPU = &MonitoringRateInterval[evidence.CPUUtilization]{Reason: rateDisposition(analysis.CPU.Samples[pos])}
		if v, ok := cpu[pos]; ok {
			from, _ := src.Reference(v.From)
			row.CPU = monitoringInterval(from, v.Elapsed, v.Reading, v.Exclusion, v.WallClockRegressed, scope)
		}
		row.Network = &MonitoringRateInterval[[]evidence.NodeInterfaceRates]{Reason: "interface_scope_unverified"}
		if analysis.Network != nil {
			row.Network.Reason = rateDisposition(analysis.Network.Samples[pos])
			if v, ok := network[pos]; ok {
				from, _ := src.Reference(v.From)
				row.Network = monitoringInterval(from, v.Elapsed, v.Reading, v.Exclusion, v.WallClockRegressed, scope)
			}
		}
	}
	return out, ctx.Err()
}

func projectLinkMonitoringRates(ctx context.Context, out MonitoringRates, src evidence.RetainedSnapshot[evidence.ManagedLinkEvidence], scope historyScope, selected int) (MonitoringRates, error) {
	positions, err := monitoringPagePositions(&out, src)
	if err != nil {
		return MonitoringRates{}, err
	}
	anchor, _ := src.Observation(positions[selected])
	domain, ok := evidence.LinkCounterDomain(anchor)
	if !ok {
		out.State = "domain_unverified"
		return out, nil
	}
	qualified, err := evidence.QualifyLinkHistory(ctx, src, domain)
	if err != nil {
		return MonitoringRates{}, err
	}
	analysis := qualified.Analysis()
	out.State = "historical"
	displayed := make(map[int]bool, len(positions))
	for _, pos := range positions {
		displayed[pos] = true
	}
	intervals := make(map[int]evidence.HistoricalCounterInterval, len(positions))
	for _, v := range analysis.Intervals {
		if displayed[v.To] {
			intervals[v.To] = v
		}
	}
	for i, pos := range positions {
		row := &out.Rows[i]
		if sample, ok := src.Observation(pos); ok {
			row.LinkIdentity = monitoringLinkIdentity(sample)
		}
		row.Link = &MonitoringRateInterval[evidence.LinkCounterInterval]{Reason: rateDisposition(analysis.Samples[pos])}
		if v, ok := intervals[pos]; ok {
			from, _ := src.Reference(v.From)
			row.Link = monitoringInterval(from, v.Interval.Elapsed, &v.Interval, v.RollupExclusion, v.Interval.WallClockRegressed, scope)
			if sample, ok := src.Observation(v.From); ok {
				row.LinkPreviousIdentity = monitoringLinkIdentity(sample)
			}
		}
	}
	return out, ctx.Err()
}
