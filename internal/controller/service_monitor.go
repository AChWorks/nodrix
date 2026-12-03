package controller

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// MonitoringPath selects independent exact directed-route observations.
// Per direction, a caller may supply an external observation, an exact
// retained reference or request a qualified retained head. None proves
// that the workload used that route.
type MonitoringPath struct {
	Pair                         evidence.NativeL3Pair
	Forward, Reverse             *evidence.ManagedRouteEvidence
	ForwardRef, ReverseRef       *SourceObservationQuery
	SelectForward, SelectReverse bool
}

// ExactPeerQuery retains separately addressed observations even when a
// restart or legacy collector makes a retained head incomparable.
type ExactPeerQuery struct {
	Server, Client SourceObservationQuery
}
type ExactPeerAssessment struct {
	Query                    ExactPeerQuery
	Server, Client           *RuntimeObservationHealth
	ServerState, ClientState string
	Assessment               evidence.PeerAssessment
}

type BackhaulMonitoringQuery struct {
	Intent                                        evidence.BackhaulServiceIntent
	ManagementMaxAge, SourceMaxAge, ReceiptMaxAge time.Duration
	// Explicit exact node resource publications, not latest by wall/receipt
	// order. Optional because collection/admission may be disabled or partial.
	NodeResources []SourceObservationQuery
	Links         []evidence.RuntimeExpectation
	Path          *MonitoringPath
	ExactPeer     *ExactPeerQuery
	RelatedProbes *ProbeQuery
}

type MonitoredNode struct {
	Management    evidence.ManagementHealth
	Resources     *SourceObservationAssessment
	ResourceQuery *SourceObservationQuery
	ResourceState string
	Runtime       RuntimeSelection
}

// ExactRouteSource retains the original publication, not a substitute
// selected by receipt order. Freshness and local route assessment remain
// independent. Even a recent exact source is not proof of current selection.
type ExactRouteSource struct {
	Query       SourceObservationQuery
	State       string
	Observation *SourceObservationAssessment
}
type MonitoredPath struct {
	Routes                             evidence.PairRouteAssessment
	Control                            evidence.BackhaulControlDependency
	ForwardSource, ReverseSource       *ExactRouteSource
	ForwardSelection, ReverseSelection *RetainedRouteSelection
}

// BackhaulMonitoringReport is a compositional read, not a global snapshot
// or a health vote. Independent store reads preserve their own times and
// exact sources. Runtime, control sockets, management and workload remain
// distinct, including when they disagree.
type BackhaulMonitoringReport struct {
	Scope                                             evidence.ServiceScope
	Server, Client                                    MonitoredNode
	Links                                             []RuntimeSelection
	Peer                                              evidence.PeerAssessment
	SelectedRecentPeerState, SelectedRecentPeerReason string
	Service                                           evidence.ServiceWorkloadAssessment
	Path                                              *MonitoredPath
	Consistency, ContinuityState                      string
	ExactPeer                                         *ExactPeerAssessment
	RelatedProbes                                     *ProbePage
}

func (q BackhaulMonitoringQuery) validate(epoch string) (evidence.ServiceScope, error) {
	scope, err := q.Intent.Scope()
	if err != nil {
		return scope, err
	}
	if scope.Server.Epoch != epoch || q.ManagementMaxAge <= 0 || q.SourceMaxAge <= 0 || q.ReceiptMaxAge <= 0 {
		return scope, errors.New("current epoch and explicit positive freshness policies required")
	}
	inScope := func(node, ep string) bool {
		return ep == epoch && (node == scope.Server.Node || node == scope.Client.Node)
	}
	if q.ExactPeer != nil {
		for _, v := range []struct {
			q SourceObservationQuery
			e evidence.RuntimeExpectation
		}{
			{q.ExactPeer.Server, scope.Server}, {q.ExactPeer.Client, scope.Client},
		} {
			if v.q.Node != v.e.Node || v.q.Epoch != v.e.Epoch || v.q.Resource != v.e.Resource ||
				!protocol.ValidID(v.q.Stream) || v.q.Sequence <= 0 || !protocol.ValidDigest(v.q.PayloadSHA256) {
				return scope, errors.New("exact peer publication must match its monitored runtime scope")
			}
		}
	}
	nodes := map[string]bool{}
	for _, v := range q.NodeResources {
		if !inScope(v.Node, v.Epoch) || v.Resource != protocol.TelemetryNodeResource ||
			!protocol.ValidID(v.Stream) || v.Sequence <= 0 || !protocol.ValidDigest(v.PayloadSHA256) || nodes[v.Node] {
			return scope, errors.New("exact nonduplicated node resource publication within service scope required")
		}
		nodes[v.Node] = true
	}
	links := map[[2]string]bool{}
	for _, v := range q.Links {
		key := [2]string{v.Node, v.Resource}
		if !inScope(v.Node, v.Epoch) || v.Validate() != nil || protocol.TelemetryKind(v.Resource) != protocol.TelemetrySTL || links[key] {
			return scope, errors.New("exact nonduplicated link runtime expectation within service scope required")
		}
		links[key] = true
	}
	if p := q.Path; p != nil {
		if err := p.Pair.Validate(); err != nil {
			return scope, err
		}
		if !inScope(p.Pair.AtoB.Node.Node, p.Pair.AtoB.Node.Epoch) || !inScope(p.Pair.BtoA.Node.Node, p.Pair.BtoA.Node.Epoch) {
			return scope, errors.New("native pair does not match service node scope")
		}
		for _, direction := range []struct {
			ref            *SourceObservationQuery
			inline         *evidence.ManagedRouteEvidence
			intent         evidence.DirectedRouteIntent
			selectRetained bool
		}{{p.ForwardRef, p.Forward, p.Pair.AtoB, p.SelectForward}, {p.ReverseRef, p.Reverse, p.Pair.BtoA, p.SelectReverse}} {
			if direction.selectRetained && (direction.ref != nil || direction.inline != nil) {
				return scope, errors.New("retained selection cannot replace an explicit route observation")
			}
			if ref := direction.ref; ref != nil {
				if direction.inline != nil || ref.Node != direction.intent.Node.Node ||
					ref.Epoch != direction.intent.Node.Epoch || ref.Resource != direction.intent.Resource.Key() ||
					!protocol.ValidID(ref.Stream) || ref.Sequence <= 0 || !protocol.ValidDigest(ref.PayloadSHA256) {
					return scope, errors.New("one exact retained route reference or external observation per matching direction required")
				}
			}
		}
	}
	return scope, nil
}

func selectedBackhaul(v RuntimeSelection) *evidence.ManagedBackhaulEvidence {
	if v.Candidate == nil {
		return nil
	}
	got, ok := v.Candidate.Observation.(evidence.ManagedBackhaulEvidence)
	if !ok {
		return nil
	}
	return &got
}
func recentSelected(v RuntimeSelection) bool {
	return v.State == "unique_retained" && v.Candidate != nil &&
		v.NodeEnrolled && !v.NodeRevoked && v.Candidate.Source.State == "recent"
}

// ReadBackhaulMonitoring consumes existing exact sources on demand. It
// adds no writer lock, collector, network probe, history store, public
// endpoint or effect admission. The caller owns the context budget and
// the trusted workload capture. A partially completed read is returned
// with its error, never silently converted to a healthy or empty report.
func (s *Store) ReadBackhaulMonitoring(ctx context.Context, q BackhaulMonitoringQuery, capture *evidence.PairedServiceCapture) (BackhaulMonitoringReport, error) {
	scope, err := q.validate(s.epoch)
	if err != nil {
		return BackhaulMonitoringReport{}, diagnostic.Known("service_monitor.validate", "validation", err)
	}
	out := BackhaulMonitoringReport{Scope: scope, Consistency: "independent_reads", ContinuityState: "unmeasured",
		SelectedRecentPeerState: "unknown", SelectedRecentPeerReason: "retained_peer_selection_unqualified",
		Links: []RuntimeSelection{}}
	out.Server.ResourceState, out.Client.ResourceState = "unmeasured", "unmeasured"
	out.Service, err = q.Intent.AssessPairedService(capture)
	if err != nil {
		return out, diagnostic.Wrap("service_monitor.workload", err)
	}
	out.Peer, err = q.Intent.AssessPeers(nil, nil)
	if err != nil {
		return out, diagnostic.Wrap("service_monitor.peer", err)
	}
	if p := q.Path; p != nil {
		r, err := p.Pair.AssessRoutes(p.Forward, p.Reverse)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.routes", err)
		}
		path := &MonitoredPath{Routes: r}
		for _, d := range []struct {
			intent         evidence.DirectedRouteIntent
			ref            *SourceObservationQuery
			selectRetained bool
			assessment     *evidence.DirectionAssessment
			source         **ExactRouteSource
			selection      **RetainedRouteSelection
			stage          string
		}{
			{p.Pair.AtoB, p.ForwardRef, p.SelectForward, &path.Routes.AtoB, &path.ForwardSource, &path.ForwardSelection, "service_monitor.forward_route"},
			{p.Pair.BtoA, p.ReverseRef, p.SelectReverse, &path.Routes.BtoA, &path.ReverseSource, &path.ReverseSelection, "service_monitor.reverse_route"},
		} {
			switch {
			case d.ref != nil:
				*d.assessment, *d.source, err = s.readExactRoute(ctx, d.intent, *d.ref, q.SourceMaxAge, q.ReceiptMaxAge)
			case d.selectRetained:
				var selected RetainedRouteSelection
				selected, err = s.ReadRouteSelection(ctx, d.intent, q.SourceMaxAge, q.ReceiptMaxAge)
				if err == nil {
					*d.selection = &selected
					// Keep partial/ambiguous history distinct from the
					// independently inspectable historical candidate.
					if selected.State == "unique_retained" {
						*d.assessment = selected.CandidateAssessment
					} else {
						*d.assessment = evidence.DirectionAssessment{State: "unknown", Reason: selected.Reason}
					}
				}
			}
			if err != nil {
				return out, diagnostic.Wrap(d.stage, err)
			}
		}
		b, err := p.Pair.BackhaulControl(
			evidence.BackhaulControlEnd{Node: q.Intent.Server.Node, Resource: q.Intent.Server.Resource},
			evidence.BackhaulControlEnd{Node: q.Intent.Client.Node, Resource: q.Intent.Client.Resource})
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.control_dependency", err)
		}
		path.Control = b
		out.Path = path
	}
	for _, v := range []struct {
		e    evidence.RuntimeExpectation
		node *MonitoredNode
	}{{scope.Server, &out.Server}, {scope.Client, &out.Client}} {
		v.node.Management, err = s.ReadManagementHealth(ctx, v.e.Node, q.ManagementMaxAge)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.management", err)
		}
		v.node.Runtime, err = s.ReadRuntimeSelection(ctx, v.e, q.SourceMaxAge, q.ReceiptMaxAge)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.runtime", err)
		}
	}
	out.Peer, err = q.Intent.AssessPeers(selectedBackhaul(out.Server.Runtime), selectedBackhaul(out.Client.Runtime))
	if err != nil {
		return out, diagnostic.Wrap("service_monitor.peer", err)
	}
	if recentSelected(out.Server.Runtime) && recentSelected(out.Client.Runtime) {
		out.SelectedRecentPeerState, out.SelectedRecentPeerReason = out.Peer.State, out.Peer.Reason
	}
	if v := q.ExactPeer; v != nil {
		read := func(ref SourceObservationQuery, e evidence.RuntimeExpectation, selection RuntimeSelection) (*RuntimeObservationHealth, string, error) {
			if selection.Candidate != nil && selection.Candidate.Query == ref {
				return selection.Candidate, "exact_retained", nil
			}
			got, err := s.ReadRuntimeObservationHealth(ctx, e, ref, q.SourceMaxAge, q.ReceiptMaxAge)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, "exact_not_retained", nil
			}
			if err != nil {
				return nil, "unknown", err
			}
			return &got, "exact_retained", nil
		}
		ex := ExactPeerAssessment{Query: *v}
		ex.Server, ex.ServerState, err = read(v.Server, scope.Server, out.Server.Runtime)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.exact_server", err)
		}
		ex.Client, ex.ClientState, err = read(v.Client, scope.Client, out.Client.Runtime)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.exact_client", err)
		}
		exact := func(h *RuntimeObservationHealth) (*evidence.ManagedBackhaulEvidence, error) {
			if h == nil {
				return nil, nil
			}
			sample, ok := h.Observation.(evidence.ManagedBackhaulEvidence)
			if !ok {
				return nil, diagnostic.Known("service_monitor.exact_peer", "integrity", errors.New("unexpected exact runtime observation type"))
			}
			return &sample, nil
		}
		server, err := exact(ex.Server)
		if err != nil {
			return out, err
		}
		client, err := exact(ex.Client)
		if err != nil {
			return out, err
		}
		ex.Assessment, err = q.Intent.AssessPeers(server, client)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.exact_peer", err)
		}
		if server == nil || client == nil {
			ex.Assessment.State, ex.Assessment.Reason = "unknown", "requested_exact_peer_observation_not_retained"
		}
		out.ExactPeer = &ex
	}
	for _, v := range q.NodeResources {
		node := &out.Client
		if v.Node == scope.Server.Node {
			node = &out.Server
		}
		node.ResourceQuery = &v
		r, err := s.ReadSourceObservation(ctx, v, q.SourceMaxAge, q.ReceiptMaxAge)
		if errors.Is(err, pgx.ErrNoRows) {
			// Absence does not prove pruning, non-delivery or loss.
			node.ResourceState = "exact_not_retained"
			continue
		}
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.node_resources", err)
		}
		node.Resources, node.ResourceState = &r, "exact_retained"
	}
	for _, v := range q.Links {
		r, err := s.ReadRuntimeSelection(ctx, v, q.SourceMaxAge, q.ReceiptMaxAge)
		if err != nil {
			return out, diagnostic.Wrap("service_monitor.link_runtime", err)
		}
		out.Links = append(out.Links, r)
	}
	if q.RelatedProbes != nil {
		composition := ProbeAssociationScope{
			Service:      &protocol.ProbeObjectRef{ID: scope.ID, Revision: strconv.FormatUint(scope.Revision, 10)},
			Dependencies: []protocol.ProbeDependency{evidence.DependencyFor(scope.Server), evidence.DependencyFor(scope.Client)},
		}
		for _, v := range q.Links {
			composition.Dependencies = append(composition.Dependencies, evidence.DependencyFor(v))
		}
		if q.Path != nil {
			composition.Path = &protocol.ProbeObjectRef{ID: q.Path.Pair.ID, Revision: strconv.FormatUint(q.Path.Pair.Revision, 10)}
			for _, r := range []evidence.DirectedRouteIntent{q.Path.Pair.AtoB, q.Path.Pair.BtoA} {
				raw, _ := json.Marshal(r.Resource)
				composition.Dependencies = append(composition.Dependencies, protocol.ProbeDependency{Node: r.Node.Node, Epoch: r.Node.Epoch, Resource: r.Resource.Key(), Fence: r.Fence, SpecSHA256: protocol.Digest(raw)})
			}
		}
		query := *q.RelatedProbes
		query.Policy = DiscoveryPolicy{SourceMaxAge: q.SourceMaxAge, ReceiptMaxAge: q.ReceiptMaxAge, ContactMaxAge: q.ManagementMaxAge}
		page, e := s.ReadAssociatedProbes(ctx, query, composition)
		if e != nil {
			return out, diagnostic.Wrap("service_monitor.related_probes", e)
		}
		out.RelatedProbes = &page
	}
	return out, ctx.Err()
}

func (s *Store) readExactRoute(ctx context.Context, intent evidence.DirectedRouteIntent, q SourceObservationQuery, sourceMaxAge, receiptMaxAge time.Duration) (evidence.DirectionAssessment, *ExactRouteSource, error) {
	out := &ExactRouteSource{Query: q, State: "unknown"}
	v, err := s.ReadSourceObservation(ctx, q, sourceMaxAge, receiptMaxAge)
	if errors.Is(err, pgx.ErrNoRows) {
		out.State = "exact_not_retained"
		return evidence.DirectionAssessment{State: "unknown", Reason: "requested_exact_route_observation_not_retained"}, out, nil
	}
	if err != nil {
		return evidence.DirectionAssessment{}, out, err
	}
	sample, ok := v.Observation.(evidence.ManagedRouteEvidence)
	if !ok {
		return evidence.DirectionAssessment{}, out, diagnostic.Known("service_monitor.route_type", "integrity", errors.New("unexpected exact route observation type"))
	}
	out.Observation, out.State = &v, "exact_retained"
	assessment, err := intent.AssessRetainedRoute(&sample)
	return assessment, out, err
}
