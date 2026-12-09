package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// NodeRef reuses the identity context of existing managed observations.
// Epoch is the current management epoch, not an interface or boot identity.
type NodeRef struct {
	Node  string
	Epoch string
}

func (n NodeRef) valid() bool {
	return protocol.ValidID(n.Node) && protocol.ValidID(n.Epoch)
}

// DirectedRouteIntent is one native IPv4 outbound host-route selection.
// PeerLinkID is the intended receiving attachment on the other node, if
// known. It is not inferred from local LinkID equality or a selected FIB.
type DirectedRouteIntent struct {
	Node           NodeRef
	Resource       protocol.Resource
	Fence          int64
	PeerLinkID     string
	PeerAttachment *protocol.AttachmentRef `json:",omitempty"`
}

// NativeL3Pair is a bounded initial consumer of the existing native route
// adapter, not a general topology restriction. The pair revision belongs to
// its planner; it is independent of the two resource authority fences.
type NativeL3Pair struct {
	ID       string
	Revision uint64
	AtoB     DirectedRouteIntent
	BtoA     DirectedRouteIntent
}

type Direction string

const (
	AtoB Direction = "a_to_b"
	BtoA Direction = "b_to_a"
)

func (d DirectedRouteIntent) Validate() error {
	if !d.Node.valid() || d.Fence < 0 || d.Resource.Engine != "route" || d.Resource.Validate() != nil ||
		(d.PeerLinkID != "" && !protocol.ValidSTLLinkID(d.PeerLinkID)) ||
		(d.PeerAttachment != nil && (d.PeerLinkID != "" || !d.PeerAttachment.Valid())) {
		return errors.New("invalid native directed route intent")
	}
	return nil
}

// AssessRetainedRoute uses the exact native intent and requires a managed
// specification digest for a retained publication. The legacy inline
// assessment still permits a missing digest. Do not mutate retained bytes.
func (d DirectedRouteIntent) AssessRetainedRoute(sample *ManagedRouteEvidence) (DirectionAssessment, error) {
	if err := d.Validate(); err != nil {
		return DirectionAssessment{}, err
	}
	if sample != nil && sample.Reason == "" && !protocol.ValidDigest(sample.SpecSHA256) {
		copy := *sample
		copy.Reason = "route_specification_digest_unqualified"
		sample = &copy
	}
	return assessDirection(d, sample), nil
}

func (p NativeL3Pair) Validate() error {
	if !protocol.ValidID(p.ID) {
		return errors.New("invalid pair identity")
	}
	for _, d := range []DirectedRouteIntent{p.AtoB, p.BtoA} {
		if err := d.Validate(); err != nil {
			return err
		}
	}
	a, b := p.AtoB.Resource.Route, p.BtoA.Resource.Route
	if p.AtoB.Node.Node == p.BtoA.Node.Node || a.Source != b.Destination || a.Destination != b.Source {
		return errors.New("native two-node pair requires reciprocal logical endpoints")
	}
	return nil
}

func (p NativeL3Pair) directions(d Direction) (send, receive DirectedRouteIntent, err error) {
	switch d {
	case AtoB:
		return p.AtoB, p.BtoA, nil
	case BtoA:
		return p.BtoA, p.AtoB, nil
	default:
		return send, receive, errors.New("unknown pair direction")
	}
}

func (d DirectedRouteIntent) peerAttachment() protocol.AttachmentRef {
	if d.PeerAttachment != nil {
		return *d.PeerAttachment
	}
	return protocol.AttachmentRef{Engine: "stl", Instance: d.PeerLinkID}
}

func (p NativeL3Pair) topologyIntent() string {
	a, b := p.AtoB, p.BtoA
	if !a.peerAttachment().Valid() || !b.peerAttachment().Valid() {
		return "unknown"
	}
	// Same edge traversed in reverse requires both node-local attachment
	// references to match, not globally equal link IDs.
	if a.Resource.Route.Attachment() == b.peerAttachment() && b.Resource.Route.Attachment() == a.peerAttachment() {
		return "symmetric"
	}
	return "asymmetric"
}

// DirectionAssessment summarizes one matching observation, not current
// reachability or a lease. Keep the exact pair intent and original samples
// with the assessment; it is not a replacement for native diagnostics.
// No fixed freshness/skew policy is imposed.
type DirectionAssessment struct {
	State      string
	Reason     string
	StartedAt  time.Time
	ObservedAt time.Time
	UID        *int
	Context    string
	SlotState  string
	LinkDown   bool
}

type PairRouteAssessment struct {
	PairID         string
	Revision       uint64
	TopologyIntent string
	AtoB           DirectionAssessment
	BtoA           DirectionAssessment
	// Two local selections do not establish simultaneous payload, peer
	// health, session state, or permission to activate either direction.
	PayloadState string
	ControlState string
}

func (p NativeL3Pair) AssessRoutes(forward, reverse *ManagedRouteEvidence) (PairRouteAssessment, error) {
	if err := p.Validate(); err != nil {
		return PairRouteAssessment{}, err
	}
	return PairRouteAssessment{
		PairID: p.ID, Revision: p.Revision, TopologyIntent: p.topologyIntent(),
		AtoB: assessDirection(p.AtoB, forward), BtoA: assessDirection(p.BtoA, reverse),
		PayloadState: "unmeasured", ControlState: "unmeasured",
	}, nil
}

func assessDirection(want DirectedRouteIntent, got *ManagedRouteEvidence) DirectionAssessment {
	out := DirectionAssessment{State: "unknown"}
	if got == nil {
		out.Reason = "missing_observation"
		return out
	}
	route := want.Resource.Route
	if got.Node != want.Node.Node || got.Epoch != want.Node.Epoch ||
		got.Resource != want.Resource.Key() || got.Fence == nil || *got.Fence != want.Fence ||
		got.Route == nil || got.Route.Metric == nil || got.Route.Source != route.Source ||
		got.Route.Destination != route.Destination || !got.Route.ValidAttachment() ||
		got.Route.Attachment() != route.Attachment() || got.Route.LinkID != route.LinkID ||
		*got.Route.Metric != *route.Metric {
		out.Reason = "observation_identity_unverified"
		return out
	}
	// New native publications carry the exact managed Resource digest.
	// Previously supported external observations can omit it, but cannot
	// substitute a conflicting digest for the typed route/fence.
	if want.Resource.UsesTypedAttachment() && !protocol.ValidDigest(got.SpecSHA256) {
		out.Reason = "observation_specification_digest_unverified"
		return out
	}
	if got.SpecSHA256 != "" {
		raw, err := json.Marshal(want.Resource)
		if err != nil || got.SpecSHA256 != protocol.Digest(raw) {
			out.Reason = "observation_specification_digest_unverified"
			return out
		}
	}
	if got.StartedAt.IsZero() || got.ObservedAt.IsZero() || got.ObservedAt.Before(got.StartedAt) {
		out.Reason = "observation_interval_invalid"
		return out
	}
	out.StartedAt, out.ObservedAt = got.StartedAt, got.ObservedAt
	if got.Reason != "" {
		out.Reason = got.Reason
		return out
	}
	if got.Reading == nil {
		out.Reason = "route_reading_unavailable"
		return out
	}
	out.SlotState = got.Reading.SlotState
	switch got.Reading.SlotState {
	case "absent", "present_unverified":
		out.State, out.Reason = got.Reading.SlotState, got.Reading.SlotDetail
		return out
	case "verified":
	default:
		out.Reason = got.Reading.SlotDetail
		return out
	}
	s := got.Reading.Selection
	if s == nil || s.Source != route.Source || s.Destination != route.Destination || s.Context != engine.LocalIPv4FIBContext || s.UID < 0 {
		out.Reason = "lookup_context_unverified"
		return out
	}
	// The adapter owns native FIB projection and exact identity comparison.
	// Reuse its selection result, not a competing parser or effect check.
	uid := s.UID
	out.UID, out.Context, out.LinkDown = &uid, s.Context, s.LinkDown
	switch s.State {
	case "selected", "different", "unknown":
		out.State, out.Reason = s.State, s.Reason
	default:
		out.Reason = "lookup_state_unverified"
	}
	return out
}

// BackhaulControlEnd identifies an intended existing typed engine resource.
// The role is derived from its actual config, not the payload direction.
type BackhaulControlEnd struct {
	Node     NodeRef
	Resource protocol.Resource
}

type BackhaulControlDependency struct {
	PairID            string
	PairRevision      uint64
	Listener          NodeRef
	Dialer            NodeRef
	ListenerResource  string
	DialerResource    string
	Initiation        Direction
	ControlDirections []Direction
	BindingState      string
	SessionState      string
}

// BackhaulControl projects the TCP control dependency of one intended
// session. Hostname/alternate endpoint resolution and actual listener
// reachability remain unmeasured. It does not authorize or reject effects.
func (p NativeL3Pair) BackhaulControl(listener, dialer BackhaulControlEnd) (BackhaulControlDependency, error) {
	if err := p.Validate(); err != nil {
		return BackhaulControlDependency{}, err
	}
	if listener.Resource.Engine != "backhaul" || dialer.Resource.Engine != "backhaul" ||
		listener.Resource.Validate() != nil || dialer.Resource.Validate() != nil ||
		listener.Resource.Backhaul.Role != protocol.BackhaulServer || dialer.Resource.Backhaul.Role != protocol.BackhaulClient ||
		listener.Resource.Backhaul.Transport != dialer.Resource.Backhaul.Transport {
		return BackhaulControlDependency{}, errors.New("valid Backhaul listener and dialer intent required")
	}
	var d Direction
	switch {
	case dialer.Node == p.AtoB.Node && listener.Node == p.BtoA.Node:
		d = AtoB
	case dialer.Node == p.BtoA.Node && listener.Node == p.AtoB.Node:
		d = BtoA
	default:
		return BackhaulControlDependency{}, errors.New("Backhaul endpoints do not identify the pair nodes")
	}
	out := BackhaulControlDependency{
		PairID: p.ID, PairRevision: p.Revision, Listener: listener.Node, Dialer: dialer.Node, ListenerResource: listener.Resource.Key(),
		DialerResource: dialer.Resource.Key(), Initiation: d, BindingState: "unverified",
		SessionState: "unmeasured",
	}
	// Only associate both logical paths with this session if its intended
	// numeric dial endpoint and compatible listen bind target the pair.
	// Wildcard family support remains an installed-runtime observation.
	send, _, _ := p.directions(d)
	destination, _ := netip.ParseAddr(send.Resource.Route.Destination)
	dial, ok := protocol.ParseNumericEndpoint(dialer.Resource.Backhaul.Tunnel)
	if !ok {
		return out, nil
	}
	bind, _ := protocol.ParseBindEndpoint(listener.Resource.Backhaul.Tunnel)
	if dial.Addr() != destination || dial.Port() != bind.Port() ||
		(!bind.Addr().IsUnspecified() && bind.Addr() != destination) {
		out.BindingState = "different"
		return out, nil
	}
	out.BindingState = "intent_matches"
	out.ControlDirections = []Direction{d, opposite(d)}
	return out, nil
}

func opposite(d Direction) Direction {
	if d == AtoB {
		return BtoA
	}
	return AtoB
}
