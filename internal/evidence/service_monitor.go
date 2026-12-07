package evidence

import (
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// BackhaulServiceEnd binds monitoring to exact managed intent, not merely
// a node, process name or port. The caller selects an existing revision;
// none of this contract admits effects or assumes that it is still active.
type BackhaulServiceEnd struct {
	Node     NodeRef
	Fence    int64
	Resource protocol.Resource
}

func (e BackhaulServiceEnd) Expectation() (RuntimeExpectation, error) {
	if !e.Node.valid() || e.Fence < 0 || e.Resource.Engine != "backhaul" || e.Resource.Validate() != nil {
		return RuntimeExpectation{}, errors.New("valid exact Backhaul service end required")
	}
	raw, err := json.Marshal(e.Resource)
	if err != nil {
		return RuntimeExpectation{}, err
	}
	b := e.Resource.Backhaul
	transport := b.EvidenceTransport()
	return RuntimeExpectation{Node: e.Node.Node, Epoch: e.Node.Epoch, Resource: e.Resource.Key(),
		Fence: e.Fence, SpecSHA256: protocol.Digest(raw), BackhaulRole: b.Role, BackhaulTransport: transport, BackhaulControlOnly: b.Role == protocol.BackhaulServer && b.Native != nil && len(b.Native.Mappings) == 0, RequireUDP: b.UDP}, nil
}

// ServiceScope is the detached revision identity for trusted workload
// acquisitions. It is intentionally independent of a route or TCP socket.
type ServiceScope struct {
	ID             string
	Revision       uint64
	Server, Client RuntimeExpectation
}

type BackhaulServiceIntent struct {
	ID             string
	Revision       uint64
	Server, Client BackhaulServiceEnd
}

func (i BackhaulServiceIntent) Scope() (ServiceScope, error) {
	s, err := i.Server.Expectation()
	if err != nil {
		return ServiceScope{}, err
	}
	c, err := i.Client.Expectation()
	if err != nil {
		return ServiceScope{}, err
	}
	if !protocol.ValidID(i.ID) || s.Node == c.Node || s.Epoch != c.Epoch ||
		s.BackhaulRole != protocol.BackhaulServer || c.BackhaulRole != protocol.BackhaulClient || i.Server.Resource.Backhaul.Transport != i.Client.Resource.Backhaul.Transport {
		return ServiceScope{}, errors.New("valid two-node server/client service intent required")
	}
	return ServiceScope{ID: i.ID, Revision: i.Revision, Server: s, Client: c}, nil
}

// Retained native tuples must already be canonical. Only acquisition
// and configured numeric endpoint parsing normalize address spelling.
func validSocketEndpoint(v netip.AddrPort) bool {
	canonical, ok := protocol.CanonicalNumericEndpoint(v)
	return ok && canonical == v
}
func bindContains(bind, actual netip.AddrPort) bool {
	return validSocketEndpoint(actual) && actual.Port() == bind.Port() &&
		(bind.Addr().IsUnspecified() || bind.Addr().Unmap() == actual.Addr())
}

// PeerAssessment is reciprocal native socket evidence, NOT application
// handshake, live session continuity or proof of simultaneous acquisition.
// Independent nodes' wall clocks and socket pools cannot prove those.
type PeerAssessment struct {
	State, Reason                   string
	Matches                         []engine.PeerSocket
	ServerComplete, ClientComplete  bool
	HandshakeState, ContinuityState string
}

func (i BackhaulServiceIntent) AssessPeers(server, client *ManagedBackhaulEvidence) (PeerAssessment, error) {
	scope, err := i.Scope()
	if err != nil {
		return PeerAssessment{}, err
	}
	out := PeerAssessment{State: "unmeasured", Reason: "peer_observations_unavailable", Matches: []engine.PeerSocket{},
		HandshakeState: "unmeasured", ContinuityState: "unmeasured"}
	if server == nil || client == nil {
		return out, nil
	}
	bind, err := protocol.ParseBindEndpoint(i.Server.Resource.Backhaul.Tunnel)
	if err != nil {
		return out, err
	}
	dial, ok := protocol.ParseNumericEndpoint(i.Client.Resource.Backhaul.Tunnel)
	if !ok || !bindContains(bind, dial) {
		out.State, out.Reason = "unknown", "control_endpoint_binding_unqualified"
		return out, nil
	}
	qualified := func(s *ManagedBackhaulEvidence, e RuntimeExpectation, server bool) (map[engine.PeerSocket]struct{}, bool, bool) {
		r := s.Reading
		if !e.matches(s.Node, s.Epoch, s.Resource, s.Fence, s.SpecSHA256) || s.Reason != "" || r == nil ||
			r.Role != e.BackhaulRole || r.Transport != e.BackhaulTransport || r.ConfigurationState != "verified" || r.ProcessState != "verified" ||
			r.MainPID == nil || *r.MainPID <= 0 || r.Peers == nil || r.Peers.Source != engine.BackhaulPeerSocketSource ||
			r.Peers.Sockets == nil || s.StartedAt.IsZero() || s.ObservedAt.IsZero() || s.ObservedAt.Before(s.StartedAt) {
			return nil, false, false
		}
		complete := r.Peers.Complete && r.Peers.Reason == ""
		set := make(map[engine.PeerSocket]struct{}, len(r.Peers.Sockets))
		for _, v := range r.Peers.Sockets {
			if !validSocketEndpoint(v.Local) || !validSocketEndpoint(v.Remote) ||
				(server && !bindContains(bind, v.Local)) || (!server && v.Remote != dial) {
				complete = false
				continue
			}
			// Normalize all tuples to the server perspective.
			if !server {
				v.Local, v.Remote = v.Remote, v.Local
			}
			set[v] = struct{}{}
		}
		return set, complete, true
	}
	left, lc, lq := qualified(server, scope.Server, true)
	right, rc, rq := qualified(client, scope.Client, false)
	out.ServerComplete, out.ClientComplete = lc, rc
	if !lq || !rq {
		out.State, out.Reason = "unknown", "exact_peer_observation_unqualified"
		return out, nil
	}
	// Preserve acquisition order from the selected server reading, not map order.
	for _, v := range server.Reading.Peers.Sockets {
		if _, ok := left[v]; !ok {
			continue
		}
		if _, ok := right[v]; ok {
			out.Matches = append(out.Matches, v)
		}
		delete(left, v)
	}
	switch {
	case len(out.Matches) > 0:
		out.State, out.Reason = "matching_tcp_observations", "reciprocal_owned_control_socket_tuples_observed"
	case lc && rc:
		out.State, out.Reason = "no_matching_tcp_observations", "no_reciprocal_tuple_in_complete_independent_reads"
	default:
		out.State, out.Reason = "unknown", "peer_socket_inventory_incomplete"
	}
	return out, nil
}
