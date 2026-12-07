package evidence

import (
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// RuntimeExpectation selects the exact managed revision expected to be
// locally running. It is supplied by the caller, not inferred from mere
// management ownership or stale desired state. No effect is authorized.
type RuntimeExpectation struct {
	Node, Epoch, Resource string
	Fence                 int64
	SpecSHA256            string
	BackhaulRole          string
	BackhaulTransport     string `json:",omitempty"`
	BackhaulControlOnly   bool   `json:",omitempty"`
	FRPRole               string `json:",omitempty"`
	RequireUDP            bool
}

func (e RuntimeExpectation) Validate() error {
	if !protocol.ValidID(e.Node) || !protocol.ValidID(e.Epoch) || e.Fence < 0 || !protocol.ValidDigest(e.SpecSHA256) {
		return errors.New("valid managed runtime scope and exact intent required")
	}
	switch protocol.TelemetryKind(e.Resource) {
	case protocol.TelemetrySTL:
		if e.BackhaulRole == "" && e.BackhaulTransport == "" && !e.BackhaulControlOnly && e.FRPRole == "" && !e.RequireUDP {
			return nil
		}
	case protocol.TelemetryBackhaul:
		transport := e.BackhaulTransport
		if transport == "" {
			transport = protocol.BackhaulTCP
		}
		p, ok := protocol.BackhaulProfile(transport)
		if ok && e.FRPRole == "" && (!e.BackhaulControlOnly || e.BackhaulRole == protocol.BackhaulServer && e.BackhaulTransport != "") && (!e.RequireUDP || p.AcceptUDP) && (e.BackhaulRole == protocol.BackhaulServer || e.BackhaulRole == protocol.BackhaulClient && !e.RequireUDP) {
			return nil
		}
	case protocol.TelemetryFRP:
		if e.BackhaulRole == "" && e.BackhaulTransport == "" && !e.BackhaulControlOnly && !e.RequireUDP && (e.FRPRole == "server" || e.FRPRole == "client") {
			return nil
		}

	}
	return errors.New("runtime expectation does not match the selected resource kind")
}
func (e RuntimeExpectation) matches(node, epoch, resource string, fence *int64, spec string) bool {
	return node == e.Node && epoch == e.Epoch && resource == e.Resource && fence != nil && *fence == e.Fence && spec == e.SpecSHA256
}

type RuntimeComponent struct {
	Name, Observed, State, Reason string
}
type LocalRuntimeAssessment struct {
	State, Reason           string // local_ready, local_not_ready, unknown
	Components              []RuntimeComponent
	PeerState, ServiceState string // always unmeasured in these passive sources
	WallClockRegressed      bool
}

func newLocalRuntime(start, end time.Time) LocalRuntimeAssessment {
	return LocalRuntimeAssessment{State: "unknown", Reason: "local_evidence_unavailable", Components: []RuntimeComponent{}, PeerState: "unmeasured", ServiceState: "unmeasured", WallClockRegressed: end.Before(start)}
}
func runtimeComponent(name, observed string, yes, no []string) RuntimeComponent {
	out := RuntimeComponent{Name: name, Observed: observed, State: "unknown", Reason: "local_component_unverified"}
	for _, v := range yes {
		if observed == v {
			out.State, out.Reason = "satisfied", "local_requirement_observed"
			return out
		}
	}
	for _, v := range no {
		if observed == v {
			out.State, out.Reason = "unsatisfied", "local_requirement_not_met"
			return out
		}
	}
	return out
}
func runtimeNA(name string) RuntimeComponent {
	return RuntimeComponent{Name: name, State: "not_applicable", Reason: "not_required_by_selected_intent"}
}
func (out *LocalRuntimeAssessment) conclude(complete bool) {
	if len(out.Components) == 0 {
		return
	}
	unknown := !complete
	for _, v := range out.Components {
		if v.State == "unsatisfied" {
			out.State, out.Reason = "local_not_ready", "observed_local_requirement_not_met"
			return
		}
		if v.State != "satisfied" && v.State != "not_applicable" {
			unknown = true
		}
	}
	if unknown {
		out.State, out.Reason = "unknown", "local_readiness_unverified"
		return
	}
	out.State, out.Reason = "local_ready", "observed_local_requirements_met"
}

// AssessSTLLocalRuntime evaluates historical evidence against an exact
// caller-supplied running expectation. UNKNOWN operstate is not down,
// nor does UP prove a peer session or payload availability.
func AssessSTLLocalRuntime(s ManagedLinkEvidence, e RuntimeExpectation) (LocalRuntimeAssessment, error) {
	if err := e.Validate(); err != nil || protocol.TelemetryKind(e.Resource) != protocol.TelemetrySTL {
		return LocalRuntimeAssessment{}, errors.New("STL runtime expectation required")
	}
	out := newLocalRuntime(s.StartedAt, s.ObservedAt)
	if s.StartedAt.IsZero() || s.ObservedAt.IsZero() {
		out.Reason = "acquisition_time_unavailable"
		return out, nil
	}
	if !e.matches(s.Node, s.Epoch, s.Resource, s.Fence, s.SpecSHA256) {
		out.Reason = "managed_intent_mismatch_or_unavailable"
		return out, nil
	}
	complete := s.Reason == "" || s.Reason == "counter_lineage_retired"
	presence := runtimeComponent("interface_presence", s.LocalState, []string{"verified"}, []string{"absent"})
	if s.Reason != "" && s.Reason != "counter_lineage_retired" && s.Reason != "passive_reading_unavailable" {
		presence.State, presence.Reason = "unknown", s.Reason
	}
	if s.LocalState == "absent" && (s.Reason != "" || s.Reading != nil) {
		presence.State, presence.Reason = "unknown", "contradictory_local_presence"
	}
	out.Components = append(out.Components, presence)
	admin, oper := runtimeComponent("interface_admin", "", nil, nil), runtimeComponent("interface_oper", "", nil, nil)
	r := s.Reading
	if complete && presence.State == "satisfied" && r != nil && r.Source == engine.LinuxStats64Source && protocol.ValidDigest(r.ArtifactSHA256) && r.Interface != "" && r.IfIndex > 0 {
		if r.AdminUp != nil {
			v := "down"
			if *r.AdminUp {
				v = "up"
			}
			admin = runtimeComponent("interface_admin", v, []string{"up"}, []string{"down"})
		}
		oper = runtimeComponent("interface_oper", r.OperState, []string{"UP"}, []string{"DOWN", "LOWERLAYERDOWN", "NOTPRESENT", "DORMANT"})
	}
	out.Components = append(out.Components, admin, oper)
	out.conclude(complete)
	return out, nil
}

func assessListener(name string, v engine.ListenerEvidence, complete bool) RuntimeComponent {
	switch {
	case v.State == "conflict":
		return runtimeComponent(name, v.State, nil, []string{"conflict"})
	case complete && v.State == "verified" && v.OwnedMatch:
		return runtimeComponent(name, v.State, []string{"verified"}, nil)
	case complete && (v.State == "absent" || v.State == "partial") && !v.OwnedMatch:
		return runtimeComponent(name, v.State, nil, []string{"absent", "partial"})
	default:
		out := runtimeComponent(name, v.State, nil, nil)
		out.Reason = nonemptyReason(v.Reason, "listener_identity_or_inventory_unverified")
		return out
	}
}

// AssessBackhaulLocalRuntime preserves independent partial facts even
// when another read failed. Enablement is not a live running requirement;
// client role has no required server listeners. Local readiness never
// implies peer handshake or receiver/service health.
func AssessBackhaulLocalRuntime(s ManagedBackhaulEvidence, e RuntimeExpectation) (LocalRuntimeAssessment, error) {
	if err := e.Validate(); err != nil || protocol.TelemetryKind(e.Resource) != protocol.TelemetryBackhaul {
		return LocalRuntimeAssessment{}, errors.New("Backhaul runtime expectation required")
	}
	out := newLocalRuntime(s.StartedAt, s.ObservedAt)
	if s.StartedAt.IsZero() || s.ObservedAt.IsZero() {
		out.Reason = "acquisition_time_unavailable"
		return out, nil
	}
	if !e.matches(s.Node, s.Epoch, s.Resource, s.Fence, s.SpecSHA256) {
		out.Reason = "managed_intent_mismatch_or_unavailable"
		return out, nil
	}
	if s.Reading == nil {
		out.Reason = nonemptyReason(s.Reason, out.Reason)
		return out, nil
	}
	r := s.Reading
	if r.Role != e.BackhaulRole {
		out.Reason = "backhaul_role_mismatch"
		return out, nil
	}
	if r.Transport != e.BackhaulTransport {
		out.Reason = "backhaul_transport_mismatch"
		return out, nil
	}
	// Pending/contended/other non-runtime observations cannot be
	// interpreted as verified native facts even if malformed input has
	// attached a reading. Actual partial native failures are retained.
	if s.Reason != "" && s.Reason != "adapter_observation_failed" {
		out.Reason = s.Reason
		return out, nil
	}
	config, unit, process := assessNativeService(r.ConfigurationState, r.UnitActiveState, r.ProcessState, r.MainPID)
	out.Components = append(out.Components, config, unit, process)
	transport := e.BackhaulTransport
	if transport == "" {
		transport = protocol.BackhaulTCP
	}
	profile, _ := protocol.BackhaulProfile(transport)
	components := []string{"control_listener", "entry_tcp", "entry_udp"}
	if profile.TunnelUDP && e.BackhaulRole == protocol.BackhaulServer {
		components = append(components, "tunnel_udp")
	}
	for _, name := range components {
		if e.BackhaulRole == protocol.BackhaulClient {
			out.Components = append(out.Components, runtimeNA(name))
			continue
		}
		v := engine.ListenerEvidence{}
		complete := false
		// Listener identity is meaningful only for the verified process
		// of this exact managed runtime. Partial inventories can still
		// carry definite conflict evidence for that process.
		if r.Listeners != nil && process.State == "satisfied" {
			complete = r.Listeners.Complete
			switch name {
			case "control_listener":
				v = r.Listeners.Control
			case "entry_tcp":
				v = r.Listeners.EntryTCP
			case "entry_udp":
				v = r.Listeners.EntryUDP
			case "tunnel_udp":
				if r.Listeners.TunnelUDP != nil {
					v = *r.Listeners.TunnelUDP
				}
			}
		}
		if name == "entry_tcp" || name == "entry_udp" {
			required := profile.EntryTCP && !e.BackhaulControlOnly
			applicability := "tcp"
			if name == "entry_udp" {
				required = (profile.EntryUDP || profile.AcceptUDP && e.RequireUDP) && !e.BackhaulControlOnly
				applicability = "udp"
			}
			// Applicability is an independently observed property of the
			// exact revision. Missing or contradictory fields are unknown.
			switch {
			case !required && v.State == "not_applicable" && !v.OwnedMatch:
				c := runtimeNA(name)
				c.Observed = v.State
				out.Components = append(out.Components, c)
				continue
			case !required || v.State == "not_applicable":
				c := runtimeComponent(name, v.State, nil, nil)
				if v.State == "" {
					c.Reason = applicability + "_applicability_unverified"
				} else {
					c.Reason = applicability + "_applicability_mismatch"
				}
				out.Components = append(out.Components, c)
				continue
			}
		}
		out.Components = append(out.Components, assessListener(name, v, complete))
	}
	out.conclude(s.Reason == "" && s.Failure == nil && r.Reason == "")
	return out, nil
}

// ReceiptFreshness is only the age of the committed Controller receipt.
// A recently replayed delayed native observation is not thereby fresh
// source evidence. The source timestamps remain separate and no clock
// synchronization is assumed.
type ReceiptFreshness struct {
	State, Reason           string
	ReceivedAt, EvaluatedAt time.Time
	MaxAge                  time.Duration
	Age                     *time.Duration
}

func AssessReceiptFreshness(received, now time.Time, maxAge time.Duration) (ReceiptFreshness, error) {
	if now.IsZero() || maxAge <= 0 {
		return ReceiptFreshness{}, errors.New("receipt freshness requires an evaluation clock and positive age policy")
	}
	out := ReceiptFreshness{State: "unknown", Reason: "receipt_time_unavailable", ReceivedAt: received, EvaluatedAt: now, MaxAge: maxAge}
	if received.IsZero() {
		return out, nil
	}
	if received.After(now) {
		out.Reason = "controller_clock_regressed_or_inconsistent"
		return out, nil
	}
	out.Age, out.State = comparableWallAge(received, now, maxAge)
	if out.State == "stale" {
		out.Reason = "receipt_exceeds_freshness_policy"
	} else {
		out.Reason = "receipt_within_freshness_policy"
	}
	return out, nil
}

// Common local service components; engine-specific listener and peer
// semantics remain with the selected runtime evidence.
func assessNativeService(configuration, active, state string, pid *int) (RuntimeComponent, RuntimeComponent, RuntimeComponent) {
	config := runtimeComponent("configuration", configuration, []string{"verified"}, []string{"absent"})
	unit := runtimeComponent("unit_active", active, []string{"active"}, []string{"inactive", "failed"})
	process := runtimeComponent("process", state, nil, nil)
	if pid != nil {
		if *pid > 0 && state == "verified" {
			process = runtimeComponent("process", state, []string{"verified"}, nil)
		}
		if *pid == 0 && state == "no_main_pid" {
			process = runtimeComponent("process", state, nil, []string{"no_main_pid"})
		}
	}
	return config, unit, process
}
