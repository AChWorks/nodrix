package evidence

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local process and socket evidence. A verified FRP process and control
// listener never certifies remote proxy association, peer authentication
// or receiver data. Unassociated observed sockets remain observations.
type ManagedFRPEvidence struct {
	TelemetryIdentity
	Fence          *int64                    `json:"fence,omitempty"`
	SpecSHA256     string                    `json:"spec_sha256,omitempty"`
	RepairRevision string                    `json:"repair_revision,omitempty"`
	Failure        *diagnostic.Details       `json:"failure,omitempty"`
	Reason         string                    `json:"reason,omitempty"`
	PeerState      string                    `json:"peer_state"`
	ServiceState   string                    `json:"service_state"`
	Reading        *engine.FRPRuntimeReading `json:"reading,omitempty"`
}

func (v ManagedFRPEvidence) validateReport() error {
	if v.PeerState != "unmeasured" || v.ServiceState != "unmeasured" {
		return errors.New("invalid local FRP evidence scope")
	}
	if r := v.Reading; r != nil {
		// A failed lookup may have no resolved role; never promote it.
		if r.Role != "server" && r.Role != "client" && !(r.Role == "" && v.Reason != "") {
			return errors.New("invalid FRP runtime role")
		}
		if reg := r.Registration; reg != nil {
			if r.Role != "server" || reg.Validate() != nil {
				return errors.New("invalid FRP registration evidence")
			}
			if reg.State == "observed" || len(reg.Clients) > 0 || len(reg.Proxies) > 0 {
				if r.ProcessState != "verified" || r.ConfigurationState != "verified" || r.MainPID == nil || *r.MainPID <= 0 || reg.Listener.State != "verified" || !reg.Listener.OwnedMatch {
					return errors.New("FRP registration lacks verified local source")
				}
			}
		}
		if r.Sockets != nil {
			if r.Role != "server" || r.ProcessState != "verified" || r.MainPID == nil || *r.MainPID <= 0 {
				return errors.New("FRP socket inventory lacks verified server process identity")
			}
			for _, socket := range r.Sockets.Observed {
				if _, _, ok := engine.ParseBindClaim(socket.Bind); !ok {
					return errors.New("invalid observed FRP bind identity")
				}
			}
		}
	}
	return nil
}

// The caller selects both exact resource revisions. A native name match is
// advisory correlation, never proof of a managed client identity, permission,
// an owned remote port or an end-to-end application path.
type FRPProxyRegistrationAssessment struct {
	Server, Client          RuntimeExpectation
	ProxyName               string
	State, Reason           string
	StartedAt, ObservedAt   time.Time
	RemotePort              *uint16
	PeerState, ServiceState string
}

func AssessFRPProxyRegistration(s ManagedFRPEvidence, server, client RuntimeExpectation, intent protocol.Resource, proxyName string) (FRPProxyRegistrationAssessment, error) {
	out := FRPProxyRegistrationAssessment{Server: server, Client: client, ProxyName: proxyName, State: "unavailable", Reason: "registration_unavailable",
		StartedAt: s.StartedAt, ObservedAt: s.ObservedAt, PeerState: "unmeasured", ServiceState: "unmeasured"}
	raw, err := json.Marshal(intent)
	if err != nil || server.Validate() != nil || client.Validate() != nil || server.FRPRole != "server" || client.FRPRole != "client" ||
		intent.Validate() != nil || intent.FRP == nil || intent.FRP.Client == nil || intent.Key() != client.Resource ||
		protocol.Digest(raw) != client.SpecSHA256 || server.Epoch != client.Epoch {
		return out, errors.New("exact FRP server and client intent revisions required")
	}
	c := intent.FRP.Client
	var selected *protocol.FRPProxy
	for i := range c.Proxies {
		if c.Proxies[i].Name == proxyName && c.Proxies[i].IsEnabled() {
			selected = &c.Proxies[i]
			break
		}
	}
	if selected == nil {
		return out, errors.New("selected FRP proxy is absent from client intent")
	}
	if !server.matches(s.Node, s.Epoch, s.Resource, s.Fence, s.SpecSHA256) || s.StartedAt.IsZero() || s.ObservedAt.IsZero() {
		out.Reason = "managed_intent_mismatch_or_unavailable"
		return out, nil
	}
	if s.validateReport() != nil || s.Reason != "" || s.Failure != nil || s.Reading == nil || s.Reading.Role != "server" || s.Reading.Registration == nil {
		return out, nil
	}
	r := s.Reading.Registration
	if r.State != "observed" {
		out.Reason = "registration_snapshot_incomplete"
		return out, nil
	}
	if c.ClientID == "" {
		out.State, out.Reason = "ambiguous", "explicit_client_id_unavailable"
		return out, nil
	}
	var row *engine.FRPRegisteredClient
	for i := range r.Clients {
		v := &r.Clients[i]
		if v.User != c.User || v.ClientID != c.ClientID {
			continue
		}
		if row != nil {
			out.State, out.Reason = "ambiguous", "multiple_native_client_rows"
			return out, nil
		}
		row = v
	}
	name := selected.Name
	if c.User != "" {
		name = c.User + "." + name
	}
	var p *engine.FRPRegisteredProxy
	for i := range r.Proxies {
		if r.Proxies[i].Name == name {
			p = &r.Proxies[i]
			break
		}
	}
	if row == nil || p == nil {
		out.State, out.Reason = "not_observed", "selected_registration_not_observed"
		return out, nil
	}
	if p.User != c.User || p.ClientID != c.ClientID || p.Protocol != selected.Protocol {
		out.State, out.Reason = "ambiguous", "native_registration_identity_conflict"
		return out, nil
	}
	if !row.Online && p.Phase == "offline" && row.RunID == "" && p.RemotePort == nil {
		out.State, out.Reason = "historical", "offline_native_registration"
		return out, nil
	}
	online := row.Online && row.RunID != "" && row.RunID != row.ClientID && p.Phase == "online"
	if protocol.FRPRoutedProxy(selected.Protocol) {
		out.State, out.Reason = "ambiguous", "native_session_or_route_unqualified"
		if online && p.RemotePort == nil && selected.Route != nil && p.RouteSHA256 == selected.Route.Digest() {
			out.State, out.Reason = "matched", "native_registration_matches_selected_intent"
		}
		return out, nil
	}
	if !online || p.RemotePort == nil ||
		(selected.RemotePort != 0 && selected.RemotePort != *p.RemotePort) {
		out.State, out.Reason = "ambiguous", "native_session_or_port_unqualified"
		return out, nil
	}
	port := *p.RemotePort
	out.State, out.Reason, out.RemotePort = "matched", "native_registration_matches_selected_intent", &port
	return out, nil
}

func AssessFRPLocalRuntime(s ManagedFRPEvidence, e RuntimeExpectation) (LocalRuntimeAssessment, error) {
	if e.Validate() != nil || protocol.TelemetryKind(e.Resource) != protocol.TelemetryFRP {
		return LocalRuntimeAssessment{}, errors.New("FRP runtime expectation required")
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
	if s.Reading == nil || s.Reason != "" && s.Reason != "adapter_observation_failed" {
		out.Reason = nonemptyReason(s.Reason, out.Reason)
		return out, nil
	}
	r := s.Reading
	if r.Role != e.FRPRole {
		out.Reason = "frp_role_mismatch"
		return out, nil
	}
	config, unit, process := assessNativeService(r.ConfigurationState, r.UnitActiveState, r.ProcessState, r.MainPID)
	out.Components = append(out.Components, config, unit, process)
	if e.FRPRole == "server" {
		control := engine.ListenerEvidence{}
		complete := false
		if process.State == "satisfied" && r.Sockets != nil {
			control, complete = r.Sockets.Control, r.Sockets.Complete
		}
		out.Components = append(out.Components, assessListener("control_listener", control, complete))
	} else {
		out.Components = append(out.Components, runtimeNA("control_listener"))
	}
	out.conclude(s.Reason == "" && s.Failure == nil && r.Reason == "")
	return out, nil
}
