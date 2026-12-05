package evidence

import (
	"errors"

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
