package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type stlLocalActivation struct {
	State   string `json:"state"`
	IfIndex int    `json:"ifindex"`
}

func exactSTLLifecycleSpec(v protocol.Resource, i stlSavedIntent) bool {
	if v.Engine != "stl" || v.Validate() != nil || i.State != "committed" || i.Link == nil || i.ID != v.Instance || len(i.PendingOperations) != 0 {
		return false
	}
	if v.Link.IsCarrier() {
		return exactCarrierIntent(v, i)
	}
	if v.Link.IsIPsec() {
		return exactIPsecIntent(v, i)
	}
	if v.Link.Backend == protocol.STLModeWireGuard {
		actual, err := wireGuardResource(i)
		return err == nil && sameWireGuardIntent(v, actual, i.Link)
	}
	return exactPlainSTLSpec(v, i)
}

func stlSavedIdentityWitness(i stlSavedIntent, status stlResult) bool {
	return i.Link != nil && i.Link.ProviderIdentity.valid() && status.MachineDecoded &&
		status.Schema == 1 && status.Link.ID == i.ID && status.Link.ProviderIdentity == i.Link.ProviderIdentity &&
		status.Link.DesiredLifecycle == i.Link.DesiredLifecycle && status.Link.Backend == i.Link.Backend &&
		status.Link.Encapsulation == i.Link.Encapsulation && status.Link.Local == i.Link.Local && status.Link.Peer == i.Link.Peer
}
func stlSavedWitness(i stlSavedIntent, status stlResult) bool {
	return status.SavedConsistency == "canonical_link_lease" && stlSavedIdentityWitness(i, status)
}

// QUIC's native inspector owns its own non-reentrant lease. Its public
// status correlates equal saved records and recovery state at the outer
// boundaries with the exact nonzero revision. Accept that distinct
// contract only for QUIC; never label it a canonical Link lease. All
// subsequent managed native writes remain guarded by that revision.
func stlResourceWitness(v protocol.Resource, i stlSavedIntent, status stlResult) bool {
	if v.Link != nil && v.Link.IsCarrier() {
		return i.Link != nil && v.Link.Carrier != nil && i.Link.ProviderIdentity != (stlProviderIdentity{}) &&
			len(i.PendingOperations) == 0 && i.Link.Backend == v.Link.Backend &&
			i.Link.ThroughputInterface == v.Link.Carrier.Interface && status.Link.ThroughputInterface == v.Link.Carrier.Interface &&
			stlSavedIdentityWitness(i, status) &&
			(status.SavedConsistency == "canonical_link_lease" ||
				v.Link.Backend == protocol.STLModeQUIC && status.SavedConsistency == "same_saved_record_at_boundaries")
	}
	return stlSavedWitness(i, status)
}
func stlLifecycleWitness(v protocol.Resource, i stlSavedIntent, status stlResult) bool {
	a := status.LocalActivation
	if !stlResourceWitness(v, i, status) || a == nil {
		return false
	}
	if v.Link != nil && v.Link.Backend == protocol.STLModeSpoof {
		// The provider can witness only the verified running TUN or its
		// complete absence. A paused helper never retains a down interface.
		return providerAdvertises(i.Link.LocalActivationSupported) && providerAdvertises(status.Link.LocalActivationSupported) &&
			(a.State == "up" && a.IfIndex > 0 && status.Verified || a.State == "absent" && a.IfIndex == 0 && !status.Verified)
	}
	return (a.State == "up" || a.State == "down") && a.IfIndex > 0 || a.State == "absent" && a.IfIndex == 0
}

// Bind the selected native observation, not only the saved-intent
// revision. Administrative interface drift does not necessarily revise
// provider State; a stale active observation must not be reused as the
// exact current selection after that drift. Provider guards still own the
// saved configuration precondition at mutation admission.
func stlActivationRevision(i stlProviderIdentity, a stlLocalActivation, state string) string {
	return protocol.Digest([]byte(fmt.Sprintf("%s|%s|%s|%d|%s", i.Incarnation, i.Revision, a.State, a.IfIndex, state)))
}

func (s STL) observeInstance(ctx context.Context, v protocol.Resource) (InstanceObservation, *STLSavedPrecondition, error) {
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return InstanceObservation{}, nil, err
	}
	if i.State == "absent" {
		o, e := s.observeSavedAbsent(ctx, v)
		if e != nil {
			return InstanceObservation{}, nil, e
		}
		if o.Exact && !o.Present {
			return InstanceObservation{State: protocol.InstanceAbsent}, nil, nil
		}
		return InstanceObservation{}, nil, ErrForeign
	}
	if !exactSTLLifecycleSpec(v, i) || i.Link.ProviderIdentity == (stlProviderIdentity{}) {
		return InstanceObservation{}, nil, ErrForeign
	}
	status, statusErr := s.call(ctx, nil, "link", "status", v.Instance)
	return observedSTLInstance(v, i, status, statusErr)
}

// The caller has already matched the exact committed resource.
func observedSTLInstance(v protocol.Resource, i stlSavedIntent, status stlResult, statusErr error) (InstanceObservation, *STLSavedPrecondition, error) {
	if !stlLifecycleWitness(v, i, status) {
		return InstanceObservation{}, nil, errors.Join(errors.New("exact STL activation observation unavailable"), statusErr)
	}
	state := protocol.InstanceDrifted
	if statusErr == nil && stlStatusOK(status) && i.Link.DesiredLifecycle == "paused" && (status.LocalActivation.State == "down" || status.LocalActivation.State == "absent") && stlReportedTuning(v.Link, status) {
		state = protocol.InstanceStopped
	} else if statusErr == nil && stlProviderActive(v, i, status) {
		state = protocol.InstanceActive
	}
	// The provider has correlated the selected native observation with
	// the exact saved revision under its advertised consistency contract.
	return InstanceObservation{State: state, Owned: true, Identity: protocol.Digest([]byte(i.Link.ProviderIdentity.Incarnation)), Revision: stlActivationRevision(i.Link.ProviderIdentity, *status.LocalActivation, state)}, &STLSavedPrecondition{LinkID: i.ID, ExpectedIncarnation: i.Link.ProviderIdentity.Incarnation, ExpectedRevision: i.Link.ProviderIdentity.Revision}, nil
}
func (s STL) ObserveInstance(ctx context.Context, v protocol.Resource) (InstanceObservation, error) {
	o, _, err := s.observeInstance(ctx, v)
	return o, err
}
func (s STL) ChangeInstance(ctx context.Context, v protocol.Resource, action string, selected InstanceObservation) error {
	o, p, err := s.observeInstance(ctx, v)
	if err != nil {
		return NoEffect(err)
	}
	if !o.Owned || p == nil || o.Identity != selected.Identity || o.Revision != selected.Revision {
		return NoEffect(ErrForeign)
	}
	op := ""
	switch action {
	case "start":
		if o.State == protocol.InstanceActive {
			return nil
		}
		op = "resume"
	case "stop":
		if o.State == protocol.InstanceStopped {
			return nil
		}
		op = "pause"
	case "restart":
		op = "restart"
		if o.State == protocol.InstanceStopped {
			op = "resume"
		}
	default:
		return NoEffect(errors.New("unsupported STL lifecycle action"))
	}
	r, err := s.callSelected(ctx, nil, v.Instance, op, p, "link", op, v.Instance, "--confirm", v.Instance)
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_"+op || r.Removed {
		return errors.New("unexpected STL lifecycle receipt")
	}
	return nil
}
