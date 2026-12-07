package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"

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
	if v.Link.Backend == protocol.STLModeWireGuard {
		actual, err := wireGuardResource(i)
		return err == nil && sameWireGuardResource(v, actual)
	}
	l := v.Link
	backend, encap := l.STLNativeMode()
	s := i.Link
	if s.Backend != backend || s.Encapsulation != encap || s.Local != l.Local || s.Peer != l.Peer || s.UnderlayLocal != l.UnderlayLocal || s.UnderlayPeer != l.UnderlayPeer {
		return false
	}
	if backend == "gre" {
		if s.GRE == nil || s.GRE.KeyEnabled != (l.Key != nil) || l.Key != nil && s.GRE.Key != *l.Key || s.GRE.UDPPort != l.UDPPort {
			return false
		}
	}
	return true
}

func stlLifecycleWitness(i stlSavedIntent, status stlResult) bool {
	a := status.LocalActivation
	return i.Link != nil && i.Link.ProviderIdentity != (stlProviderIdentity{}) && status.MachineDecoded && status.Schema == 1 && status.SavedConsistency == "canonical_link_lease" && status.Link.ID == i.ID && status.Link.ProviderIdentity == i.Link.ProviderIdentity && status.Link.DesiredLifecycle == i.Link.DesiredLifecycle && status.Link.Backend == i.Link.Backend && status.Link.Encapsulation == i.Link.Encapsulation && status.Link.Local == i.Link.Local && status.Link.Peer == i.Link.Peer && a != nil && ((a.State == "up" || a.State == "down") && a.IfIndex > 0 || a.State == "absent" && a.IfIndex == 0)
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
		o, e := s.Inspect(ctx, v)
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
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return InstanceObservation{}, nil, err
	}
	backend, encap := v.Link.STLNativeMode()
	m, ok := caps.mode(backend, encap)
	if !ok || !providerAdvertises(m.LocalActivation) || caps.IntentSchema != 1 || caps.ResponseSchema != 1 {
		return InstanceObservation{}, nil, errors.New("selected STL mode lacks compatible native activation observations")
	}
	status, statusErr := s.call(ctx, nil, "link", "status", v.Instance)
	if !stlLifecycleWitness(i, status) {
		return InstanceObservation{}, nil, errors.Join(errors.New("exact STL activation observation unavailable"), statusErr)
	}
	state := protocol.InstanceDrifted
	if i.Link.DesiredLifecycle == "paused" && (status.LocalActivation.State == "down" || status.LocalActivation.State == "absent") && statusErr == nil {
		state = protocol.InstanceStopped
	} else if i.Link.DesiredLifecycle == "active" && status.LocalActivation.State == "up" && statusErr == nil && status.Verified {
		o, e := s.Inspect(ctx, v)
		if e != nil {
			return InstanceObservation{}, nil, e
		}
		if o.Exact && o.Present && o.Owned {
			state = protocol.InstanceActive
		}
	}
	// The saved revision and exact provider state remain the guard; a
	// paused status is never treated as missing configuration or active.
	after, e := s.savedIntent(ctx, v.Instance)
	if e != nil || !exactSTLLifecycleSpec(v, after) || after.Link.ProviderIdentity != i.Link.ProviderIdentity || after.Link.DesiredLifecycle != i.Link.DesiredLifecycle {
		return InstanceObservation{}, nil, errors.New("selected STL intent changed during lifecycle observation")
	}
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
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if !slices.Contains(caps.ConditionalOperations, op) {
		return NoEffect(errors.New("selected STL provider has no exact guarded lifecycle operation"))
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
