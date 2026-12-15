package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Activation is orthogonal to configuration ownership. Stopped means
// verified durable native pause/disable, not merely a missing process.
// Drifted permits an explicit lifecycle correction only when the native
// adapter independently proves ownership of the exact configuration.
type InstanceObservation struct {
	State    string
	Owned    bool
	Identity string
	Revision string
}

// Optional proof of a genuinely new native incarnation. Ordinary Ensure
// still works if a provider cannot prove creation, or if an already
// existing configuration is repaired/reused. Removal must recheck the
// same incarnation at the provider boundary, never just its name.
type FreshCreationAdapter interface {
	EnsureCreated(context.Context, protocol.Resource) (InstanceObservation, error)
	RemoveCreated(context.Context, protocol.Resource, InstanceObservation) error
}

// SelectedRemovalAdapter rechecks the inspected native incarnation at
// the provider mutation boundary. Unlike automatic creation cleanup,
// explicit removal also supports owned stopped or drifted instances.
type SelectedRemovalAdapter interface {
	RemoveInstance(context.Context, protocol.Resource, InstanceObservation) error
}

type InstanceLifecycleAdapter interface {
	ObserveInstance(context.Context, protocol.Resource) (InstanceObservation, error)
	ChangeInstance(context.Context, protocol.Resource, string, InstanceObservation) error
}

func nativeActivationIdentity(dir string) (string, error) {
	var identity string
	for _, path := range []string{dir, filepath.Join(dir, "owner.json")} {
		st, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		info, ok := st.Sys().(*syscall.Stat_t)
		if !ok || info.Uid != 0 || st.Mode()&os.ModeSymlink != 0 {
			return "", ErrForeign
		}
		identity += fmt.Sprintf("%d:%d:%d:%d;", info.Dev, info.Ino, info.Ctim.Sec, info.Ctim.Nsec)
	}
	return protocol.Digest([]byte(identity)), nil
}

func bindNativeActivation(o InstanceObservation, before string, dir string, props map[string]string) (InstanceObservation, error) {
	after, err := nativeActivationIdentity(dir)
	if err != nil {
		return InstanceObservation{}, err
	}
	if before != after || o.Owned && after == "" || !o.Owned && after != "" {
		return InstanceObservation{}, errors.New("native configuration identity changed during activation readback")
	}
	o.Identity = after
	if o.Owned {
		o.Revision = protocol.Digest([]byte(after + "|" + o.State + "|" + props["ActiveState"] + "|" + props["UnitFileState"] + "|" + props["MainPID"]))
	}
	return o, nil
}

func nativeServiceActivation(o Observation, configVerified bool, p map[string]string) (InstanceObservation, error) {
	if !o.Present && o.Exact {
		return InstanceObservation{State: protocol.InstanceAbsent}, nil
	}
	if !o.Present || !o.Owned || !configVerified {
		return InstanceObservation{}, ErrForeign
	}
	if o.Exact {
		return InstanceObservation{State: protocol.InstanceActive, Owned: true}, nil
	}
	if nativeUnitStopped(p) {
		return InstanceObservation{State: protocol.InstanceStopped, Owned: true}, nil
	}
	return InstanceObservation{State: protocol.InstanceDrifted, Owned: true}, nil
}

// No configuration publication or removal. A restart is scoped to this
// selected service and is deliberately not inferred from active readback.
func changeNativeActivation(ctx context.Context, action string, selected InstanceObservation, observe func(context.Context) (InstanceObservation, error), stop, start func(context.Context) error) error {
	o, err := observe(ctx)
	if err != nil {
		return NoEffect(err)
	}
	if !o.Owned || o.Identity != selected.Identity || o.Revision != selected.Revision {
		return NoEffect(ErrForeign)
	}
	switch action {
	case "stop":
		if o.State == protocol.InstanceStopped {
			return nil
		}
		return stop(ctx)
	case "start":
		if o.State == protocol.InstanceActive {
			return nil
		}
		return start(ctx)
	case "restart":
		if o.State != protocol.InstanceStopped {
			if err = stop(ctx); err != nil {
				return err
			}
			// Once the first effect is attempted, a later precondition
			// refusal cannot truthfully classify the whole operation as no-effect.
			stopped, readErr := observe(ctx)
			if readErr != nil || !stopped.Owned || stopped.Identity != selected.Identity || stopped.State != protocol.InstanceStopped {
				return errors.New("restart stop completed but selected native configuration could not be requalified")
			}
			if err = start(ctx); err != nil {
				return errors.New("selected service stopped; restart completion unverified: " + err.Error())
			}
			return nil
		}
		return start(ctx)
	default:
		return NoEffect(errors.New("unsupported native instance action"))
	}
}

func (b Backhaul) ObserveInstance(ctx context.Context, v protocol.Resource) (InstanceObservation, error) {
	b, err := b.selected(v)
	if err != nil {
		return InstanceObservation{}, err
	}
	dir, _ := b.instance(v)
	before, err := nativeActivationIdentity(dir)
	if err != nil {
		return InstanceObservation{}, err
	}
	o, r, err := b.readback(ctx, v, syncDir)
	if err != nil {
		return InstanceObservation{}, err
	}
	p := map[string]string{"ActiveState": r.UnitActiveState, "UnitFileState": r.UnitFileState}
	if r.MainPID != nil {
		p["MainPID"] = strconv.Itoa(*r.MainPID)
	}
	activation, err := nativeServiceActivation(o, r.ConfigurationState == "verified", p)
	if err != nil {
		return InstanceObservation{}, err
	}
	return bindNativeActivation(activation, before, dir, p)
}
func (b Backhaul) ChangeInstance(ctx context.Context, v protocol.Resource, action string, selected InstanceObservation) error {
	b, err := b.selected(v)
	if err != nil {
		return NoEffect(err)
	}
	dir, unit := b.instance(v)
	return changeNativeActivation(ctx, action, selected, func(ctx context.Context) (InstanceObservation, error) { return b.ObserveInstance(ctx, v) }, func(ctx context.Context) error { return b.nativeUnit().stop(ctx, unit, dir) }, func(ctx context.Context) error {
		// Existing exact owned repair path checks stopped configuration
		// and process state again immediately before start.
		return b.Repair(ctx, v)
	})
}

func (b FRP) ObserveInstance(ctx context.Context, v protocol.Resource) (InstanceObservation, error) {
	i, err := b.instance(v)
	if err != nil {
		return InstanceObservation{}, err
	}
	return i.observeInstance(ctx)
}
func (i frpNativeInstance) observeInstance(ctx context.Context) (InstanceObservation, error) {
	before, err := nativeActivationIdentity(i.dir)
	if err != nil {
		return InstanceObservation{}, err
	}
	o, s, err := i.inspect(ctx)
	if err != nil {
		return InstanceObservation{}, err
	}
	activation, err := nativeServiceActivation(o, s.marker != nil && !s.removing, s.unit)
	if err != nil {
		return InstanceObservation{}, err
	}
	return bindNativeActivation(activation, before, i.dir, s.unit)
}
func (b FRP) ChangeInstance(ctx context.Context, v protocol.Resource, action string, selected InstanceObservation) error {
	i, err := b.instance(v)
	if err != nil {
		return NoEffect(err)
	}
	return changeNativeActivation(ctx, action, selected, i.observeInstance, func(ctx context.Context) error { return i.service.stop(ctx, i.unit, i.dir) }, i.repair)
}
