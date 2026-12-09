package engine

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Reuse provider ownership, activation and guarded native transactions.
// No direct MTU or TX queue write, no peer probe or helper duplication.
type STLTuningAdapter interface {
	InstanceLifecycleAdapter
	TuneSTL(context.Context, protocol.Command, InstanceObservation) error
}

func exactSTLTuning(l *protocol.Link, saved *stlSavedLink) bool {
	if l.Native == nil {
		return true
	}
	if l.Native.MTU != nil && (saved.MTU == nil || *l.Native.MTU != *saved.MTU) {
		return false
	}
	if l.Native.TXQueue != nil && (saved.TXQueue == nil || *l.Native.TXQueue != *saved.TXQueue) {
		return false
	}
	return true
}

// An explicit saved policy is different from live evidence. For paused
// absent interfaces, the saved policy is applied by the provider at resume;
// consume the provider's reported effective observation if available.
type stlTXQueueObservation struct {
	Saved     protocol.STLTXQueuePolicy `json:"saved"`
	Effective *uint32                   `json:"effective_packets"`
	State     string                    `json:"state"`
}

func (s STL) TuneSTL(ctx context.Context, c protocol.Command, selected InstanceObservation) error {
	if c.Action != protocol.STLTuneAction || c.Validate() != nil {
		return NoEffect(errors.New("invalid selected STL tuning"))
	}
	v, t := c.Resource, c.STLTuning
	o, p, err := s.observeInstance(ctx, v)
	if err != nil {
		return NoEffect(err)
	}
	if p == nil || o != selected || !o.Owned || o.State != t.Selection.NativeState {
		return NoEffect(ErrForeign)
	}
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		return NoEffect(err)
	}
	b, e := v.Link.STLNativeMode()
	mode, ok := caps.mode(b, e)
	op, value := "set-mtu", ""
	enabled := mode.LocalMTUEdit
	if t.MTU != nil {
		value = t.MTU.Mode
		if value == "manual" {
			value = strconv.Itoa(t.MTU.Bytes)
		}
	} else {
		op = "set-tx-queue"
		enabled = mode.LocalTXQueueEdit
		value = "unmanaged"
		if t.TXQueue.Managed {
			value = strconv.FormatUint(uint64(t.TXQueue.Packets), 10)
		}
	}
	if !ok || caps.IntentSchema != 1 || caps.ResponseSchema != 1 || !providerAdvertises(enabled) ||
		!slices.Contains(caps.ConditionalOperations, op) || !slices.Contains(caps.ExpectedDependentOperations, op) {
		return NoEffect(errors.New("selected STL provider lacks guarded native tuning capability"))
	}
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		return NoEffect(err)
	}
	if !exactSTLLifecycleSpec(v, i) || i.Link.ProviderIdentity.Incarnation != p.ExpectedIncarnation ||
		i.Link.ProviderIdentity.Revision != p.ExpectedRevision {
		return NoEffect(ErrForeign)
	}
	deps := slices.Clone(i.KnownDependents)
	slices.Sort(deps)
	args := []string{"link", op, v.Instance, value, "--confirm", v.Instance}
	// Provider owns dependency impact admission. Never imply permission
	// to disrupt a dependency merely from a successful preview.
	if t.AllowDependent {
		if !slices.Equal(t.ExpectedDependents, deps) {
			return NoEffect(errors.New("selected STL dependent set changed"))
		}
		args = append(args, "--allow-dependent")
	}
	depArg := "none"
	if len(deps) > 0 {
		depArg = strings.Join(deps, ",")
	}
	args = append(args, "--expected-dependents", depArg)
	r, err := s.callSelected(ctx, nil, v.Instance, op, p, args...)
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_"+strings.ReplaceAll(op, "-", "_") || r.Removed {
		return errors.New("unexpected STL tuning receipt")
	}
	return nil
}
