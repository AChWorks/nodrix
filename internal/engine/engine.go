package engine

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type Observation struct {
	Present bool
	Exact   bool
	// Owned identifies independently verified adapter-owned artifacts even
	// when the service has not reached its desired operational state.
	Owned  bool
	Detail string
	// PassiveLink is optional, local read-only evidence from the same
	// verified native inspection. It is not used to admit host effects.
	PassiveLink *NativeLinkReading
	// Opaque provider selection obtained from the same exact inspection.
	ThroughputRevision string
}

// Inspect must distinguish observed absence, exact state, foreign/drifted
// state and unknown errors. No adapter may report local effect as peer health.
type Adapter interface {
	Inspect(context.Context, protocol.Resource) (Observation, error)
	Ensure(context.Context, protocol.Resource) error
	Remove(context.Context, protocol.Resource) error
	Claims(protocol.Resource) []string
}

// Optional cause-specific repair of an existing, independently owned
// native resource. It must never create a missing configuration or blindly
// restart an active service. Adapters own the current native precondition.
type RepairAdapter interface {
	Repair(context.Context, protocol.Resource) error
}

// RouteAttachmentResolver is an optional native L3 capability. The
// provider verifies the selected resource's actual local attachment; it
// does not admit route effects or grant ownership. The route adapter still
// verifies its exact FIB slot, and the Journal owns authority/dependencies.
type RouteAttachmentResolver interface {
	ResolveRouteAttachment(context.Context, string) (string, error)
}

// Optional provider-specific destination resolution for native route
// creation. This is separate from verifying an existing attachment for
// ownership/readback/removal, and does not claim reachability.
type RouteDestinationResolver interface {
	ResolveRouteDestination(context.Context, string, string) (string, error)
}

type Registry map[string]Adapter

// Configured returns a deterministic snapshot of the actual registry.
// An installed engine can still fail its own runtime inspection.
func (r Registry) Configured() []string {
	names := make([]string, 0, len(r))
	for name, adapter := range r {
		if adapter != nil {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func (r Registry) For(v protocol.Resource) (Adapter, error) {
	a := r[v.Engine]
	if a == nil {
		return nil, fmt.Errorf("adapter %s not configured", v.Engine)
	}
	return a, nil
}

// ResolveRouteAttachment dispatches only to the explicitly selected
// configured provider. An absent or unsupported capability cannot fall
// back to an arbitrary device name or to another engine.
func (r Registry) ResolveRouteAttachment(ctx context.Context, ref protocol.AttachmentRef) (string, error) {
	a, ok := r[ref.Engine].(RouteAttachmentResolver)
	if !ok || a == nil {
		return "", fmt.Errorf("adapter %s has no configured native route attachment capability", ref.Engine)
	}
	name, err := a.ResolveRouteAttachment(ctx, ref.Instance)
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", errors.New("native route attachment identity unavailable")
	}
	return name, nil
}

func (r Registry) ResolveRouteDestination(ctx context.Context, ref protocol.AttachmentRef, destination string) (string, error) {
	if a, ok := r[ref.Engine].(RouteDestinationResolver); ok && a != nil {
		name, err := a.ResolveRouteDestination(ctx, ref.Instance, destination)
		if err != nil {
			return "", err
		}
		if name == "" {
			return "", errors.New("native route attachment identity unavailable")
		}
		return name, nil
	}
	return r.ResolveRouteAttachment(ctx, ref)
}

var ErrForeign = errors.New("foreign or changed resource; explicit reconciliation required")

// noEffectError is used only when an adapter can prove that it did not
// attempt any external mutation. An error from a mutating command itself
// must remain uncertain unless its contract proves otherwise.
type noEffectError struct{ error }

func (e noEffectError) Unwrap() error { return e.error }

func NoEffect(err error) error {
	if err == nil {
		return nil
	}
	return noEffectError{err}
}

func IsNoEffect(err error) bool {
	var e noEffectError
	return errors.As(err, &e)
}
