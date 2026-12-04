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
