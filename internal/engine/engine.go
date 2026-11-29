package engine

import (
	"context"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/protocol"
)

type Observation struct {
	Present bool
	Exact   bool
	// Owned identifies independently verified adapter-owned artifacts even
	// when the service has not reached its desired operational state.
	Owned  bool
	Detail string
}

// Inspect must distinguish observed absence, exact state, foreign/drifted
// state and unknown errors. No adapter may report local effect as peer health.
type Adapter interface {
	Inspect(context.Context, protocol.Resource) (Observation, error)
	Ensure(context.Context, protocol.Resource) error
	Remove(context.Context, protocol.Resource) error
	Claims(protocol.Resource) []string
}
type Registry map[string]Adapter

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
