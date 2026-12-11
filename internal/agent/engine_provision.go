package agent

import (
	"context"
	"errors"
	"maps"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// EngineRequirement carries only the validated provider role and native
// mode of an already authorized operation. Local installation policy
// owns artifact sources, paths, identities and native prerequisites.
type EngineRequirement struct {
	Component string
	Mode      string
	ReuseOnly bool // explicit adoption: bind existing provider, never install
}

// On a mode-specific failure after durable local profile selection, return
// the complete verified configured registry and the original error. A nil
// registry means no new verified configuration is available.
type EngineProvisioner func(context.Context, EngineRequirement) (engine.Registry, error)

type preparationMode uint8

const (
	prepareInline preparationMode = iota
	prepareDeferred
	prepareOnly
)

var errEnginePreparationDeferred = errors.New("admitted operation awaits local provider preparation")

func (j *Journal) needsEnginePreparation(req EngineRequirement) bool {
	if j.provisionEngine == nil || !supportsEnginePreparation(req) {
		return false
	}
	if engineRequirementMissing(j.adapterRegistry(), req) {
		return true
	}
	if req.ReuseOnly {
		return false
	}
	if req.Component == "stl" {
		_, prepared := j.preparedModes.Load(req.Mode)
		return !prepared
	}
	return false
}

func requirementFor(v protocol.Resource) EngineRequirement {
	req := EngineRequirement{Component: v.Engine}
	switch v.Engine {
	case "stl":
		if v.Link != nil {
			req.Mode = v.Link.Backend
		}
	case "frp":
		if v.FRP != nil && v.FRP.Server != nil {
			req.Component = "frps"
		} else {
			req.Component = "frpc"
		}
	}
	return req
}

func engineRequirementMissing(r engine.Registry, req EngineRequirement) bool {
	switch req.Component {
	case "stl", "backhaul", "address", "route":
		return r[req.Component] == nil
	case "frps", "frpc":
		a := r["frp"]
		if a == nil {
			return true
		}
		// The ordinary adapter has separately configured native roles.
		if f, ok := a.(engine.FRP); ok {
			if req.Component == "frps" {
				return f.Server == nil
			}
			return f.Client == nil
		}
	}
	return false
}

func (j *Journal) adapterRegistry() engine.Registry {
	p := j.adapters.Load()
	if p == nil {
		return nil
	}
	return *p
}

func (j *Journal) publishAdapters(r engine.Registry) {
	// Callers construct a complete immutable registry (including route
	// resolvers bound to that snapshot). Never mutate a published map.
	snapshot := maps.Clone(r)
	j.adapters.Store(&snapshot)
}

// ConfigureEngineProvisioning is a local runtime setup hook. Call before
// starting the management or local listener. No network API exposes it.
func (j *Journal) ConfigureEngineProvisioning(p EngineProvisioner) {
	j.provisionEngine = p
}

func supportsEnginePreparation(req EngineRequirement) bool {
	if req.ReuseOnly {
		return req.Component == "stl"
	}
	switch req.Component {
	case "stl", "backhaul", "frps", "frpc", "address", "route":
		return true
	}
	return false
}

func (j *Journal) ensureEngine(ctx context.Context, req EngineRequirement) error {
	j.provisionMu.Lock()
	defer j.provisionMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !j.needsEnginePreparation(req) {
		if engineRequirementMissing(j.adapterRegistry(), req) {
			return errors.New("selected engine is not configured")
		}
		return nil
	}
	if j.provisionEngine == nil {
		return errors.New("selected engine is not configured")
	}
	next, err := j.provisionEngine(ctx, req)
	if next == nil {
		if err != nil {
			return err
		}
		return errors.New("selected engine preparation did not establish configured capability")
	}
	if engineRequirementMissing(next, req) {
		return errors.Join(err, errors.New("selected engine preparation did not establish configured capability"))
	}
	// Existing capabilities must not disappear during first-use setup.
	for name, a := range j.adapterRegistry() {
		if a != nil && next[name] == nil {
			return errors.Join(err, errors.New("engine preparation lost an existing configured adapter"))
		}
	}
	// A provisioner can return the complete verified configured snapshot
	// with a mode-specific error. The configuration remains observable,
	// but the original effect must fail and later preparation must retry.
	j.publishAdapters(next)
	if err != nil {
		return err
	}
	if req.Component == "stl" && !req.ReuseOnly {
		j.preparedModes.Store(req.Mode, true)
	}
	return nil
}
