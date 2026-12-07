package engine

import (
	"context"
	"errors"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Shared selected native intent path. Mode-specific code supplies public
// configuration comparison and creation codecs, not native mutations.
type stlMutationSelection struct {
	guard          *STLSavedPrecondition
	absent, legacy bool
}

func legacySTLResource(v protocol.Resource) bool {
	return v.Link != nil && !v.Link.IsIPsec() && v.Link.Backend != protocol.STLModeWireGuard && !v.Link.UsesPlainNativeConfig()
}

func selectSTLSavedMutation(v protocol.Resource, i stlSavedIntent, p *STLSavedPrecondition) (stlMutationSelection, error) {
	var out stlMutationSelection
	if i.ID != v.Instance {
		return out, ErrForeign
	}
	if i.State == "absent" && len(i.PendingOperations) == 0 {
		out.absent = true
		out.guard = &STLSavedPrecondition{LinkID: v.Instance, ExpectedAbsent: true}
	} else {
		if !exactSTLLifecycleSpec(v, i) {
			return out, ErrForeign
		}
		if i.Link.ProviderIdentity != (stlProviderIdentity{}) {
			out.guard = &STLSavedPrecondition{LinkID: i.ID, ExpectedIncarnation: i.Link.ProviderIdentity.Incarnation, ExpectedRevision: i.Link.ProviderIdentity.Revision}
		} else if !legacySTLResource(v) && v.Link.Backend != protocol.STLModeWireGuard {
			return out, ErrForeign
		}
	}
	if p != nil {
		if out.guard == nil || p.LinkID != out.guard.LinkID || p.ExpectedAbsent != out.guard.ExpectedAbsent ||
			(p.ExpectedIncarnation != "" && p.ExpectedIncarnation != out.guard.ExpectedIncarnation) ||
			(p.ExpectedRevision != "" && p.ExpectedRevision != out.guard.ExpectedRevision) ||
			(!p.ExpectedAbsent && p.ExpectedIncarnation == "" && p.ExpectedRevision == "") {
			return stlMutationSelection{}, ErrForeign
		}
	}
	return out, nil
}

func (s STL) selectMutation(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) (stlMutationSelection, error) {
	if v.Engine != "stl" || v.Validate() != nil {
		return stlMutationSelection{}, errors.New("valid native STL resource required")
	}
	i, err := s.savedIntent(ctx, v.Instance)
	if err != nil {
		if errors.Is(err, errSTLIntentUnavailable) && legacySTLResource(v) && p == nil {
			return stlMutationSelection{legacy: true}, nil
		}
		return stlMutationSelection{}, err
	}
	return selectSTLSavedMutation(v, i, p)
}

func (s STL) runSelectedRepair(ctx context.Context, v protocol.Resource, p *STLSavedPrecondition) error {
	r, err := s.callSelected(ctx, nil, v.Instance, "repair", p, "link", "repair", v.Instance, "--confirm", v.Instance)
	if err != nil {
		return err
	}
	if r.ID != v.Instance || r.Operation != "link_repair" || r.Removed || !stlStatusOK(r) {
		return errors.New("unexpected STL repair receipt")
	}
	return nil
}

// Repair delegates the existing manager operation to STL. It never
// creates a new tunnel from public configuration.
func (s STL) Repair(ctx context.Context, v protocol.Resource) error {
	selected, err := s.selectMutation(ctx, v, nil)
	if err != nil {
		return NoEffect(err)
	}
	if selected.absent {
		return NoEffect(errors.New("native repair requires existing saved intent"))
	}
	if selected.legacy {
		o, err := s.inspectLegacySTL(ctx, v)
		if err != nil || !o.Owned || !o.Present {
			return NoEffect(errors.Join(ErrForeign, err))
		}
	}
	return s.runSelectedRepair(ctx, v, selected.guard)
}
