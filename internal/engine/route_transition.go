package engine

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Optional native pre/post-selection checks. This is a local FIB snapshot
// scoped to the native observer's source/UID context, not a payload proof.
// The Journal retains effect admission, locks, claims and reconciliation.
type RouteTransitionObserver interface {
	CheckRouteTransition(context.Context, protocol.Resource, protocol.RouteTransition) (bool, string, string, error)
	VerifyRouteTransition(context.Context, protocol.Resource, protocol.RouteTransition) (string, error)
}

// Optional additional provenance for explicitly bound recovery decisions.
// Manual route transitions retain the existing adapter contract. Resolve
// the native link identity through the adapter, then observe the kernel
// attachment using the same projection as independent path workloads.
type RouteAttachmentObserver interface {
	ObserveRouteAttachments(context.Context, protocol.Resource, protocol.RouteTransition) (target, guard *protocol.PathInterfaceObservation, err error)
}

func (r RouteBinding) ObserveRouteAttachments(ctx context.Context, target protocol.Resource, t protocol.RouteTransition) (*protocol.PathInterfaceObservation, *protocol.PathInterfaceObservation, error) {
	if err := t.Validate(target, protocol.RoutePrepareAction); err != nil {
		// Switch carries the exact preparation token and ownership revisions.
		if err = t.Validate(target, protocol.RouteSwitchAction); err != nil {
			return nil, nil, err
		}
	}
	guardName, err := r.link(ctx, t.Guard.Route.LinkID)
	if err != nil {
		return nil, nil, err
	}
	guard := observePathInterface(protocol.PathEndpoint{Interface: guardName})
	if guard == nil {
		return nil, nil, errors.New("native guard attachment unavailable")
	}
	targetName, err := r.link(ctx, target.Route.LinkID)
	if err != nil {
		if t.Mode == "withdraw" {
			return nil, guard, nil
		}
		return nil, nil, err
	}
	primary := observePathInterface(protocol.PathEndpoint{Interface: targetName})
	if primary == nil && t.Mode == "restore" {
		return nil, nil, errors.New("native target attachment unavailable")
	}
	return primary, guard, nil
}

func (r RouteBinding) CheckRouteTransition(ctx context.Context, target protocol.Resource, t protocol.RouteTransition) (bool, string, string, error) {
	g, row, err := r.inspectRoute(ctx, t.Guard, true)
	if err != nil {
		return false, "", "", err
	}
	if !g.Present || !g.Exact || !g.Owned || row == nil || slices.Contains(row.Flags, "linkdown") {
		return false, "", "", errors.New("standby slot is not exact and locally usable")
	}
	o, row, err := r.inspectRoute(ctx, target, true)
	if err != nil {
		return false, "", "", err
	}
	if !o.Exact || o.Present && (!o.Owned || row == nil) {
		return false, "", "", errors.New("primary route identity or absence unqualified")
	}
	if t.Mode == "restore" {
		if o.Present {
			return true, "", "", errors.New("retired primary slot is occupied")
		}
		// Resolve the currently verified attachment and logical endpoints
		// before a restoration; Ensure repeats its exclusive add preflight.
		if _, err = r.link(ctx, target.Route.LinkID); err != nil {
			return false, "", "", err
		}
		usable, local, err := r.endpoints(ctx, target.Route)
		if err != nil {
			return false, "", "", err
		}
		if !usable || local {
			return false, "", "", errors.New("primary logical endpoints unqualified")
		}
	}
	// Accept only a positively identified FIB selection. A missing
	// primary can be retired without re-adding it when standby is selected.
	obs, err := r.ObserveRouteSelection(ctx, t.Guard)
	if err != nil {
		return o.Present, "", "", err
	}
	if obs.SlotState == "verified" && obs.Selection != nil && obs.Selection.State == "selected" && !obs.Selection.LinkDown {
		return o.Present, "guard", obs.Selection.Device, nil
	}
	if t.Mode == "withdraw" && o.Present {
		obs, err = r.ObserveRouteSelection(ctx, target)
		if err != nil {
			return true, "", "", err
		}
		if obs.SlotState == "verified" && obs.Selection != nil && obs.Selection.State == "selected" {
			// The known next main-table metric slot must be the selected
			// standby. Higher-metric candidates are deliberately allowed.
			// Do not remove an active route if a third known slot would win.
			rows, err := r.routeInventory(ctx, target.Route)
			if err != nil {
				return true, "", "", err
			}
			for _, raw := range rows {
				var row routeRow
				if json.Unmarshal(raw, &row) != nil {
					return true, "", "", errors.New("native route precedence inventory unqualified")
				}
				if row.Metric != *target.Route.Metric && row.Metric != *t.Guard.Route.Metric && row.Metric < *t.Guard.Route.Metric {
					return true, "", "", errors.New("another native metric slot precedes selected standby; select the actual eligible successor")
				}
			}
			return true, "target", obs.Selection.Device, nil
		}
	}
	return o.Present, "", "", errors.New("current scoped FIB does not select either qualified route")
}

func (r RouteBinding) VerifyRouteTransition(ctx context.Context, target protocol.Resource, t protocol.RouteTransition) (string, error) {
	selected := target
	if t.Mode == "withdraw" {
		selected = t.Guard
	}
	// Both the effect target and the retained standby must remain
	// independently qualified; never infer selection from a metric.
	o, err := r.Inspect(ctx, target)
	if err != nil {
		return "", err
	}
	if !o.Exact || o.Present != (t.Mode == "restore") || o.Present && !o.Owned {
		return "", errors.New("transition effect no longer exact")
	}
	g, row, err := r.inspectRoute(ctx, t.Guard, true)
	if err != nil {
		return "", err
	}
	if !g.Present || !g.Exact || !g.Owned || row == nil || slices.Contains(row.Flags, "linkdown") {
		return "", errors.New("standby readback unqualified")
	}
	obs, err := r.ObserveRouteSelection(ctx, selected)
	if err != nil {
		return "", err
	}
	if obs.SlotState != "verified" || obs.Selection == nil || obs.Selection.State != "selected" || obs.Selection.LinkDown {
		return "", errors.New("expected scoped FIB selection unqualified")
	}
	return obs.Selection.Device, nil
}
