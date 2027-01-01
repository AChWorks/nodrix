package protocol

import "slices"

// CommandPoll is the authenticated peer's command contract. The Agent
// applies its local readiness to a copy for dispatch. Retained receipts
// can still be delivered when an adapter is no longer configured.
func (v JoinResult) CommandPoll() PollRequest {
	return PollRequest{
		Version: v.Version, Node: v.Node, Epoch: v.Epoch, WriterGeneration: v.WriterGeneration,
		ProbeControl: v.ProbeControl, ProbeCatalog: v.ProbeCatalog,
		LinkDiagnosis: v.LinkDiagnosis, NativeRepair: v.NativeRepair,
		PathWorkload: v.PathWorkload, PathService: v.PathWorkload && v.PathService,
		RouteTransition:      v.RouteTransition,
		RouteCancellation:    v.RouteTransition && v.RouteCancellation,
		RouteRecovery:        v.RouteTransition && v.RouteCancellation && v.RouteRecovery,
		TypedRouteAttachment: v.TypedRouteAttachment,
		ResourceFeatures:     SharedResourceFeatures(v.ResourceFeatures),
	}
}

type DispatchDecision uint8

const (
	DispatchBlocked    DispatchDecision = iota // hold this scope at its current head
	DispatchSkipAction                         // peer understands the resource but lacks this optional action
	DispatchReady
)

// Dispatch checks codec support before optional actions. A missing
// diagnosis capability can leave ordinary inspection available, but a
// resource the peer cannot decode must never be silently overtaken.
// This is capability negotiation only. Validation, authority and native
// readiness are independent checks at their respective boundaries.
func (c Command) Dispatch(p PollRequest, canceled bool) DispatchDecision {
	if c.UsesTypedAttachment() && !p.TypedRouteAttachment || !c.ResourceFeatureSupported(p.ResourceFeatures) {
		return DispatchBlocked
	}
	switch {
	case c.IsPathWorkload():
		if !p.PathWorkload || c.Action == PathServiceAction && !p.PathService {
			return DispatchBlocked
		}
	case c.Resource.Engine == "probe":
		if !p.ProbeControl {
			return DispatchBlocked
		}
	case c.IsRouteTransition():
		if c.RouteTransition == nil {
			return DispatchBlocked
		}
		if !p.RouteTransition || c.RouteTransition.RecoverySHA256 != "" && !(p.RouteCancellation && p.RouteRecovery) {
			return DispatchSkipAction
		}
		if canceled && c.Action == RouteSwitchAction && !p.RouteCancellation {
			return DispatchBlocked
		}
	case c.Action == "repair" && !p.NativeRepair, c.Action == "measure" && !p.LinkDiagnosis:
		return DispatchSkipAction
	}
	return DispatchReady
}

// QueueLookahead lists actions that may need a successor considered in
// the same poll. It bounds reads only. Dispatch decides each actual head,
// including typed guards, recovery and cancellation.
func (p PollRequest) QueueLookahead() []string {
	actions := []string{}
	if !p.LinkDiagnosis {
		actions = append(actions, "measure")
	}
	if !p.NativeRepair {
		actions = append(actions, "repair")
	}
	if !p.RouteTransition || !p.RouteCancellation || !p.RouteRecovery {
		actions = append(actions, RoutePrepareAction, RouteSwitchAction)
	}
	return actions
}

// ReceiptSupported includes optional evidence that may have been produced
// before a restart or peer change. Never strip it to fit a new session.
func (c Command) ReceiptSupported(p PollRequest, r Receipt, pathSTLNativeReport bool) bool {
	if c.Dispatch(p, false) != DispatchReady {
		return false
	}
	if c.IsPathWorkload() && r.PathResult != nil && r.PathResult.Native != nil &&
		r.PathResult.Native.Executor == PathSTLExecutor && !pathSTLNativeReport {
		return false
	}
	return (r.CreationNativeIdentity == "" || slices.Contains(p.ResourceFeatures, ResourceFeatureCreationCleanup)) &&
		(r.EnsureContinuity == "" || slices.Contains(p.ResourceFeatures, ResourceFeatureEnsureContinuity))
}
