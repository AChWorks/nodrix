package controller

import (
	"context"
	"errors"
	"net/netip"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// A batch is a review envelope, not another owner of native resources.
// Workflow IDs, rather than positions, remain the durable retry handles.
type CreationBatchDraft struct {
	Paths []PairCreationDraft `json:"paths"`
}
type CreationBatchReview struct {
	Paths []CreationOwnerReview `json:"paths"`
}
type CreationBatchResult struct {
	Paths []CreationPathResult `json:"paths"`
}
type CreationPathResult struct {
	WorkflowID string `json:"workflow_id"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
}

func (s *Store) PreviewPanelCreationBatch(ctx context.Context, d CreationBatchDraft, owner string) (CreationBatchReview, error) {
	return s.previewBatchWithInventory(ctx, d, nil, func(path PairCreationDraft) (CreationOwnerReview, error) {
		return s.PreviewPanelCreationPair(ctx, path, owner)
	})
}

func (s *Store) ConfirmPanelCreationBatch(ctx context.Context, v CreationBatchReview, owner string) (CreationBatchResult, error) {
	if owner == "" {
		return CreationBatchResult{}, accessDenied()
	}
	actor := creationPanelActor(owner)
	return confirmCreationBatch(ctx, v, func(r CreationOwnerReview) (CreationPlanRecord, error) {
		return s.checkedHumanReview(r, actor, creationPanelOwnerOrigin)
	}, func(plan CreationPlanRecord) (CreationPlanRecord, error) {
		return s.confirmCreationPlan(ctx, plan, creationPanelAuthorizer(actor, owner))
	})
}

func previewCreationBatch(ctx context.Context, d CreationBatchDraft, preview func(PairCreationDraft) (CreationOwnerReview, error)) (CreationBatchReview, error) {
	var v CreationBatchReview
	var plans []CreationPlanRecord
	for _, path := range d.Paths {
		if err := ctx.Err(); err != nil {
			return CreationBatchReview{}, err
		}
		r, err := preview(path)
		if err != nil {
			return CreationBatchReview{}, err
		}
		v.Paths = append(v.Paths, r)
		plans = append(plans, r.Plan)
	}
	if err := validateCreationBatch(plans); err != nil {
		return CreationBatchReview{}, err
	}
	// Two routes may deliberately share an endpoint. Warn on both
	// paths without treating address equality as exclusive ownership.
	addresses := map[accessPair]int{}
	for i, path := range v.Paths {
		for _, stage := range path.Plan.Stages {
			for _, c := range stage.Commands {
				for _, addr := range privateEndpoints(c.Resource) {
					key := accessPair{c.Node, addr.String()}
					if prev, ok := addresses[key]; ok && prev != i {
						v.Paths[prev].AddressOverlap = true
						v.Paths[i].AddressOverlap = true
					}
					addresses[key] = i
				}
			}
		}
	}
	return v, nil
}

// Consult the same retained and pending intent used by suggestions,
// once per selected node. Do not turn a capability read into a prerequisite
// or expose another workflow's specification to a delegated caller.
func (s *Store) previewBatchWithInventory(ctx context.Context, d CreationBatchDraft, p *accessPrincipal, preview func(PairCreationDraft) (CreationOwnerReview, error)) (CreationBatchReview, error) {
	review, err := previewCreationBatch(ctx, d, preview)
	if err != nil {
		return CreationBatchReview{}, err
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		for i := range review.Paths {
			review.Paths[i].InventoryIncomplete = true
		}
		return review, ctx.Err()
	}
	defer tx.Rollback(ctx)
	nodes := map[string]*connectionPlanningNode{}
	for i := range review.Paths {
		path := &review.Paths[i]
		for _, stage := range path.Plan.Stages {
			for _, c := range stage.Commands {
				if p != nil && !p.allows("capabilities", c.Node, "*", "") {
					path.InventoryIncomplete = true
					continue
				}
				n := nodes[c.Node]
				if n == nil {
					n = &connectionPlanningNode{resources: map[string]bool{}, managedComplete: true}
					if err := readConnectionManagedClaims(ctx, tx, c.Node, n); err != nil {
						n.managedComplete = false
					}
					nodes[c.Node] = n
				}
				if !n.managedComplete {
					path.InventoryIncomplete = true
				}
				if n.resources[c.Resource.Key()] || n.resources[exclusiveCreationClaim(c.Resource)] {
					path.ExistingResource = true
				}
				for _, addr := range privateEndpoints(c.Resource) {
					for _, prefix := range n.prefixes {
						if prefix.Contains(addr) {
							path.AddressOverlap = true
							break
						}
					}
				}
			}
		}
		// Include queued and uncertain reservations in the same advisory
		// as verified binds. Only echo the caller's own selected claim.
		claims, err := creationBindSelections(path.Plan)
		if err != nil {
			path.InventoryIncomplete = true
			continue
		}
		for _, claim := range claims {
			n := nodes[claim.Node]
			if n == nil || slices.Contains(path.BindFindings, claim) {
				continue
			}
			for _, prior := range n.binds {
				if engine.BindClaimsOverlap(prior, claim.Claim) {
					path.BindFindings = append(path.BindFindings, claim)
					break
				}
			}
		}
	}
	return review, ctx.Err()
}

func privateEndpoints(r protocol.Resource) []netip.Addr {
	if r.Address != nil {
		if addr, err := netip.ParseAddr(r.Address.IP); err == nil {
			return []netip.Addr{addr}
		}
	}
	var out []netip.Addr
	if link := r.Link; link != nil {
		for _, raw := range []string{link.Local, link.Peer} {
			if prefix, err := netip.ParsePrefix(raw); err == nil {
				out = append(out, prefix.Addr())
			}
		}
	}
	return out
}

// Validate *all* exact reviews and caller scopes before the first write.
// The ordinary admission transaction then rechecks current authority per
// path. A runtime conflict on one path must not undo a confirmed sibling.
func confirmCreationBatch(ctx context.Context, v CreationBatchReview, check func(CreationOwnerReview) (CreationPlanRecord, error), admit func(CreationPlanRecord) (CreationPlanRecord, error)) (CreationBatchResult, error) {
	var plans []CreationPlanRecord
	for _, r := range v.Paths {
		plan, err := check(r)
		if err != nil {
			return CreationBatchResult{}, err
		}
		plans = append(plans, plan)
	}
	if err := validateCreationBatch(plans); err != nil {
		return CreationBatchResult{}, err
	}
	result := CreationBatchResult{Paths: make([]CreationPathResult, len(plans))}
	for i, plan := range plans {
		row := &result.Paths[i]
		row.WorkflowID = plan.WorkflowID
		if ctx.Err() != nil {
			row.State = "skipped"
			row.Reason = "request_cancelled"
			continue
		}
		_, err := admit(plan)
		if err == nil {
			row.State = "confirmed"
			continue
		}
		// Never forward provider errors or classify an uncertain commit as
		// rejected. Reconcile by workflow ID or replay the exact same review.
		_, failure := accessResultError("", err, true)
		row.State = "unknown"
		if failure.Outcome == "request_rejected" {
			row.State = "failed"
		}
		row.Reason = failure.Error.Stage
		if row.Reason == "" {
			row.Reason = failure.Error.Class
		}
	}
	return result, nil
}

func invalidBatch(stage string) error {
	return diagnostic.Known("creation.batch."+stage, "validation", errors.New("select independent paths to one destination with distinct workflow and native resource identities"))
}

// The adapters own the exact local address and route keys. In particular
// a distinct route metric can legitimately target the same destination.
func exclusiveCreationClaim(r protocol.Resource) string {
	switch {
	case r.Route != nil && r.Route.Metric != nil:
		return (engine.RouteBinding{}).Claims(r)[0]
	case r.Address != nil:
		return (engine.LogicalAddress{}).Claims(r)[0]
	}
	return ""
}

// Reuse of the same installed dependency is intentional. An ensure of
// that dependency by a sibling in the same batch is not independent.
func validateCreationBatch(plans []CreationPlanRecord) error {
	if len(plans) == 0 {
		return invalidBatch("identity")
	}
	seen := map[string]bool{}
	owned := map[accessPair]string{}
	operations := map[string]string{}
	claims := map[accessPair]string{}

	var combined CreationPlanRecord
	for _, p := range plans {
		if p.Pair == nil || !p.Pair.valid() || !protocol.ValidID(p.WorkflowID) || seen[p.WorkflowID] || combined.Pair != nil && p.Pair.NodeB != combined.Pair.NodeB {
			return invalidBatch("identity")
		}
		seen[p.WorkflowID] = true
		if p.Revision != 1 || p.BaseStageRevision != 0 || len(p.Stages) == 0 {
			return invalidBatch("operation")
		}
		combined.Pair = p.Pair
		combined.Stages = append(combined.Stages, p.Stages...)
		for _, stage := range p.Stages {
			for _, c := range stage.Commands {
				if c.Action != "ensure" {
					return invalidBatch("operation")
				}
				key := accessPair{c.Node, c.Resource.Key()}
				if prev := owned[key]; prev != "" && prev != p.WorkflowID {
					return invalidBatch("resource")
				}
				owned[key] = p.WorkflowID
				if claim := exclusiveCreationClaim(c.Resource); claim != "" {
					k := accessPair{c.Node, claim}
					if other := claims[k]; other != "" && other != key.Resource {
						return invalidBatch("resource")
					}
					claims[k] = key.Resource
				}
				if prev := operations[c.ID]; prev != "" && prev != p.WorkflowID {
					return invalidBatch("operation")
				}
				operations[c.ID] = p.WorkflowID
				if c.QuickPairing != nil {
					id := c.QuickPairing.Selection.Handoff.ID
					if old := operations["handoff:"+id]; old != "" && old != p.WorkflowID {
						return invalidBatch("resource")
					}
					operations["handoff:"+id] = p.WorkflowID
				}
			}
		}
	}
	for _, p := range plans {
		for _, stage := range p.Stages {
			for _, c := range stage.Commands {
				for _, dep := range resourceAccessPairs(c.Node, c.Resource) {
					if prev := owned[dep]; prev != "" && prev != p.WorkflowID {
						return invalidBatch("resource")
					}
				}
			}
			for _, d := range stage.Dependencies {
				if prev := owned[accessPair{d.Node, d.Resource}]; prev != "" && prev != p.WorkflowID {
					return invalidBatch("resource")
				}
			}
		}
	}
	return validateCreationBindSelections(combined)
}
