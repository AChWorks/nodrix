package protocol

import (
	"encoding/json"
	"errors"
	"strings"
)

// RouteTransition explicitly selects two independently managed native
// IPv4 host-route slots for the same logical direction. The lower-metric
// primary is the target; the higher-metric route remains staged. This
// is one supported native transition, not a universal route model.
type RouteTransition struct {
	PlanID         string   `json:"plan_id,omitempty"`
	PlanSHA256     string   `json:"plan_sha256,omitempty"`
	PeerNode       string   `json:"peer_node,omitempty"`
	Mode           string   `json:"mode"`
	Guard          Resource `json:"guard"`
	GuardFence     int64    `json:"guard_fence"`
	PreparationID  string   `json:"preparation_id,omitempty"`
	TargetRevision string   `json:"target_revision,omitempty"`
	GuardRevision  string   `json:"guard_revision,omitempty"`
	RecoverySHA256 string   `json:"recovery_sha256,omitempty"`
}

const RoutePrepareAction = "route_prepare"
const RouteSwitchAction = "route_switch"

func (c Command) IsRouteTransition() bool {
	return c.Action == RoutePrepareAction || c.Action == RouteSwitchAction
}
func (c Command) RemovesResource() bool {
	return c.Action == "remove" || c.Action == RouteSwitchAction && c.RouteTransition != nil && c.RouteTransition.Mode == "withdraw"
}
func (c Command) CreatesResource() bool {
	return c.Action == "ensure" || c.Action == RouteSwitchAction && c.RouteTransition != nil && c.RouteTransition.Mode == "restore"
}
func (c Command) UpdatesDesiredResource() bool {
	return c.CreatesResource() || c.RemovesResource() || c.Action == "adopt" || c.IsInstanceLifecycleMutation() || c.Action == CertificateApplyAction || c.Action == STLTuneAction
}
func (c Command) ReadOnlyOperation() bool {
	return c.Action == "inspect" || c.Action == "measure" || c.Action == RoutePrepareAction
}

func (t RouteTransition) Validate(target Resource, action string) error {
	if target.Validate() != nil || t.Guard.Validate() != nil || target.Route == nil || t.Guard.Route == nil || target.Key() == t.Guard.Key() || t.GuardFence < 0 {
		return errors.New("exact distinct native route bindings and guard fence required")
	}
	a, b := target.Route, t.Guard.Route
	if a.Source != b.Source || a.Destination != b.Destination || a.Attachment() == b.Attachment() || *a.Metric >= *b.Metric {
		return errors.New("native transition requires the same logical direction and distinct links with preferred and standby metric slots")
	}
	if (t.PlanID != "" || t.PlanSHA256 != "") && (!ValidID(t.PlanID) || !ValidDigest(t.PlanSHA256) || !ValidID(t.PeerNode)) {
		return errors.New("invalid coordinated route plan identity")
	}
	if t.RecoverySHA256 != "" && (t.PlanID == "" || !ValidDigest(t.RecoverySHA256)) {
		return errors.New("recovery transition requires exact coordinated decision identity")
	}
	if t.PlanID == "" && t.PeerNode != "" {
		return errors.New("peer identity belongs to coordinated plan")
	}
	if t.Mode != "withdraw" && t.Mode != "restore" {
		return errors.New("select withdraw or restore")
	}
	switch action {
	case RoutePrepareAction:
		if t.PreparationID != "" || t.TargetRevision != "" || t.GuardRevision != "" {
			return errors.New("preparation must observe rather than supply ownership revisions")
		}
	case RouteSwitchAction:
		if !ValidID(t.PreparationID) || !ValidDigest(t.TargetRevision) || !ValidDigest(t.GuardRevision) {
			return errors.New("switch requires the exact verified preparation and both ownership revisions")
		}
	default:
		return errors.New("unexpected native transition action")
	}
	return nil
}

// Preparation and local FIB readback are not peer or payload evidence.
type RouteTransitionResult struct {
	TargetRevision   string                    `json:"target_revision"`
	GuardRevision    string                    `json:"guard_revision"`
	Selected         string                    `json:"selected"`
	SelectedDevice   string                    `json:"selected_device,omitempty"` // target, guard, or unverified
	TargetAttachment *PathInterfaceObservation `json:"target_attachment,omitempty"`
	GuardAttachment  *PathInterfaceObservation `json:"guard_attachment,omitempty"`
}

func (r RouteTransitionResult) ValidateFor(c Command, observed string) error {
	if !c.IsRouteTransition() || c.RouteTransition == nil || !ValidDigest(r.TargetRevision) || !ValidDigest(r.GuardRevision) {
		return errors.New("invalid route transition result identity")
	}
	t := c.RouteTransition
	if r.Selected == "unverified" && r.SelectedDevice != "" || r.Selected != "unverified" && (r.SelectedDevice == "" || strings.ContainsAny(r.SelectedDevice, "\x00\r\n")) {
		return errors.New("invalid selected interface evidence")
	}
	if t.RecoverySHA256 != "" && c.Action == RoutePrepareAction {
		if !validRouteAttachment(r.GuardAttachment) || (t.Mode == "restore" || observed == "present" || r.Selected == "target") && !validRouteAttachment(r.TargetAttachment) || (r.TargetAttachment != nil && (!validRouteAttachment(r.TargetAttachment) || r.TargetAttachment.Name == r.GuardAttachment.Name || r.TargetAttachment.Index == r.GuardAttachment.Index)) {
			return errors.New("recovery preparation lacks exact distinct native attachments")
		}
		selected := r.GuardAttachment
		if r.Selected == "target" {
			selected = r.TargetAttachment
		}
		if selected == nil || selected.Name != r.SelectedDevice {
			return errors.New("native attachment and FIB selection differ")
		}
	} else if r.TargetAttachment != nil || r.GuardAttachment != nil {
		return errors.New("unexpected recovery attachment evidence")
	}
	if c.Action == RoutePrepareAction {
		if t.Mode == "withdraw" && ((observed == "present" && (r.Selected == "target" || r.Selected == "guard")) || (observed == "absent" && r.Selected == "guard")) {
			return nil
		}
		if t.Mode == "restore" && observed == "absent" && r.Selected == "guard" {
			return nil
		}
		return errors.New("preparation lacks qualified exact native selection")
	}
	if r.TargetRevision != t.TargetRevision || r.GuardRevision != t.GuardRevision {
		return errors.New("switch result does not match admitted revisions")
	}
	if (t.Mode == "withdraw" && observed == "absent" && (r.Selected == "guard" || r.Selected == "unverified")) ||
		(t.Mode == "restore" && observed == "present" && (r.Selected == "target" || r.Selected == "unverified")) {
		return nil
	}
	return errors.New("invalid switch effect or FIB evidence")
}

func validRouteAttachment(o *PathInterfaceObservation) bool {
	return o != nil && o.Name != "" && !strings.ContainsAny(o.Name, "\x00\r\n") && o.Index > 0 && o.MTU > 0 && !o.ObservedAt.IsZero()
}

// Compare kernel attachment identity, not independent wall-clock timestamps.
func SameRouteAttachment(a, b *PathInterfaceObservation) bool {
	return validRouteAttachment(a) && validRouteAttachment(b) && a.Name == b.Name && a.Index == b.Index && a.MTU == b.MTU
}

// Both central admission and local execution bind to the immutable
// source-qualified preparation. A token is not an authorization grant.
func MatchRoutePreparation(c, prepared Command, r Receipt, source string) bool {
	if c.Action != RouteSwitchAction || c.Validate() != nil || prepared.Action != RoutePrepareAction || prepared.Validate() != nil || r.State != "verified" || r.RouteTransition == nil || r.ValidateFor(prepared, source) != nil {
		return false
	}
	t, p := c.RouteTransition, prepared.RouteTransition
	if c.ID == prepared.ID || t.PreparationID != prepared.ID || c.Node != prepared.Node || c.Epoch != prepared.Epoch || c.WriterGeneration != prepared.WriterGeneration || c.Actor != prepared.Actor || c.Fence != prepared.Fence || t.Mode != p.Mode || t.RecoverySHA256 != p.RecoverySHA256 || t.PlanID != p.PlanID || t.PlanSHA256 != p.PlanSHA256 || t.PeerNode != p.PeerNode || t.GuardFence != p.GuardFence || t.TargetRevision != r.RouteTransition.TargetRevision || t.GuardRevision != r.RouteTransition.GuardRevision {
		return false
	}
	a, _ := json.Marshal(c.Resource)
	b, _ := json.Marshal(prepared.Resource)
	g, _ := json.Marshal(t.Guard)
	h, _ := json.Marshal(p.Guard)
	return string(a) == string(b) && string(g) == string(h)
}
