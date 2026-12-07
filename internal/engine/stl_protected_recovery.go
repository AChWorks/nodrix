package engine

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Specialized protected continuations are local, explicit operator
// invocations. The selected public review is not an atomic provider
// revision guard. The native provider owns its journal, receipt, locks,
// exact original ownership, recovery and credential cleanup.
type protectedContinuation struct {
	command string
	kind    string
}

func protectedBackend(mode string) string {
	if mode == "ipsec" {
		return "ipsec"
	}
	return STLCarrierBackend(mode)
}

// Select an actual documented native command, never arbitrary argv.
// Recovery variants identify native transitions, not one invented
// cross-carrier recovery algorithm.
func protectedContinuationFor(mode, action string) (protectedContinuation, bool) {
	if action == "retire" && protectedBackend(mode) != "" {
		return protectedContinuation{"retire-" + mode, "retire"}, true
	}
	switch mode {
	case "ipsec":
		switch action {
		case "activate-staged":
			return protectedContinuation{"activate-ipsec", "ipsec_pending"}, true
		case "reconcile":
			return protectedContinuation{"reconcile-ipsec", "ipsec_recovery"}, true
		case "reconcile-xfrm":
			return protectedContinuation{"reconcile-xfrm-ipsec", "ipsec_xfrm"}, true
		}
	case "masque":
		if action == "reconcile" {
			return protectedContinuation{"reconcile-masque", "masque_recovery"}, true
		}
	case "quic":
		switch action {
		case "reconcile-original":
			return protectedContinuation{"reconcile-quic-original", "quic_recovery"}, true
		case "reconcile-cold-boot":
			return protectedContinuation{"reconcile-quic-cold-boot", "quic_recovery"}, true
		}
	case "wss":
		switch action {
		case "reconcile-original":
			return protectedContinuation{"reconcile-wss-original", "wss_recovery"}, true
		case "reconcile-vacant":
			return protectedContinuation{"reconcile-wss-vacant", "wss_recovery"}, true
		case "reconcile-repair-vacant":
			return protectedContinuation{"reconcile-wss-repair-vacant", "wss_recovery"}, true
		case "reconcile-removed":
			return protectedContinuation{"reconcile-wss-removed", "wss_recovery"}, true
		case "arm-cold-boot":
			return protectedContinuation{"arm-wss-cold-boot", "wss_recovery"}, true
		case "reconcile-cold-boot":
			return protectedContinuation{"reconcile-wss-cold-boot", "wss_recovery"}, true
		}
	}
	return protectedContinuation{}, false
}

func STLProtectedContinuationSupported(mode, action string) bool {
	_, ok := protectedContinuationFor(mode, action)
	return ok
}

func (c protectedContinuation) selection(mode string, v STLProtectedIntent) bool {
	i := v.Intent
	b := protectedBackend(mode)
	if b == "" || v.SelectedBackend != b || i.Schema != 1 || i.RetainedIdentity == nil || !protocol.ValidSTLLinkID(i.ID) ||
		i.Link != nil && i.Link.Backend != b {
		return false
	}
	// These checks identify the selected public native journal/receipt
	// family. They do not validate the native journal's internal state,
	// prove vacancy or decide whether its requested transition is allowed.
	if c.kind == "retire" {
		return slices.Contains(i.RemovalReceipts, b) ||
			mode == "quic" && slices.Contains(i.RemovalReceipts, "quic_abandonment")
	}
	if c.kind == "ipsec_recovery" {
		return slices.Contains(i.PendingOperations, "ipsec_reapply") ||
			slices.Contains(i.PendingOperations, "ipsec_remove")
	}
	return slices.Contains(i.PendingOperations, c.kind)
}

// Preserve each native result separately. An omitted fact stays unknown;
// an original recovery can finish compensation yet retain its journal.
// No result asserts NODRIX adoption, peer connectivity or automatic retry.
type STLProtectedContinuationReceipt struct {
	Schema                         int                 `json:"schema_version"`
	ID                             string              `json:"link_id"`
	NativeCommand                  string              `json:"native_command"`
	Operation                      string              `json:"operation,omitempty"`
	Retired                        *bool               `json:"retired,omitempty"`
	Changed                        *bool               `json:"changed,omitempty"`
	Removed                        *bool               `json:"removed,omitempty"`
	Reconciled                     *bool               `json:"reconciled,omitempty"`
	DesiredLifecycle               string              `json:"desired_lifecycle,omitempty"`
	LocalActivation                *stlLocalActivation `json:"local_activation,omitempty"`
	Recovery                       string              `json:"recovery,omitempty"`
	CommittedRemoved               *bool               `json:"committed_removed,omitempty"`
	OriginalRetired                *bool               `json:"original_retired,omitempty"`
	OriginalObjectRecovery         *bool               `json:"original_object_recovery,omitempty"`
	JournalCleared                 *bool               `json:"journal_cleared,omitempty"`
	HostVacantVerified             *bool               `json:"host_vacant_verified,omitempty"`
	LocalActivationVerified        *bool               `json:"local_activation_verified,omitempty"`
	ScopedHostCompensationPossible *bool               `json:"scoped_host_compensation_possible,omitempty"`
	ManualColdBootRequired         *bool               `json:"manual_cold_boot_required,omitempty"`
	VacantVerified                 *bool               `json:"vacant_verified,omitempty"`
	HostMutated                    *bool               `json:"host_mutated,omitempty"`
	RemovedCommitted               *bool               `json:"removed_committed,omitempty"`
	RetirementReceipt              *bool               `json:"retirement_receipt,omitempty"`
	PreservedCommitted             *bool               `json:"preserved_committed,omitempty"`
	RecoveryMethod                 string              `json:"recovery_method,omitempty"`
	CheckpointPersisted            *bool               `json:"checkpoint_persisted,omitempty"`
	RebootPerformed                *bool               `json:"reboot_performed,omitempty"`
	KernelResetVerified            *bool               `json:"kernel_reset_verified,omitempty"`
}

func observedBool(v *bool, want bool) bool { return v != nil && *v == want }

func decodeProtectedContinuation(c protectedContinuation, raw []byte, id string) (STLProtectedContinuationReceipt, error) {
	var r STLProtectedContinuationReceipt
	fail := func() (STLProtectedContinuationReceipt, error) {
		return STLProtectedContinuationReceipt{}, diagnostic.Known("stl.protected.receipt", "unknown", errors.New("native continuation receipt unconfirmed; inspect original saved intent and recovery receipt before retry"))
	}
	var envelope struct {
		Error   *json.RawMessage `json:"error"`
		Outcome string           `json:"outcome"`
	}
	if json.Unmarshal(raw, &r) != nil || json.Unmarshal(raw, &envelope) != nil || envelope.Error != nil || envelope.Outcome == "failed" || r.Schema != 1 || r.ID != id || !protocol.ValidSTLLinkID(id) {
		return fail()
	}
	// Only retain fields belonging to the chosen native receipt shape.
	o := STLProtectedContinuationReceipt{Schema: 1, ID: id, NativeCommand: c.command}
	switch c.command {
	case "retire-wss", "retire-quic", "retire-masque", "retire-spoof", "retire-ipsec":
		if !observedBool(r.Retired, true) || (c.command == "retire-ipsec" && r.Operation != "link_retire-ipsec") || (c.command != "retire-ipsec" && r.Operation != "") {
			return fail()
		}
		o.Retired = r.Retired
		if c.command == "retire-ipsec" {
			o.Operation = r.Operation
		}
	case "activate-ipsec", "reconcile-ipsec":
		if r.Operation != "link_"+c.command || r.Changed == nil || r.Removed == nil ||
			c.command == "activate-ipsec" && *r.Removed {
			return fail()
		}
		o.Operation, o.Changed, o.Removed, o.DesiredLifecycle, o.LocalActivation = r.Operation, r.Changed, r.Removed, r.DesiredLifecycle, r.LocalActivation
	case "reconcile-xfrm-ipsec":
		if r.Operation != "link_"+c.command || !observedBool(r.Reconciled, true) {
			return fail()
		}
		o.Operation, o.Reconciled = r.Operation, r.Reconciled
	case "reconcile-quic-original", "reconcile-quic-cold-boot":
		if r.Operation != c.command || !observedBool(r.Reconciled, true) || r.Changed == nil {
			return fail()
		}
		o.Operation, o.Reconciled, o.Changed, o.LocalActivation = r.Operation, r.Reconciled, r.Changed, r.LocalActivation
	case "reconcile-masque":
		switch r.Recovery {
		case "abandoned_uncommitted":
			if !observedBool(r.CommittedRemoved, false) || !observedBool(r.OriginalRetired, true) {
				return fail()
			}
		case "committed_original_retained", "paused_after_verified_absence":
			if !observedBool(r.CommittedRemoved, false) || !observedBool(r.OriginalRetired, false) {
				return fail()
			}
		case "completed_remove_after_verified_absence":
			if !observedBool(r.CommittedRemoved, true) || !observedBool(r.OriginalRetired, true) {
				return fail()
			}
		default:
			return fail()
		}
		o.Recovery, o.CommittedRemoved, o.OriginalRetired = r.Recovery, r.CommittedRemoved, r.OriginalRetired
	case "reconcile-wss-original":
		if !observedBool(r.OriginalObjectRecovery, true) || r.JournalCleared == nil ||
			!(observedBool(r.HostVacantVerified, true) || observedBool(r.LocalActivationVerified, true)) ||
			!(*r.JournalCleared || observedBool(r.ManualColdBootRequired, true)) {
			return fail()
		}
		o.OriginalObjectRecovery, o.JournalCleared, o.HostVacantVerified, o.LocalActivationVerified = r.OriginalObjectRecovery, r.JournalCleared, r.HostVacantVerified, r.LocalActivationVerified
		o.ScopedHostCompensationPossible, o.ManualColdBootRequired = r.ScopedHostCompensationPossible, r.ManualColdBootRequired
	case "reconcile-wss-vacant", "reconcile-wss-repair-vacant", "reconcile-wss-removed":
		removed, repair := c.command == "reconcile-wss-removed", c.command == "reconcile-wss-repair-vacant"
		if !observedBool(r.VacantVerified, true) || !observedBool(r.JournalCleared, true) || !observedBool(r.HostMutated, false) ||
			!observedBool(r.RemovedCommitted, removed) || !observedBool(r.RetirementReceipt, removed) || !observedBool(r.PreservedCommitted, repair) {
			return fail()
		}
		o.VacantVerified, o.JournalCleared, o.HostMutated, o.RemovedCommitted, o.RetirementReceipt, o.PreservedCommitted = r.VacantVerified, r.JournalCleared, r.HostMutated, r.RemovedCommitted, r.RetirementReceipt, r.PreservedCommitted
	case "arm-wss-cold-boot", "reconcile-wss-cold-boot":
		arm := c.command == "arm-wss-cold-boot"
		if r.RecoveryMethod != "owner_approved_cold_boot" || !observedBool(r.CheckpointPersisted, arm) || !observedBool(r.JournalCleared, !arm) ||
			!observedBool(r.HostMutated, false) || !observedBool(r.RebootPerformed, false) || !observedBool(r.KernelResetVerified, !arm) {
			return fail()
		}
		o.RecoveryMethod, o.CheckpointPersisted, o.JournalCleared, o.HostMutated, o.RebootPerformed, o.KernelResetVerified = r.RecoveryMethod, r.CheckpointPersisted, r.JournalCleared, r.HostMutated, r.RebootPerformed, r.KernelResetVerified
	default:
		return fail()
	}
	return o, nil
}

// Use the same pinned binary and local protected execution boundary.
// No automatic replay, recovery choice, credential deletion, reboot,
// or central execution path is introduced.
func (s STL) ContinueProtected(ctx context.Context, mode, action, id string, review STLProtectedIntent) (STLProtectedContinuationReceipt, error) {
	return continueProtected(ctx, s.ReadProtectedIntent, s, mode, action, id, review)
}

func continueProtected(ctx context.Context, read func(context.Context, string, string) (STLProtectedIntent, error), caller carrierPairingCaller, mode, action, id string, review STLProtectedIntent) (STLProtectedContinuationReceipt, error) {
	c, ok := protectedContinuationFor(mode, action)
	if !ok || id != review.Intent.ID || !c.selection(mode, review) {
		return STLProtectedContinuationReceipt{}, diagnostic.Known("stl.protected.selection", "validation", errors.New("select the original native Link and matching public recovery journal or retirement receipt"))
	}
	current, err := read(ctx, mode, id)
	if err != nil {
		return STLProtectedContinuationReceipt{}, err
	}
	if !reflect.DeepEqual(current, review) {
		return STLProtectedContinuationReceipt{}, diagnostic.Known("stl.protected.selection", "conflict", errors.New("selected native recovery evidence changed; inspect original intent again"))
	}
	return executeProtectedContinuation(ctx, caller, c, id)
}

func executeProtectedContinuation(ctx context.Context, caller carrierPairingCaller, c protectedContinuation, id string) (STLProtectedContinuationReceipt, error) {
	raw, err := caller.pairingCall(ctx, nil, "link", c.command, id, "--confirm", id)
	if err != nil {
		return STLProtectedContinuationReceipt{}, err
	}
	return decodeProtectedContinuation(c, raw, id)
}
