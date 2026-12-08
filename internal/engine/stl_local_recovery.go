package engine

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The native recovery command supports both Quick Link families. It
// checks the original protected temporary, pending sender and credential
// under its own locks. Do not open, copy, decode or republish that file.
type STLHandoffRecoveryReceipt struct {
	Schema      int    `json:"schema_version"`
	Operation   string `json:"operation"`
	ID          string `json:"link_id"`
	Backend     string `json:"backend"`
	HandoffFile string `json:"handoff_file"`
	Recovered   *bool  `json:"recovered"`
}

func (s STL) RecoverHandoff(ctx context.Context, id, source, output string) (STLHandoffRecoveryReceipt, error) {
	return recoverSTLHandoff(ctx, s, id, source, output)
}

func recoverSTLHandoff(ctx context.Context, caller carrierPairingCaller, id, source, output string) (STLHandoffRecoveryReceipt, error) {
	var r STLHandoffRecoveryReceipt
	if !protocol.ValidSTLLinkID(id) || !filepath.IsAbs(source) || !filepath.IsAbs(output) || source == output {
		return r, diagnostic.Known("stl.handoff.selection", "validation", errors.New("select the original native Link, absolute crash temporary and distinct absolute private destination"))
	}
	raw, err := caller.pairingCall(ctx, nil, "link", "recover-handoff", "--source", source, "--output", output, "--confirm", id)
	if err != nil {
		return r, err
	}
	if !decodeLocalNativeReceipt(raw, &r) || r.Schema != 1 || r.Operation != "link_recover_handoff" ||
		r.ID != id || r.HandoffFile != output || !observedBool(r.Recovered, true) ||
		r.Backend != "wireguard" && r.Backend != "ipsec" {
		return STLHandoffRecoveryReceipt{}, diagnostic.Known("stl.handoff.receipt", "unknown", errors.New("native handoff recovery unconfirmed; inspect original temporary, destination and saved sender intent before retry"))
	}
	return r, nil
}

// Retired=false is a documented successful native result: exact removal
// receipt and live-host/key absence were verified, but no unlink occurred.
type STLWireGuardRetirementReceipt struct {
	Schema    int    `json:"schema_version"`
	Operation string `json:"operation"`
	ID        string `json:"link_id"`
	Retired   *bool  `json:"retired"`
}

func (s STL) RetireWireGuardCredential(ctx context.Context, id, publicKey string) (STLWireGuardRetirementReceipt, error) {
	return retireSTLWireGuardCredential(ctx, s, id, publicKey)
}

func retireSTLWireGuardCredential(ctx context.Context, caller carrierPairingCaller, id, publicKey string) (STLWireGuardRetirementReceipt, error) {
	var r STLWireGuardRetirementReceipt
	if !protocol.ValidSTLLinkID(id) || !protocol.ValidWireGuardPublicKey(publicKey) {
		return r, diagnostic.Known("stl.wireguard.retire.selection", "validation", errors.New("select the removed native Link and its original local WireGuard public key"))
	}
	raw, err := caller.pairingCall(ctx, nil, "link", "credential", "retire", id, "--confirm", id, "--public-key", publicKey)
	if err != nil {
		return r, err
	}
	if !decodeLocalNativeReceipt(raw, &r) || r.Schema != 1 || r.Operation != "credential_retire" || r.ID != id || r.Retired == nil {
		return STLWireGuardRetirementReceipt{}, diagnostic.Known("stl.wireguard.retire.receipt", "unknown", errors.New("native retirement unconfirmed; preserve original public identity and inspect exact removal receipt before retry"))
	}
	return r, nil
}

// Keep the provider's typed public evidence separate from its prose.
// This is persisted-authority planning, not live vacancy or traffic proof.
type STLWSSReplacementPlan struct {
	Schema                 int    `json:"schema_version"`
	OldID                  string `json:"old_link_id"`
	RecoveryState          string `json:"recovery_state"`
	Committed              *bool  `json:"old_link_committed"`
	CrashJournalRetained   *bool  `json:"crash_journal_retained"`
	OldResourcesReserved   *bool  `json:"old_resources_reserved"`
	OldIdentityReserved    *bool  `json:"old_identity_reserved"`
	SupersededBy           string `json:"superseded_by,omitempty"`
	OldRestoreBlocked      *bool  `json:"old_restore_blocked"`
	HostMutated            *bool  `json:"host_mutated"`
	OriginalDeletionProven *bool  `json:"original_deletion_proven"`
	RebootPerformed        *bool  `json:"reboot_performed"`
}

func (p STLWSSReplacementPlan) valid(id string) bool {
	return protocol.ValidSTLLinkID(id) && p.Schema == 1 && p.OldID == id && p.RecoveryState != "" &&
		p.Committed != nil && p.CrashJournalRetained != nil && p.OldResourcesReserved != nil &&
		observedBool(p.OldIdentityReserved, true) && p.OldRestoreBlocked != nil &&
		observedBool(p.HostMutated, false) && observedBool(p.OriginalDeletionProven, false) && observedBool(p.RebootPerformed, false) &&
		(p.SupersededBy == "" || (protocol.ValidSTLLinkID(p.SupersededBy) && p.SupersededBy != id &&
			observedBool(p.Committed, true) && observedBool(p.OldRestoreBlocked, true)))
}

func (s STL) PlanWSSReplacement(ctx context.Context, id string) (STLWSSReplacementPlan, error) {
	return planSTLWSSReplacement(ctx, s, id)
}
func planSTLWSSReplacement(ctx context.Context, caller carrierPairingCaller, id string) (STLWSSReplacementPlan, error) {
	var p STLWSSReplacementPlan
	if !protocol.ValidSTLLinkID(id) {
		return p, diagnostic.Known("stl.wss.replacement.selection", "validation", errors.New("select the exact original WSS Link"))
	}
	raw, err := caller.pairingCall(ctx, nil, "link", "plan-wss-replacement", id)
	if err != nil {
		return p, err
	}
	if !decodeLocalNativeReceipt(raw, &p) || !p.valid(id) {
		return STLWSSReplacementPlan{}, diagnostic.Known("stl.wss.replacement.plan", "unknown", errors.New("native WSS replacement assessment unavailable or inconsistent"))
	}
	return p, nil
}

// This local native State transition is logical quarantine only. The
// caller independently verifies replacement traffic and coordinates
// manager ownership. The provider retains the old claims and credentials.
// The fresh review is not an atomic native revision guard.
type STLWSSSupersessionReceipt struct {
	Schema                     int    `json:"schema_version"`
	Operation                  string `json:"operation"`
	Outcome                    string `json:"outcome"`
	OldID                      string `json:"old_link_id"`
	ReplacementID              string `json:"replacement_link_id"`
	Changed                    *bool  `json:"changed"`
	OldRestoreBlocked          *bool  `json:"old_restore_blocked"`
	OriginalDeletionProven     *bool  `json:"original_deletion_proven"`
	HostMutated                *bool  `json:"host_mutated"`
	ReplacementTrafficVerified *bool  `json:"replacement_traffic_verified"`
	RebootPerformed            *bool  `json:"reboot_performed"`
}

func (s STL) SupersedeWSS(ctx context.Context, id, replacement string, review STLWSSReplacementPlan) (STLWSSSupersessionReceipt, error) {
	return supersedeSTLWSS(ctx, s, id, replacement, review)
}

func supersedeSTLWSS(ctx context.Context, caller carrierPairingCaller, id, replacement string, review STLWSSReplacementPlan) (STLWSSSupersessionReceipt, error) {
	var r STLWSSSupersessionReceipt
	if !review.valid(id) || !protocol.ValidSTLLinkID(replacement) || replacement == id {
		return r, diagnostic.Known("stl.wss.supersede.selection", "validation", errors.New("select the reviewed original and distinct replacement WSS identities"))
	}
	current, err := planSTLWSSReplacement(ctx, caller, id)
	if err != nil {
		return r, err
	}
	if !reflect.DeepEqual(current, review) {
		return r, diagnostic.Known("stl.wss.supersede.selection", "conflict", errors.New("native WSS replacement assessment changed; inspect the original before selecting supersession"))
	}
	raw, err := caller.pairingCall(ctx, nil, "link", "supersede-wss", id, "--replacement", replacement, "--confirm", id)
	if err != nil {
		return r, err
	}
	if !decodeLocalNativeReceipt(raw, &r) || r.Schema != 1 || r.Operation != "wss_supersede" || r.Outcome != "quarantined_old" ||
		r.OldID != id || r.ReplacementID != replacement || r.Changed == nil || !observedBool(r.OldRestoreBlocked, true) ||
		!observedBool(r.OriginalDeletionProven, false) || !observedBool(r.HostMutated, false) ||
		!observedBool(r.ReplacementTrafficVerified, false) || !observedBool(r.RebootPerformed, false) {
		return STLWSSSupersessionReceipt{}, diagnostic.Known("stl.wss.supersede.receipt", "unknown", errors.New("native supersession unconfirmed; inspect both original and replacement State before retry"))
	}
	return r, nil
}

// A successful process exit is not sufficient receipt evidence. Ignore
// unrelated additive fields, including any private material; never return
// a raw native response.
func decodeLocalNativeReceipt(raw []byte, dst any) bool {
	var envelope struct {
		Error   *json.RawMessage `json:"error"`
		Outcome string           `json:"outcome"`
	}
	return json.Unmarshal(raw, &envelope) == nil && envelope.Error == nil &&
		envelope.Outcome != "failed" && json.Unmarshal(raw, dst) == nil
}
