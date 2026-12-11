package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the selected provider's native planner rather than maintaining a
// parallel distribution/package/kernel dependency table in NODRIX.
type stlPrerequisitePlan struct {
	Schema        int    `json:"schema_version"`
	Backend       string `json:"backend"`
	Encapsulation string `json:"encapsulation"`
	KernelScope   string `json:"kernel_scope"`
	ManageIngress bool   `json:"manage_ingress"`
	Packages      string `json:"package_status"`
	Artifacts     string `json:"kernel_artifact_status"`
	Runtime       string `json:"runtime_status"`
	Confirmation  string `json:"confirmation_sha256"`
}

func decodeSTLPrerequisites(raw []byte, backend, encapsulation string) (stlPrerequisitePlan, error) {
	var p stlPrerequisitePlan
	if json.Unmarshal(raw, &p) != nil || p.Schema != 1 || p.Backend != backend || p.Encapsulation != encapsulation || p.KernelScope != "running" || p.ManageIngress || !protocol.ValidDigest(p.Confirmation) {
		return p, errors.New("native prerequisite plan does not match the selected running-kernel mode")
	}
	return p, nil
}

func (p stlPrerequisitePlan) ready() bool {
	return p.Packages == "verified" && p.Artifacts == "verified" && (p.Runtime == "observed_available" || p.Runtime == "requires_backend_admission")
}

// PrepareProviderMode is invoked only for an admitted operation on a locally
// enabled managed provider. An older compatible provider can still perform
// its ordinary native admission; no release number is an admission rule.
func (s STL) PrepareProviderMode(ctx context.Context, mode string) error {
	if !slices.Contains(protocol.STLPlainModes(), mode) && !slices.Contains([]string{protocol.STLModeWireGuard, protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT, protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE}, mode) {
		return errors.New("unknown selected STL mode")
	}
	backend, encapsulation := (protocol.Link{Backend: mode}).STLNativeMode()
	capabilities, err := s.providerCapabilities(ctx)
	if err != nil {
		// Legacy providers may support ordinary native operations without this optional planner.
		// Do not infer readiness or run package commands from missing capability evidence.
		return verifyBinary(ctx, s.Binary, s.Digest)
	}
	var advertised bool
	for _, m := range capabilities.Modes {
		if m.Backend == backend && m.Encapsulation == encapsulation {
			advertised = m.PrerequisitePlanCommand != ""
			break
		}
	}
	if !advertised {
		return nil
	}
	// Never execute a command string returned by a provider; the advertised
	// feature merely selects this fixed, typed native operation.
	args := []string{"--backend", backend, "--encapsulation", encapsulation}
	raw, err := s.providerPrerequisites(ctx, append([]string{"link", "prerequisites"}, args...)...)
	if err != nil {
		return fmt.Errorf("observe STL mode prerequisites: %w", err)
	}
	plan, err := decodeSTLPrerequisites(raw, backend, encapsulation)
	if err != nil {
		return err
	}
	if plan.ready() {
		return s.observePreparedMode(ctx, mode)
	}
	apply := append([]string{"link", "prepare-prerequisites"}, args...)
	apply = append(apply, "--confirm", plan.Confirmation)
	if err = ctx.Err(); err != nil {
		return err
	}
	// Once admitted, let the provider finish its native package transaction.
	raw, err = s.providerPrerequisites(context.WithoutCancel(ctx), apply...)
	if err != nil {
		return fmt.Errorf("native STL prerequisite preparation failed: %w", err)
	}
	after, err := decodeSTLPrerequisites(raw, backend, encapsulation)
	if err != nil {
		return err
	}
	if !after.ready() {
		return errors.New("selected STL prerequisites remain unverified after preparation")
	}
	return s.observePreparedMode(ctx, mode)
}

// Keep the provider's known machine reason and authored corrective
// guidance, not stderr, raw JSON or arbitrary provider-supplied prose.
func (s STL) providerPrerequisites(ctx context.Context, args ...string) ([]byte, error) {
	raw, err := s.providerReadResult(ctx, args...)
	if err != nil {
		return nil, stlPrerequisiteFailure(raw, err)
	}
	return raw, nil
}
func stlPrerequisiteFailure(raw []byte, cause error) error {
	var r stlResult
	if json.Unmarshal(raw, &r) != nil || r.Schema != 1 {
		return cause
	}
	var detail string
	switch r.Error.Reason {
	case "prerequisite_plan_changed", "kernel_plan_changed":
		detail = "selected native prerequisite plan changed; obtain a fresh observation"
	case "distro_signature_verifier_missing":
		detail = "distribution archive verifier unavailable; inspect the supported distro verifier and authenticated package sources"
	case "apt_source_trust_unverified", "apt_dependency_plan_unverified", "apt_index_unverified", "apt_plan_would_modify_installed_packages":
		detail = "native package plan unavailable or not admitted; review signed APT sources, indexes and package policy"
	case "dpkg_transaction_incomplete", "package_preparation_incomplete", "post_package_inventory_unverified", "post_module_inventory_unverified":
		detail = "native package or kernel preparation incomplete; inspect dpkg --audit and the selected current inventory before retry"
	case "kernel_inventory_unverified", "kernel_release_not_verified_installed", "kernel_module_provider_incomplete", "kernel_runtime_unverified":
		detail = "selected native kernel or module readiness unverified; inspect the actual kernel and required modules"
	case "installed_prerequisite_unusable", "installed_identity_changed":
		detail = "installed prerequisite or STL identity unverified; inspect existing installation before retry"
	case "requirements_inventory_contract_invalid", "requirements_capture_unavailable", "requirements_inventory_unverified", "requirements_check_timeout", "requirements_check_interrupted", "unsupported_or_unverified_os", "invalid_prerequisite_selection":
		detail = "selected native prerequisite inventory could not be verified; inspect the local provider and host"
	default:
		return cause
	}
	return fmt.Errorf("%s (%s): %w", detail, r.Error.Reason, cause)
}
