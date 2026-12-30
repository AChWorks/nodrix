package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the selected provider's native planner rather than maintaining a
// parallel distribution/package/kernel dependency table in NODRIX.
type stlPrerequisitePlan struct {
	Schema             int                    `json:"schema_version"`
	Backend            string                 `json:"backend"`
	Encapsulation      string                 `json:"encapsulation"`
	KernelScope        string                 `json:"kernel_scope"`
	ManageIngress      bool                   `json:"manage_ingress"`
	Packages           string                 `json:"package_status"`
	Artifacts          string                 `json:"kernel_artifact_status"`
	Runtime            string                 `json:"runtime_status"`
	Confirmation       string                 `json:"confirmation_sha256"`
	RuntimePreparation *stlRuntimePreparation `json:"runtime_preparation,omitempty"`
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

// The local source is supplied only by the Agent's protected configuration.
// STL owns the pinned asset identity, canonical local input path and
// companion installation. NODRIX never executes provider-supplied commands.
type STLCompanionInput struct {
	Asset, SHA256, LocalAsset string
}

type stlRuntimePreparation struct {
	Kind           string `json:"kind"`
	Status         string `json:"status"`
	Reason         string `json:"reason_code"`
	Source         string `json:"source"`
	Component      string `json:"component"`
	Version        string `json:"version"`
	Asset          string `json:"asset"`
	AssetSHA256    string `json:"asset_sha256"`
	OfficialURL    string `json:"official_url"`
	LocalAsset     string `json:"local_asset"`
	BootEnablement string `json:"boot_enablement"`
}

func (p stlRuntimePreparation) input() STLCompanionInput {
	return STLCompanionInput{Asset: p.Asset, SHA256: p.AssetSHA256, LocalAsset: p.LocalAsset}
}

func (p stlRuntimePreparation) sameTarget(q stlRuntimePreparation) bool {
	return p.Kind == q.Kind && p.Source == q.Source && p.Component == q.Component &&
		p.Version == q.Version && p.input() == q.input() && p.OfficialURL == q.OfficialURL
}

// The selected backend and source must match the admitted request, even
// after preparation. A read-only blocked observation is not permission to
// use the old installer or stop a foreign service.
func (p *stlRuntimePreparation) validate(kind, source string) error {
	if p == nil || p.Kind != kind || p.Source != source {
		return errors.New("native runtime preparation does not match the selected mode and source")
	}
	switch p.Status {
	case "blocked", "unverified":
		return nil
	case "ready", "needs_prepare", "requires_packages":
	default:
		return errors.New("unrecognized native runtime preparation state")
	}
	if kind == "companion" {
		if p.Asset == "" || p.Asset == "." || p.Asset == ".." || strings.ContainsAny(p.Asset, "/\\\x00") ||
			p.LocalAsset != filepath.Join("/root/stl", p.Asset) || !protocol.ValidDigest(p.AssetSHA256) {
			return errors.New("native companion input identity is incomplete")
		}
	}
	return nil
}

func (p stlRuntimePreparation) blockedError() error {
	if p.Status != "blocked" && p.Status != "unverified" {
		return nil
	}
	return stlPreparationReason(p.Reason, errors.New("selected STL shared runtime is blocked or unverified; inspect the native prerequisite plan"))
}

func runtimePreparationKind(mode string) string {
	switch mode {
	case protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT:
		return "ipsec_private_service"
	case protocol.STLModeWSS, protocol.STLModeQUIC:
		return "companion"
	default:
		return ""
	}
}

// STLPreparation identifies the applicable machine preparation contract.
// It is derived from the exact selected mode, not the provider version.
type STLPreparation int

const (
	STLPreparationLegacy STLPreparation = iota
	STLPreparationPackages
	STLPreparationRuntime
)

func (c STLProviderCapabilities) preparation(mode string) STLPreparation {
	backend, encapsulation := (protocol.Link{Backend: mode}).STLNativeMode()
	for _, m := range c.Modes {
		if m.Backend != backend || m.Encapsulation != encapsulation {
			continue
		}
		if runtimePreparationKind(mode) != "" && m.RuntimePreparationPlanCommand != "" {
			return STLPreparationRuntime
		}
		if m.PrerequisitePlanCommand != "" {
			return STLPreparationPackages
		}
		break
	}
	return STLPreparationLegacy
}

// DecodeSTLPreparation uses the same typed capability projection as the
// installed provider for an independently verified staged release.
func DecodeSTLPreparation(raw []byte, mode string) (STLPreparation, error) {
	caps, err := decodeSTLProviderCapabilities(raw)
	if err != nil {
		return STLPreparationLegacy, err
	}
	return caps.preparation(mode), nil
}

// PrepareProviderMode is invoked only for an admitted operation on a locally
// enabled managed provider. The result says whether the unified native
// runtime contract handled the shared resource. Older compatible providers
// retain ordinary native admission and the existing explicit source path.
func (s STL) PrepareProviderMode(ctx context.Context, mode string, local func(context.Context, STLCompanionInput) error) (bool, error) {
	if !slices.Contains(protocol.STLPlainModes(), mode) && !slices.Contains([]string{protocol.STLModeWireGuard, protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT, protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE, protocol.STLModeSpoof}, mode) {
		return false, errors.New("unknown selected STL mode")
	}
	capabilities, err := s.providerCapabilities(ctx)
	if err != nil {
		// Legacy providers may support ordinary native operations without
		// this optional planner. Missing discovery is not readiness.
		return false, verifyBinary(ctx, s.Binary, s.Digest)
	}
	return prepareSTLProviderMode(ctx, mode, capabilities, local, s.providerPrerequisites, s.applyProviderPrerequisites, s.observePreparedMode)
}

// Share the typed plan/apply flow with ordinary package-only preparation.
// The separate call functions keep fixture testing at the provider boundary.
func prepareSTLProviderMode(ctx context.Context, mode string, capabilities STLProviderCapabilities, local func(context.Context, STLCompanionInput) error,
	read, apply func(context.Context, ...string) ([]byte, error), observe func(context.Context, string) error) (bool, error) {
	backend, encapsulation := (protocol.Link{Backend: mode}).STLNativeMode()
	preparation := capabilities.preparation(mode)
	if preparation == STLPreparationLegacy {
		return false, nil
	}
	kind := runtimePreparationKind(mode)
	unified := preparation == STLPreparationRuntime
	// The provider advertisement selects only this fixed typed operation.
	args := []string{"--backend", backend, "--encapsulation", encapsulation}
	var source string
	if unified {
		args = append(args, "--runtime")
		if kind == "companion" {
			source = "online"
			if local != nil {
				source = "local"
			}
			args = append(args, "--companion-source", source)
		}
	}
	raw, err := read(ctx, append([]string{"link", "prerequisites"}, args...)...)
	if err != nil {
		return unified, fmt.Errorf("observe STL mode prerequisites: %w", err)
	}
	plan, err := decodeSTLPrerequisites(raw, backend, encapsulation)
	if err != nil {
		return unified, err
	}
	if unified {
		if err = plan.RuntimePreparation.validate(kind, source); err != nil {
			return true, err
		}
		if err = plan.RuntimePreparation.blockedError(); err != nil {
			return true, err
		}
		if plan.ready() && plan.RuntimePreparation.Status == "ready" {
			return true, nil
		}
		if local != nil && kind == "companion" && plan.RuntimePreparation.Status != "ready" {
			if err = local(ctx, plan.RuntimePreparation.input()); err != nil {
				return true, fmt.Errorf("prepare selected STL local companion input: %w", err)
			}
		}
	} else if plan.ready() {
		return false, observe(ctx, mode)
	}
	command := append([]string{"link", "prepare-prerequisites"}, args...)
	command = append(command, "--confirm", plan.Confirmation)
	if err = ctx.Err(); err != nil {
		return unified, err
	}
	// Older package-only providers have no graceful whole-operation
	// cancellation contract. Let their admitted transaction settle.
	applyCtx := ctx
	if !unified {
		applyCtx = context.WithoutCancel(ctx)
	}
	raw, err = apply(applyCtx, command...)
	if err != nil {
		return unified, fmt.Errorf("native STL prerequisite preparation failed: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return unified, err
	}
	after, err := decodeSTLPrerequisites(raw, backend, encapsulation)
	if err != nil {
		return unified, err
	}
	if !after.ready() {
		return unified, errors.New("selected STL prerequisites remain unverified after preparation")
	}
	if unified {
		if err = after.RuntimePreparation.validate(kind, source); err != nil {
			return true, err
		}
		if err = after.RuntimePreparation.blockedError(); err != nil {
			return true, err
		}
		if after.RuntimePreparation.Status != "ready" || !plan.RuntimePreparation.sameTarget(*after.RuntimePreparation) {
			return true, errors.New("selected STL shared runtime remains unverified or changed after preparation")
		}
		// The native apply verifies boot enablement when it publishes a
		// private service. An independently admitted existing live service
		// may have a separate unknown boot edge; do not invent a new gate.
		return true, nil
	}
	return false, observe(ctx, mode)
}

func (s STL) applyProviderPrerequisites(ctx context.Context, args ...string) ([]byte, error) {
	raw, err := s.providerCommandResult(ctx, slices.Contains(args, "--runtime"), args...)
	if err != nil {
		return nil, stlPrerequisiteFailure(raw, err)
	}
	return raw, nil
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
	return stlPreparationReason(r.Error.Reason, cause)
}

func stlPreparationReason(reason string, cause error) error {
	var detail string
	switch reason {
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
	case "installed_prerequisite_unusable", "installed_identity_changed", "installed_identity_unverified":
		detail = "installed prerequisite or STL identity unverified; inspect existing installation before retry"
	case "requirements_inventory_contract_invalid", "requirements_capture_unavailable", "requirements_inventory_unverified", "requirements_check_timeout", "requirements_check_interrupted", "unsupported_or_unverified_os", "invalid_prerequisite_selection":
		detail = "selected native prerequisite inventory could not be verified; inspect the local provider and host"
	case "runtime_preparation_plan_changed", "companion_plan_changed", "companion_identity_changed":
		detail = "selected shared runtime or companion plan changed; obtain a fresh observation"
	case "ipsec_native_executable_stale":
		detail = "existing private service uses a stale strongSwan executable; arrange native maintenance without automatic restart"
	case "ipsec_provisioning_host_unverified", "ipsec_provisioning_executable_unverified", "ipsec_provisioning_private_publication_conflict", "ipsec_provisioning_private_unit_conflict", "ipsec_provisioning_vici_conflict", "ipsec_provisioning_daemon_conflict", "ipsec_provisioning_ports_conflict", "ipsec_provisioning_vendor_activity_unverified", "ipsec_provisioning_vendor_enablement_unverified", "ipsec_provisioning_gate_unavailable":
		detail = "native private service ownership or eligibility is blocked or unverified; inspect stl doctor ipsec --json"
	case "ipsec_provisioning_incomplete", "ipsec_config_publication_incomplete", "ipsec_unit_publication_incomplete", "ipsec_systemd_reload_incomplete", "ipsec_pre_start_admission_denied", "ipsec_service_start_incomplete", "ipsec_first_start_unverified", "ipsec_boot_enablement_incomplete", "ipsec_final_admission_unverified":
		detail = "private service preparation incomplete; retained effects may exist; inspect native ownership and readiness before retry"
	case "companion_architecture_unsupported", "companion_owner_inspection_unverified", "companion_identity_unverified", "companion_staging_unverified", "companion_postflight_unverified", "companion_installation_incomplete", "companion_preparation_unverified":
		detail = "selected native companion identity or preparation unverified; inspect the native record before retry"
	case "companion_acquisition_unverified", "companion_source_read_incomplete", "local_source_unavailable_or_unsafe", "download_timeout_invalid", "official_download_unreachable", "official_download_rejected", "companion_size_unverified", "companion_sha256_mismatch", "private_staging_unavailable":
		detail = "selected native companion acquisition unavailable or unverified; inspect the selected source"
	case "prerequisite_preparation_cancelled", "runtime_preparation_cancelled", "runtime_preparation_observation_interrupted", "package_preparation_interrupted", "post_package_verification_interrupted", "kernel_preparation_interrupted", "post_module_verification_interrupted", "runtime_preparation_postflight_interrupted", "ipsec_provisioning_interrupted_before_publication", "companion_installation_interrupted", "companion_acquisition_cancelled":
		detail = "selected native preparation interrupted; re-observe actual state before retry"
	case "runtime_prerequisite_inventory_unverified", "runtime_postflight_inventory_unverified", "runtime_preparation_postflight_unverified":
		detail = "selected shared runtime postflight unverified; inspect retained native effects before retry"
	default:
		return cause
	}
	return fmt.Errorf("%s (%s): %w", detail, reason, cause)
}
