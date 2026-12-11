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
	raw, err := s.providerRead(ctx, append([]string{"link", "prerequisites"}, args...)...)
	if err != nil {
		return fmt.Errorf("observe STL mode prerequisites: %w", err)
	}
	plan, err := decodeSTLPrerequisites(raw, backend, encapsulation)
	if err != nil || plan.ready() {
		return err
	}
	apply := append([]string{"link", "prepare-prerequisites"}, args...)
	apply = append(apply, "--confirm", plan.Confirmation)
	if err = ctx.Err(); err != nil {
		return err
	}
	// Once admitted, let the provider finish its native package transaction.
	raw, err = s.providerRead(context.WithoutCancel(ctx), apply...)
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
	return nil
}
