package engine

import (
	"context"
	"errors"
	"path/filepath"
	"sort"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// NativeArtifactSelection selects the exact local executable and matching
// native template for one instance. It does not publish or migrate existing
// native ownership. An absent entry retains the configured role default.
// State root, material references and service account remain shared.
type NativeArtifactSelection struct {
	Binary         string `json:"binary"`
	Digest         string `json:"digest"`
	Template       string `json:"template"`
	TemplateDigest string `json:"template_digest"`
}

func (s NativeArtifactSelection) validate() error {
	if !filepath.IsAbs(s.Binary) || !filepath.IsAbs(s.Template) ||
		!protocol.ValidDigest(s.Digest) || !protocol.ValidDigest(s.TemplateDigest) {
		return errors.New("instance artifact selection requires exact binary and template paths and digests")
	}
	return nil
}

// Verify checks the exact selected executable and template bytes using the
// adapter's existing integrity checks. Actual native unit admission and
// compatibility still belong to the resource lifecycle.
func (s NativeArtifactSelection) Verify(ctx context.Context) error {
	if err := s.validate(); err != nil {
		return err
	}
	if err := verifyBinary(ctx, s.Binary, s.Digest); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.apply(nativeUnit{}).verifyTemplate()
}

func (s NativeArtifactSelection) apply(n nativeUnit) nativeUnit {
	n.Binary, n.Digest = s.Binary, s.Digest
	n.Template, n.TemplateDigest = s.Template, s.TemplateDigest
	return n
}

// Keep existing capability wire shape. Default artifact fields describe
// only the role default. Additional checks describe each explicitly selected
// instance and migration target without pretending to observe a running process. Reuse identical
// tuples during one traversal, not a persistent or freshness cache.
func observeConfiguredNativeSelections(ctx context.Context, prefix string, instances map[string]NativeArtifactSelection, targets []NativeArtifactSelection,
	base nativeUnit, source string, args []string) []CapabilityCheck {
	cache := make(map[NativeArtifactSelection][]CapabilityCheck)
	out := observeNativeSelections(ctx, prefix, "instance", instances, base, source, args, cache)
	selections := make(map[string]NativeArtifactSelection)
	var invalid bool
	for _, s := range targets {
		if id := s.ID(); id != "" {
			selections[id] = s
		} else {
			invalid = true
		}
	}
	out = append(out, observeNativeSelections(ctx, prefix, "migration", selections, base, source, args, cache)...)
	if invalid && ctx.Err() == nil {
		out = append(out, notObserved(prefix+"migration_selection", "invalid_native_artifact_selection"))
	}
	return out
}

func observeNativeSelections(ctx context.Context, prefix, scope string, selections map[string]NativeArtifactSelection,
	base nativeUnit, source string, args []string, cache map[NativeArtifactSelection][]CapabilityCheck) []CapabilityCheck {
	keys := make([]string, 0, len(selections))
	for key := range selections {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out []CapabilityCheck
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		sel := selections[key]
		name := prefix + scope + "_" + key + "_"
		// Invalid keys are local configuration errors, not usable selections.
		// Do not expose arbitrary malformed strings in telemetry names.
		if scope == "instance" && !protocol.ValidID(key) {
			out = append(out, notObserved(prefix+scope+"_selection", "invalid_instance_identity"))
			continue
		}
		checks, ok := cache[sel]
		if !ok {
			if err := sel.validate(); err != nil {
				checks = []CapabilityCheck{observedCheck(ctx, "selection", err)}
			} else {
				n := sel.apply(base)
				_, checks = observeBinary(ctx, n.Binary, n.Digest, source, args, backhaulVersion)
				if ctx.Err() == nil {
					checks = append(checks, observedCheck(ctx, "configured_unit_template", n.verifyTemplate()))
				} else {
					checks = append(checks, notObserved("configured_unit_template", "context_ended"))
				}
			}
			cache[sel] = checks
		}
		for _, check := range checks {
			check.Name = name + check.Name
			out = append(out, check)
		}
	}
	return out
}
