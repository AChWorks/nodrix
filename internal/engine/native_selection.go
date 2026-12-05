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

func (s NativeArtifactSelection) apply(n nativeUnit) nativeUnit {
	n.Binary, n.Digest = s.Binary, s.Digest
	n.Template, n.TemplateDigest = s.Template, s.TemplateDigest
	return n
}

// Keep existing capability wire shape. Default artifact fields describe
// only the role default. Additional checks describe each explicitly selected
// instance without pretending to observe a running process. Reuse identical
// tuples during one traversal, not a persistent or freshness cache.
func observeInstanceSelections(ctx context.Context, prefix string, selections map[string]NativeArtifactSelection,
	base nativeUnit, source string, args []string) []CapabilityCheck {
	keys := make([]string, 0, len(selections))
	for key := range selections {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	cache := make(map[NativeArtifactSelection][]CapabilityCheck)
	var out []CapabilityCheck
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		sel := selections[key]
		name := prefix + "instance_" + key + "_"
		// Invalid keys are local configuration errors, not usable selections.
		// Do not expose arbitrary malformed strings in telemetry names.
		if !protocol.ValidID(key) {
			out = append(out, notObserved(prefix+"instance_selection", "invalid_instance_identity"))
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
