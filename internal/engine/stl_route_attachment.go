package engine

import (
	"context"
	"errors"
)

// Only these historical modes were qualified without saved-intent
// support. A current provider's canonical lease identifies the modern
// interface contract without another intent lookup. GRE/FOU receiver
// qualification is separate: neither released contract attests it.
func legacyRouteAttachmentMode(status stlResult) bool {
	b, e := status.Link.Backend, status.Link.Encapsulation
	return b == "gre" && (e == "native" || e == "fou") || b == "ipip" && e == "native"
}

func (s STL) resolvePlainRouteAttachment(ctx context.Context, id string, status stlResult) (string, error) {
	if !stlStatusOK(status) || !status.Verified || status.Link.ID != id ||
		status.Link.DesiredLifecycle != "" && status.Link.DesiredLifecycle != "active" {
		return "", ErrForeign
	}
	if legacyRouteAttachmentMode(status) && status.SavedConsistency != "canonical_link_lease" {
		// Absence of lease metadata alone is not a legacy contract.
		// Reuse the exact unsupported-intent discriminator already used
		// by Inspect and mutation selection; any other error propagates.
		reads := s.nativeReadback()
		if _, err := reads.intent(ctx, id); err != nil {
			if errors.Is(err, errSTLIntentUnavailable) && status.SavedConsistency == "" {
				return resolveLegacyRouteAttachment(ctx, id, status, reads)
			}
			return "", err
		}
	}
	// Retain the provider's modern interface identity contract and
	// the existing GRE/FOU receive-tuple witness for our FIB operation.
	return s.resolveProviderAttachment(ctx, id, status)
}

// Restore the historical GRE/IPIP route identity checks only for the
// positively identified legacy provider. The provider still owns every
// link/mapping mutation; this is entirely local, passive readback.
func resolveLegacyRouteAttachment(ctx context.Context, id string, status stlResult, reads stlNativeReadback) (string, error) {
	rows, err := reads.kernel(ctx, false)
	if err != nil {
		return "", err
	}
	k, err := selectedSTLKernel(rows, id)
	if err != nil {
		return "", err
	}
	if k == nil {
		return "", errors.New("STL interface dependency absent")
	}
	if k.Name == "" || k.Info.Kind != status.Link.Backend {
		return "", errors.New("mismatched STL interface identity")
	}
	if status.Link.Encapsulation == "fou" {
		if legacyNativeAttachmentIndex(status, *k) == nil {
			return "", errors.New("STL FOU attachment interface identity unavailable")
		}
		if err := verifyGREFouAttachmentReceiver(ctx, *k, reads.ip); err != nil {
			return "", err
		}
	} else if k.Info.Data.Encap != nil {
		return "", errors.New("native STL attachment encapsulation differs")
	}
	return k.Name, nil
}
