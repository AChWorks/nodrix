package engine

import (
	"context"
	"errors"
)

// The production path retains verified provider executable reads and
// native kernel inventory; only the read-only inputs are substitutable
// inside this package.
type stlRouteReadback struct {
	status func(context.Context, string) (stlResult, error)
	intent func(context.Context, string) (stlSavedIntent, error)
	kernel func(context.Context, bool) ([]kernelLink, error)
	ip     func(context.Context, ...string) ([]byte, error)
}

func (s STL) routeReadback() stlRouteReadback {
	if s.routeReads != nil {
		return *s.routeReads
	}
	return stlRouteReadback{
		status: func(ctx context.Context, id string) (stlResult, error) {
			return s.call(ctx, nil, "link", "status", id)
		},
		intent: s.savedIntent, kernel: s.kernel, ip: s.ip,
	}
}

// Only these historical modes were qualified without saved-intent
// support. A current provider's canonical lease already attests its
// native readback; no second provider verifier or intent lookup needed.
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
		reads := s.routeReadback()
		if _, err := reads.intent(ctx, id); err != nil {
			if errors.Is(err, errSTLIntentUnavailable) && status.SavedConsistency == "" {
				return resolveLegacyRouteAttachment(ctx, id, status, reads)
			}
			return "", err
		}
	}
	// The provider owns native qualification. This check binds the
	// reported local attachment for our FIB operation, not peer traffic.
	return s.resolveProviderAttachment(ctx, id, status)
}

// Restore the historical GRE/IPIP route identity checks only for the
// positively identified legacy provider. The provider still owns every
// link/mapping mutation; this is entirely local, passive readback.
func resolveLegacyRouteAttachment(ctx context.Context, id string, status stlResult, reads stlRouteReadback) (string, error) {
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
		d := k.Info.Data
		if d.Encap == nil || !exactUDPEncapsulation(d.Encap, "fou", d.Encap.Dport) ||
			legacyNativeAttachmentIndex(status, *k) == nil {
			return "", errors.New("STL FOU attachment interface identity unavailable")
		}
		present, conflict, err := verifyFOUReceiver(ctx, reads.ip, d.Local, d.Remote, d.Encap.Dport)
		if err != nil {
			return "", err
		}
		if !present || conflict {
			return "", errors.New("STL FOU attachment receive mapping not verified")
		}
	} else if k.Info.Data.Encap != nil {
		return "", errors.New("native STL attachment encapsulation differs")
	}
	return k.Name, nil
}
