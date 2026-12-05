package protocol

import "slices"

// Wire discriminants are different for new effect modes. An old decoder
// dropping an optional field must never turn GRE/FOU into ordinary GRE.
const STLModeGREFou = "gre-fou"
const ResourceFeatureGREFou = "stl_gre_fou"

// The codec features are independent of installed adapter readiness or
// authorization. Advertise only understood shapes; echo the intersection.
func ResourceFeatures() []string {
	return []string{ResourceFeatureGREFou, ResourceFeatureFRP, ResourceFeatureSTLWireGuard, ResourceFeatureEngineMigration}
}

func SharedResourceFeatures(peer []string) []string {
	var out []string
	for _, f := range ResourceFeatures() {
		if slices.Contains(peer, f) {
			out = append(out, f)
		}
	}
	return out
}

func (r Resource) RequiredResourceFeature() string {
	if r.Engine == "frp" || r.Engine == "probe" && r.Probe != nil && r.Probe.Spec.UsesFRPDependencies() {
		return ResourceFeatureFRP
	}
	if r.Engine == "stl" && r.Link != nil {
		return STLResourceFeature(r.Link.Backend)
	}
	return ""
}

func STLResourceFeature(backend string) string {
	switch backend {
	case STLModeGREFou:
		return ResourceFeatureGREFou
	case STLModeWireGuard:
		return ResourceFeatureSTLWireGuard
	default:
		return ""
	}
}

func (c Command) RequiredResourceFeature() string {
	if c.Action == EngineMigrateAction {
		return ResourceFeatureEngineMigration
	}
	return c.Resource.RequiredResourceFeature()
}

func (c Command) ResourceFeatureSupported(features []string) bool {
	f := c.RequiredResourceFeature()
	base := c.Resource.RequiredResourceFeature()
	return (f == "" || slices.Contains(features, f)) && (base == "" || slices.Contains(features, base))
}

// This development package shares the same activation boundary for
// additional incompatible persisted representations.
func (c Command) RequiresExtendedStorage() bool {
	return c.UsesTypedAttachment() || c.RequiredResourceFeature() != ""
}

// Map the NODRIX typed mode to the upstream STL native contract.
func (l Link) STLNativeMode() (backend, encapsulation string) {
	if l.Backend == STLModeGREFou {
		return "gre", "fou"
	}
	if l.Backend == STLModeWireGuard {
		return "wireguard", "udp"
	}
	return l.Backend, "native"
}
