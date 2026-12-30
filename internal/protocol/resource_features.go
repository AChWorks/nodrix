package protocol

import "slices"

// Wire discriminants are different for new effect modes. An old decoder
// dropping an optional field must never turn GRE/FOU into ordinary GRE.
const STLModeGREFou = "gre-fou"
const ResourceFeatureGREFou = "stl_gre_fou"
const ResourceFeatureSTLSpoofSetup = "stl_spoof_setup_v2"
const ResourceFeatureSTLCarrierPairing = "stl_carrier_pairing_v1"
const ResourceFeatureSTLCarrierCertificate = "stl_carrier_certificate_generation_v1"
const ResourceFeatureSTLPairingWriterRecovery = "stl_pairing_writer_recovery_v1"

// The codec features are independent of installed adapter readiness or
// authorization. Advertise only understood shapes; echo the intersection.
func ResourceFeatures() []string {
	return []string{ResourceFeatureGREFou, ResourceFeatureFRP, ResourceFeatureFRPOptions, ResourceFeatureFRPRouting, ResourceFeatureSTLWireGuard, ResourceFeatureEngineMigration, ResourceFeatureFRPRegistration, ResourceFeatureInstanceLifecycle, ResourceFeatureBackhaulTransports, ResourceFeatureCertificateApplication, ResourceFeatureSTLPlain, ResourceFeatureSTLTuning, ResourceFeatureSTLProtected, ResourceFeatureSTLCarrier, ResourceFeatureSTLSpoof, ResourceFeatureSTLSpoofSetup, ResourceFeatureSTLQuickPairing, ResourceFeatureSTLCarrierPairing, ResourceFeatureSTLCarrierCertificate, ResourceFeatureSTLPairingWriterRecovery, ResourceFeatureNativeConfiguration, ResourceFeatureCreationCleanup, ResourceFeatureEnsureContinuity, ResourceFeatureCreationMaterial, ResourceFeatureManagedRelay}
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
	if r.Engine == "relay" {
		return ResourceFeatureManagedRelay
	}
	if r.Engine == "frp" || r.Engine == "probe" && r.Probe != nil && r.Probe.Spec.UsesFRPDependencies() {
		return ResourceFeatureFRP
	}
	if r.Engine == "backhaul" && r.Backhaul != nil {
		if r.Backhaul.UsesNativeConfig() {
			return ResourceFeatureBackhaulTransports
		}
		return ""
	}
	if r.Engine == "stl" && r.Link != nil {
		if r.Link.IsCarrier() {
			return STLResourceFeature(r.Link.Backend)
		}
		if r.Link.IsIPsec() {
			return ResourceFeatureSTLProtected
		}
		if r.Link.UsesSTLTuningConfig() {
			return ResourceFeatureSTLTuning
		}
		if r.Link.UsesPlainNativeConfig() {
			return ResourceFeatureSTLPlain
		}
		return STLResourceFeature(r.Link.Backend)
	}
	return ""
}

func STLResourceFeature(backend string) string {
	switch backend {
	case STLModeGREFou:
		return ResourceFeatureGREFou
	case STLModeGREGue, STLModeIPIPFou, STLModeIPIPGue, STLModeL2TPv3:
		return ResourceFeatureSTLPlain
	case STLModeIPsecESP, STLModeIPsecNATT:
		return ResourceFeatureSTLProtected
	case STLModeSpoof:
		return ResourceFeatureSTLSpoof
	case STLModeWSS, STLModeQUIC, STLModeMASQUE:
		return ResourceFeatureSTLCarrier
	case STLModeWireGuard:
		return ResourceFeatureSTLWireGuard
	default:
		return ""
	}
}

func (c Command) RequiredResourceFeature() string {
	if c.CreationMaterial != nil {
		return ResourceFeatureCreationMaterial
	}
	if c.CreationCleanup != nil {
		return ResourceFeatureCreationCleanup
	}
	if c.ConfigurationTarget() != nil || c.Action == NativeConfigurationAction {
		return ResourceFeatureNativeConfiguration
	}
	if c.QuickPairing != nil {
		if c.QuickPairing.Selection.Carrier != nil {
			return ResourceFeatureSTLCarrierPairing
		}
		return ResourceFeatureSTLQuickPairing
	}
	if c.STLTuning != nil || c.Action == STLTuneAction {
		return ResourceFeatureSTLTuning
	}
	if c.Action == CertificateApplyAction || c.CertificateApplication != nil || c.CertificateRecovery != nil {
		return ResourceFeatureCertificateApplication
	}
	if c.InstanceLifecycle != nil || c.IsInstanceLifecycleMutation() {
		return ResourceFeatureInstanceLifecycle
	}
	if c.Action == EngineMigrateAction {
		return ResourceFeatureEngineMigration
	}
	return c.Resource.RequiredResourceFeature()
}

// The session protocol and ordinary command encoding are unchanged. Version
// 2 is an explicit discriminator for the FRP registration effect shape: a
// predecessor which drops optional native fields cannot execute a projected
// v1 operation, even after an actual Controller rollback.
const CommandFRPRegistrationVersion = 2

// An earlier decoder cannot execute a native Backhaul configuration with
// its mapping/options fields silently dropped, even during lifecycle actions.
const CommandNativeBackhaulVersion = 4

// Protect both the current intent and a replacement, even when an
// older decoder would otherwise recognize the surrounding operation.
const CommandFRPOptionsVersion = 14
const ResourceFeatureFRPOptions = "frp_options_v1"

const CommandFRPRoutingVersion = 15
const ResourceFeatureFRPRouting = "frp_routing_v1"

func (c Command) usesFRPRouting() bool {
	target := c.ConfigurationTarget()
	return c.Resource.FRP != nil && c.Resource.FRP.UsesRouting() || target != nil && target.FRP != nil && target.FRP.UsesRouting()
}

func (c Command) usesFRPOptions() bool {
	target := c.ConfigurationTarget()
	return c.Resource.FRP != nil && c.Resource.FRP.UsesTransportOptions() ||
		target != nil && target.FRP != nil && target.FRP.UsesTransportOptions()
}

func (c Command) WireVersion() int {
	if c.usesFRPRouting() {
		return CommandFRPRoutingVersion
	}
	if c.usesFRPOptions() {
		return CommandFRPOptionsVersion
	}
	if c.Resource.Engine == "relay" {
		return CommandManagedRelayVersion
	}
	if c.CreationMaterial != nil {
		return CommandCreationMaterialVersion
	}
	if c.CreationCleanup != nil {
		return CommandCreationCleanupVersion
	}
	if c.ConfigurationTarget() != nil || c.Action == NativeConfigurationAction {
		return CommandNativeConfigurationVersion
	}
	if c.QuickPairing != nil {
		return CommandSTLQuickPairingVersion
	}
	if c.Resource.Link != nil && (c.Resource.Link.IsIPsec() || c.Resource.Link.IsCarrier()) {
		return CommandSTLProtectedVersion
	}
	if c.STLTuning != nil || c.Action == STLTuneAction || c.Resource.Link != nil && c.Resource.Link.UsesSTLTuningConfig() {
		return CommandSTLTuningVersion
	}
	if c.Resource.Link != nil && c.Resource.Link.UsesPlainNativeConfig() {
		return CommandSTLPlainVersion
	}
	if c.Action == CertificateApplyAction || c.CertificateApplication != nil || c.CertificateRecovery != nil {
		return CommandCertificateApplicationVersion
	}
	if c.Resource.Backhaul != nil && c.Resource.Backhaul.UsesNativeConfig() {
		return CommandNativeBackhaulVersion
	}
	if c.InstanceLifecycle != nil || c.IsInstanceLifecycleMutation() {
		return CommandInstanceLifecycleVersion
	}
	if c.Resource.FRP != nil && c.Resource.FRP.UsesRegistrationOptions() {
		return CommandFRPRegistrationVersion
	}
	return Version
}

func (c Command) ResourceFeatureSupported(features []string) bool {
	if c.usesFRPRouting() && (!slices.Contains(features, ResourceFeatureFRPRouting) || !slices.Contains(features, ResourceFeatureFRPOptions)) {
		return false
	}
	if c.usesFRPOptions() && !slices.Contains(features, ResourceFeatureFRPOptions) {
		return false
	}
	f := c.RequiredResourceFeature()
	base := c.Resource.RequiredResourceFeature()
	extended := c.Resource.FRP != nil && c.Resource.FRP.UsesRegistrationOptions()
	versioned := c.Version > Version || c.WireVersion() > Version
	if target := c.ConfigurationTarget(); target != nil {
		if required := target.RequiredResourceFeature(); required != "" && !slices.Contains(features, required) {
			return false
		}
		if target.FRP != nil && target.FRP.UsesRegistrationOptions() && !slices.Contains(features, ResourceFeatureFRPRegistration) {
			return false
		}
	}
	if c.QuickPairing != nil {
		if c.QuickPairing.Selection.Handoff.Mode == STLModeSpoof && !slices.Contains(features, ResourceFeatureSTLSpoofSetup) {
			return false
		}
		if c.QuickPairing.UsesHistoricalSource() && !slices.Contains(features, ResourceFeatureSTLPairingWriterRecovery) {
			return false
		}
		if !slices.Contains(features, ResourceFeatureSTLQuickPairing) {
			return false
		}
		if carrier := c.QuickPairing.Selection.Carrier; carrier != nil && carrier.ListenerCertificateGeneration != "" && !slices.Contains(features, ResourceFeatureSTLCarrierCertificate) {
			return false
		}
	}
	// Carrier extends the same unpublished protected wire/storage family,
	// but advertises a distinct mode codec for mixed development peers.
	if base == ResourceFeatureSTLSpoof && !slices.Contains(features, ResourceFeatureSTLCarrier) {
		return false
	}
	if c.Version == CommandSTLProtectedVersion && !slices.Contains(features, ResourceFeatureSTLProtected) {
		return false
	}
	if c.Version == CommandSTLTuningVersion {
		if !slices.Contains(features, ResourceFeatureSTLTuning) || !slices.Contains(features, ResourceFeatureSTLPlain) {
			return false
		}
		if c.Resource.Link != nil {
			switch c.Resource.Link.Backend {
			case STLModeWireGuard:
				if !slices.Contains(features, ResourceFeatureSTLWireGuard) {
					return false
				}
			case STLModeGREFou:
				if !slices.Contains(features, ResourceFeatureGREFou) {
					return false
				}
			}
		}
	}
	return (f == "" || slices.Contains(features, f)) && (base == "" || slices.Contains(features, base)) &&
		(!extended || slices.Contains(features, ResourceFeatureFRPRegistration)) && (!versioned || c.Version == c.WireVersion())
}

// This development package shares the same activation boundary for
// additional incompatible persisted representations.
func (c Command) RequiresExtendedStorage() bool {
	return c.UsesTypedAttachment() || c.RequiredResourceFeature() != ""
}

// Map the NODRIX typed mode to the upstream STL native contract.
func (l Link) STLNativeMode() (backend, encapsulation string) {
	switch l.Backend {
	case STLModeIPsecESP:
		return "ipsec", "esp"
	case STLModeIPsecNATT:
		return "ipsec", "nat-t"
	case STLModeGREFou:
		return "gre", "fou"
	case STLModeGREGue:
		return "gre", "gue"
	case STLModeIPIPFou:
		return "ipip", "fou"
	case STLModeIPIPGue:
		return "ipip", "gue"
	}
	switch l.Backend {
	case STLModeWireGuard, STLModeWSS, STLModeQUIC:
		return l.Backend, "udp"
	case STLModeMASQUE:
		return l.Backend, "tls"
	case STLModeSpoof:
		if l.Carrier != nil && l.Carrier.Spoof != nil {
			switch l.Carrier.Spoof.OuterProtocol {
			case "", "udp", "auto":
				return l.Backend, "udp"
			}
		}
	}
	return l.Backend, "native"
}
