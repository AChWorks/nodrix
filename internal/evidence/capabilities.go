package evidence

import (
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// CapabilityEvidence reports configured adapter discovery, not installed
// workload ownership, running process version or data-plane qualification.
// Failed native checks are evidence; a canceled traversal may be partial.
// Existing source/receipt ordering and retention apply to the exact report.
type CapabilityEvidence struct {
	TelemetryIdentity
	Network      *engine.ConnectionNetwork  `json:"network,omitempty"`
	Configured   []string                   `json:"configured_adapters"`
	Adapters     []engine.AdapterCapability `json:"adapters"`
	State        string                     `json:"state"`
	FailureClass string                     `json:"failure_class,omitempty"`
}

func (v CapabilityEvidence) ValidateReport() error {
	if v.Configured == nil || v.Adapters == nil || (v.State != "complete" && v.State != "partial") ||
		(v.State == "complete" && v.FailureClass != "") || (v.State == "partial" && v.FailureClass == "") {
		return errors.New("missing capability traversal state")
	}
	if v.Network != nil && !v.Network.Valid() {
		return errors.New("invalid connection network observation")
	}
	configured := make(map[string]bool, len(v.Configured))
	for _, name := range v.Configured {
		if !protocol.ValidID(name) || configured[name] {
			return errors.New("invalid configured adapter identity")
		}
		configured[name] = true
	}
	seen := make(map[string]bool, len(v.Adapters))
	for _, a := range v.Adapters {
		if !configured[a.Adapter] || seen[a.Adapter] || a.StartedAt.IsZero() || a.ObservedAt.IsZero() || a.Profiles == nil || a.Checks == nil || a.Qualification == "" {
			return errors.New("invalid capability report scope or shape")
		}
		seen[a.Adapter] = true
		if a.Artifact != nil {
			if a.Artifact.VerifiedSHA256 != "" && (!protocol.ValidDigest(a.Artifact.VerifiedSHA256) || a.Artifact.VerifiedSHA256 != a.Artifact.ConfiguredSHA256) {
				return errors.New("invalid verified artifact identity")
			}
		}
		if a.STLProvider != nil {
			if a.Adapter != "stl" || a.Artifact == nil || a.Artifact.VerifiedSHA256 == "" || a.STLProvider.Validate() != nil {
				return errors.New("invalid STL provider observation")
			}
			observed := false
			for _, check := range a.Checks {
				if check.Name == "stl_provider_contract" && check.State == "observed" {
					observed = true
				}
			}
			if !observed {
				return errors.New("missing STL provider observation check")
			}
		}
		roles := map[string]bool{}
		for _, r := range a.RoleArtifacts {
			if a.Adapter != "frp" || (r.Role != "server" && r.Role != "client") || roles[r.Role] {
				return errors.New("invalid role artifact identity")
			}
			roles[r.Role] = true
			if r.Artifact.VerifiedSHA256 != "" && (!protocol.ValidDigest(r.Artifact.VerifiedSHA256) || r.Artifact.VerifiedSHA256 != r.Artifact.ConfiguredSHA256) {
				return errors.New("invalid verified role artifact identity")
			}
		}
		for _, check := range a.Checks {
			// Do not transfer raw native error strings to retained history.
			if check.Name == "" || check.State == "" || check.Detail != "" {
				return errors.New("invalid capability check shape")
			}
		}
	}
	if v.State == "complete" && len(seen) != len(configured) {
		return errors.New("complete capability traversal omitted configured adapter")
	}
	return nil
}

func cloneCapabilitySample(v CapabilityEvidence) CapabilityEvidence {
	if v.Network != nil {
		v.Network = v.Network.Clone()
	}
	v.Configured = slices.Clone(v.Configured)
	v.Adapters = slices.Clone(v.Adapters)
	for i := range v.Adapters {
		a := &v.Adapters[i]
		a.Artifact = copyValue(a.Artifact)
		if a.STLProvider != nil {
			a.STLProvider = a.STLProvider.Clone()
		}
		a.RoleArtifacts = slices.Clone(a.RoleArtifacts)
		a.Checks = slices.Clone(a.Checks)
		a.Profiles = slices.Clone(a.Profiles)
		for k := range a.Profiles {
			p := &a.Profiles[k]
			p.Payload = slices.Clone(p.Payload)
			p.Parameters = slices.Clone(p.Parameters)
		}
	}
	return v
}
