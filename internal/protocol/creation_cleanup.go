package protocol

import "errors"

// Optional proof on the exact successful ordinary remote Ensure receipt.
// It does not change the desired resource or mean that later removal is
// authorized. Older/unqualified agents produce no proof.
const ResourceFeatureCreationCleanup = "creation_cleanup_v1"
const CommandCreationCleanupVersion = 11

// Optional evidence, not a prerequisite for ordinary Ensure. A digest
// identifies a retained managed Ensure origin; unqualified distinguishes
// a current peer that cannot attest no-effect continuity from legacy
// receipts which did not report that observation.
const ResourceFeatureEnsureContinuity = "creation_ensure_continuity_v1"
const EnsureContinuityUnqualified = "unqualified"

// A guarded ordinary Remove. The source is a specific freshly created
// native incarnation, not a Resource name or an arbitrary old Ensure.
// Distinct wire version prevents older peers stripping this guard.
type CreationCleanupSelection struct {
	WorkflowID        string `json:"workflow_id"`
	SourceOperation   string `json:"source_operation"`
	SourceFingerprint string `json:"source_fingerprint"`
	NativeIdentity    string `json:"native_identity"`
	NativeRevision    string `json:"native_revision"`
}

func (s CreationCleanupSelection) OperationID() string {
	return "cleanup-" + Digest([]byte(s.WorkflowID+"\x00"+s.SourceOperation+"\x00"+s.SourceFingerprint))
}

func (c Command) validateCreationCleanup() error {
	s := c.CreationCleanup
	if s == nil {
		return nil
	}
	if c.Action != "remove" || !c.Resource.EligibleForCreationCleanup() || c.ID != s.OperationID() ||
		!ValidID(s.WorkflowID) || !ValidID(s.SourceOperation) || !ValidDigest(s.SourceFingerprint) ||
		!ValidDigest(s.NativeIdentity) || !ValidDigest(s.NativeRevision) ||
		c.Path != nil || c.RouteTransition != nil || c.EngineMigration != nil || c.InstanceLifecycle != nil ||
		c.CertificateApplication != nil || c.CertificateRecovery != nil || c.STLTuning != nil ||
		c.QuickPairing != nil || c.ConfigurationApplication != nil || c.ConfigurationRecovery != nil ||
		c.RepairRevision != "" || c.PreviousProbeRevision != "" {
		return errors.New("guarded removal requires exact fresh creation selection")
	}
	return nil
}

func (r Receipt) validateCreationProof(c Command, source string) error {
	if r.EnsureContinuity != "" {
		if source != "remote" || c.Action != "ensure" || !c.Resource.IsEngineInstance() || c.QuickPairing != nil ||
			r.State != "verified" || r.Observed != "present" || r.LocalAuthority || r.CurrentFence != c.Fence ||
			(r.EnsureContinuity != EnsureContinuityUnqualified && (!ValidDigest(r.EnsureContinuity) || r.EnsureContinuity == c.Fingerprint() || r.CreationNativeIdentity != "" || r.CreationNativeRevision != "")) {
			return errors.New("invalid retained Ensure continuity evidence")
		}
	}
	if r.CreationNativeIdentity == "" && r.CreationNativeRevision == "" {
		return nil
	}
	if source != "remote" || c.Action != "ensure" || !c.Resource.EligibleForCreationCleanup() ||
		c.QuickPairing != nil || c.CreationCleanup != nil || r.State != "verified" ||
		r.Observed != "present" || r.LocalAuthority || r.CurrentFence != c.Fence ||
		!ValidDigest(r.CreationNativeIdentity) || !ValidDigest(r.CreationNativeRevision) {
		return errors.New("fresh creation proof requires a verified ordinary remote native creation")
	}
	return nil
}

func (r Receipt) HasCreationProof(c Command) bool {
	return r.CreationNativeIdentity != "" && r.ValidateFor(c, "remote") == nil
}

func (r Receipt) CleanupSelection(c Command, workflow string) (CreationCleanupSelection, bool) {
	if !ValidID(workflow) || !r.HasCreationProof(c) {
		return CreationCleanupSelection{}, false
	}
	return CreationCleanupSelection{WorkflowID: workflow, SourceOperation: c.ID, SourceFingerprint: c.Fingerprint(),
		NativeIdentity: r.CreationNativeIdentity, NativeRevision: r.CreationNativeRevision}, true
}

// Protected STL identity/material is retained for explicit lifecycle management.
// Only ordinary non-protected native resources qualify for compensation.
func (r Resource) EligibleForCreationCleanup() bool {
	return r.IsEngineInstance() && (r.Link == nil || !r.Link.IsProtectedSTL())
}
