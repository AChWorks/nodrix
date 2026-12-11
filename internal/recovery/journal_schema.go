package recovery

// The journal marker describes durable data requirements, not a release
// number. The Agent owns the SQLite codec, while both staging and
// Controller handover must agree on the same bound-reader contract.
const (
	AgentJournalTyped                       = 4
	AgentJournalTypedBound                  = 5
	AgentJournalNativeMigration             = 6
	AgentJournalNativeMigrationBound        = 7
	AgentJournalVersionedCommands           = 8
	AgentJournalVersionedCommandsBound      = 9
	AgentJournalInstanceLifecycle           = 10
	AgentJournalInstanceLifecycleBound      = 11
	AgentJournalNativeBackhaul              = 12
	AgentJournalNativeBackhaulBound         = 13
	AgentJournalCertificateApplication      = 14
	AgentJournalCertificateApplicationBound = 15
	AgentJournalSTLPlain                    = 16
	AgentJournalSTLPlainBound               = 17
	AgentJournalSTLTuning                   = 18
	AgentJournalSTLTuningBound              = 19
	AgentJournalSTLProtected                = 20
	AgentJournalSTLProtectedBound           = 21
	AgentJournalSTLQuickPairing             = 22
	AgentJournalSTLQuickPairingBound        = 23
	AgentJournalCreationCleanup             = 24
	AgentJournalCreationCleanupBound        = 25
	AgentJournalCreationMaterial            = 26
	AgentJournalCreationMaterialBound       = 27
)

func SupportsAgentJournalSchema(version int) bool {
	return version >= 1 && version <= AgentJournalCreationMaterialBound
}

func AgentJournalSchemaBound(version int) bool {
	switch version {
	case 3, AgentJournalTypedBound, AgentJournalNativeMigrationBound, AgentJournalVersionedCommandsBound, AgentJournalInstanceLifecycleBound, AgentJournalNativeBackhaulBound, AgentJournalCertificateApplicationBound, AgentJournalSTLPlainBound, AgentJournalSTLTuningBound, AgentJournalSTLProtectedBound, AgentJournalSTLQuickPairingBound, AgentJournalCreationCleanupBound, AgentJournalCreationMaterialBound:
		return true
	default:
		return false
	}
}
