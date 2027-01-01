package recovery

// This private trusted-caller value is produced only by the same verified
// native staging callback. The portable writer handover is the existing SQLite-only AgentState
// artifact, not a local private handoff snapshot or raw-payload export.
// Do not serialize or log raw commands/receipts.
type SavedWriterOperation struct {
	Evidence ManagementOperation
	Command  []byte `json:"-"`
	Receipt  []byte `json:"-"`
}
type WriterHandover struct {
	Manifest           AgentStateManifest
	Generation         string
	PreviousGeneration string
	// Every predecessor verified in the staged journal binding chain,
	// including the initial unbound generation and earlier recoveries.
	RetiredWriters map[string]bool `json:"-"`
	Resources      []ManagementAuthority
	Operations     []SavedWriterOperation `json:"-"`
}
