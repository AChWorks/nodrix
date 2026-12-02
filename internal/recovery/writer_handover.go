package recovery

// This private trusted-caller value is produced only by the same verified
// native staging callback. The portable handover artifact is the existing
// AgentState directory, not another journal or raw-payload export format.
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
	Resources          []ManagementAuthority
	Operations         []SavedWriterOperation `json:"-"`
}
