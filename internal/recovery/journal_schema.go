package recovery

// Current durable journal layouts. The second marker denotes an explicit
// writer handover, not a historical software compatibility level.
const (
	AgentJournalCurrent   = 28
	AgentJournalRecovered = 29
)

func SupportsAgentJournalSchema(version int) bool {
	return version == AgentJournalCurrent || version == AgentJournalRecovered
}

func AgentJournalSchemaBound(version int) bool {
	return version == AgentJournalRecovered
}
