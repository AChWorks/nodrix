package controller

import (
	"encoding/json"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func encodeAgentRuntime(r *protocol.AgentRuntimeReport) []byte {
	if r == nil || r.Validate() != nil {
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	return raw
}

// Expose only the qualified observation for the node's latest contact
// under the current writer. An older Controller ignores the new column
// and updates last_seen normally; its contact does not refresh evidence.
// This is advisory. A later process may already have replaced the one
// observed, and a reported digest is not an independent attestation.
func decodeAgentRuntime(n protocol.NodeInventory, raw []byte) *protocol.AgentRuntimeObservation {
	if n.Revoked || !n.Enrolled || n.LastSeen == nil || len(raw) == 0 {
		return nil
	}
	var saved struct {
		Report           protocol.AgentRuntimeReport `json:"report"`
		ReceivedAt       time.Time                   `json:"received_at"`
		WriterGeneration string                      `json:"writer_generation"`
	}
	if json.Unmarshal(raw, &saved) != nil || saved.Report.Validate() != nil || saved.ReceivedAt.IsZero() ||
		!saved.ReceivedAt.Equal(*n.LastSeen) || saved.WriterGeneration != n.WriterGeneration || saved.WriterGeneration != n.ControllerWriterGeneration {
		return nil
	}
	return &protocol.AgentRuntimeObservation{AgentRuntimeReport: saved.Report, ReceivedAt: saved.ReceivedAt, WriterGeneration: saved.WriterGeneration}
}
