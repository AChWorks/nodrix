package evidence

import (
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ManagedBackhaulEvidence is a local, point-in-time read for the exact
// managed node/epoch/resource intent. It is not a management receipt or
// evidence of peer handshake, remote reachability or application payload.
type ManagedBackhaulEvidence struct {
	Node           string                         `json:"node"`
	Epoch          string                         `json:"epoch"`
	Resource       string                         `json:"resource"`
	Fence          *int64                         `json:"fence,omitempty"`
	SpecSHA256     string                         `json:"spec_sha256,omitempty"`
	RepairRevision string                         `json:"repair_revision,omitempty"`
	StartedAt      time.Time                      `json:"started_at"`
	ObservedAt     time.Time                      `json:"observed_at"`
	SourceAnchor   protocol.SourceAnchor          `json:"source_anchor,omitempty"`
	RuntimeOrder   protocol.RuntimeOrder          `json:"runtime_order,omitzero"`
	Failure        *diagnostic.Details            `json:"failure,omitempty"`
	Reason         string                         `json:"reason,omitempty"`
	PeerState      string                         `json:"peer_state"`
	ServiceState   string                         `json:"service_state"`
	Reading        *engine.BackhaulRuntimeReading `json:"reading,omitempty"`
}
