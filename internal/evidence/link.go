package evidence

import (
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// BootTimeWindow brackets the native read in one Linux boot clock domain.
// The counter snapshot occurred somewhere inside the window, not
// necessarily at its midpoint or at the wall-clock observation timestamp.
type BootTimeWindow struct {
	StartNS int64 `json:"start_ns"`
	EndNS   int64 `json:"end_ns"`
}

// ManagedLinkEvidence is an internal, point-in-time passive observation.
// It deliberately has no mutation/receipt semantics or peer-health claim.
// Node, resource and local/peer attachment context are independent of the
// eventual directed path-pair identity. No raw engine config is copied.
type ManagedLinkEvidence struct {
	Node             string                    `json:"node"`
	Epoch            string                    `json:"epoch"`
	Resource         string                    `json:"resource"`
	Fence            *int64                    `json:"fence,omitempty"`
	Backend          string                    `json:"backend,omitempty"`
	Local            string                    `json:"local,omitempty"`
	Peer             string                    `json:"peer,omitempty"`
	StartedAt        time.Time                 `json:"started_at"`
	ObservedAt       time.Time                 `json:"observed_at"`
	SourceAnchor     protocol.SourceAnchor     `json:"source_anchor,omitempty"`
	RuntimeOrder     protocol.RuntimeOrder     `json:"runtime_order,omitzero"`
	SpecSHA256       string                    `json:"spec_sha256,omitempty"`
	CounterSequence  uint64                    `json:"counter_sequence,omitempty"`
	CounterSeries    string                    `json:"counter_series,omitempty"`
	NetworkNamespace string                    `json:"network_namespace,omitempty"`
	CounterWindow    *BootTimeWindow           `json:"counter_window,omitempty"`
	BootID           string                    `json:"boot_id,omitempty"`
	LocalState       string                    `json:"local_state"`
	Reason           string                    `json:"reason,omitempty"`
	PeerState        string                    `json:"peer_state"`
	Reading          *engine.NativeLinkReading `json:"reading,omitempty"`
}
