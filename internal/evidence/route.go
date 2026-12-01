// Package evidence composes internal observations. These contracts are not
// effect admission, management wire APIs or authorization.
package evidence

import (
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ManagedRouteEvidence binds one direction to a node incarnation and the
// exact requested managed route revision. It is not an activation receipt
// or proof of a working path pair. Peer payload is always unmeasured here.
type ManagedRouteEvidence struct {
	Node         string                      `json:"node"`
	Epoch        string                      `json:"epoch"`
	Resource     string                      `json:"resource"`
	Route        *protocol.RouteBinding      `json:"route,omitempty"`
	SpecSHA256   string                      `json:"spec_sha256,omitempty"`
	SourceAnchor protocol.SourceAnchor       `json:"source_anchor,omitempty"`
	RuntimeOrder protocol.RuntimeOrder       `json:"runtime_order,omitzero"`
	Failure      *diagnostic.Details         `json:"failure,omitempty"`
	Fence        *int64                      `json:"fence,omitempty"`
	StartedAt    time.Time                   `json:"started_at"`
	ObservedAt   time.Time                   `json:"observed_at"`
	Reason       string                      `json:"reason,omitempty"`
	PeerState    string                      `json:"peer_state"`
	Reading      *engine.NativeRouteEvidence `json:"reading,omitempty"`
}
