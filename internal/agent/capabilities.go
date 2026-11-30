package agent

import (
	"context"

	"github.com/AChWorks/nodrix/internal/engine"
)

// NodeCapabilities is a local, advisory evidence snapshot. It deliberately
// does not alter receipt state, publish on the management channel or claim
// capability from last_seen. The same Node/Epoch identify link observations.
type NodeCapabilities struct {
	Node     string                     `json:"node"`
	Epoch    string                     `json:"epoch"`
	Adapters []engine.AdapterCapability `json:"adapters"`
}

func (j *Journal) ObserveCapabilities(ctx context.Context) (NodeCapabilities, error) {
	adapters, err := j.adapters.ObserveCapabilities(ctx)
	return NodeCapabilities{Node: j.node, Epoch: j.epoch, Adapters: adapters}, err
}
