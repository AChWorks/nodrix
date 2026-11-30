package protocol

import (
	"encoding/json"
	"errors"
)

// TelemetryPosition identifies an exact publication or a status-only
// snapshot (Sequence=0). LastSequence and Dropped are cumulative local
// allocation/capacity-loss evidence, not proof of remote loss. The
// Controller echoes this position only after durable acceptance.
type TelemetryPosition struct {
	Version       int    `json:"version"`
	Node          string `json:"node"`
	Epoch         string `json:"epoch"`
	Stream        string `json:"stream"`
	Sequence      int64  `json:"sequence"`
	LastSequence  int64  `json:"last_sequence"`
	Dropped       int64  `json:"dropped"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

type TelemetryPublication struct {
	TelemetryPosition
	Observation json.RawMessage `json:"observation,omitempty"`
}

func (p TelemetryPublication) Validate() error {
	if p.Version != Version || !ValidID(p.Node) || !ValidID(p.Epoch) || !ValidID(p.Stream) ||
		p.Sequence < 0 || p.LastSequence < p.Sequence || p.Dropped < 0 || p.Dropped > p.LastSequence {
		return errors.New("invalid telemetry publication identity or accounting")
	}
	if p.Sequence == 0 {
		if len(p.Observation) != 0 || p.PayloadSHA256 != "" {
			return errors.New("status-only telemetry cannot contain an observation")
		}
		return nil
	}
	if !json.Valid(p.Observation) || !ValidDigest(p.PayloadSHA256) || Digest(p.Observation) != p.PayloadSHA256 {
		return errors.New("invalid telemetry observation or digest")
	}
	return nil
}
