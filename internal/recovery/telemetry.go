package recovery

import "github.com/AChWorks/nodrix/internal/protocol"

// These are independent saved positions, not a cumulative ACK or proof
// of the current state of either writer. Position contains no payload.
type SavedTelemetryAttempt struct {
	Position   protocol.TelemetryPosition `json:"position"`
	Conflicted bool                       `json:"conflicted"`
	QueueState string                     `json:"queue_state"`
}

type AgentTelemetryEvidence struct {
	SchemaVersion int `json:"schema_version"`
	// The independent current FIFO head (or status-only position). It
	// may be the pending record itself; it is not a post-ACK prediction.
	Next          protocol.TelemetryPosition `json:"next"`
	QueuedCount   int64                      `json:"queued_count"`
	QueuedBytes   int64                      `json:"queued_bytes"`
	HighestQueued int64                      `json:"highest_queued_sequence"`
	Pending       *SavedTelemetryAttempt     `json:"pending,omitempty"`
}

type AgentTelemetryObservation struct {
	State        string                  `json:"state"`
	Evidence     *AgentTelemetryEvidence `json:"evidence,omitempty"`
	FailureStage string                  `json:"failure_stage,omitempty"`
	FailureClass string                  `json:"failure_class,omitempty"`
}

// Keep other stream incarnations separate. These metadata fields alone
// are not proof of retained bytes, nor of a received ACK.
type SavedTelemetryStream struct {
	Stream           string  `json:"stream"`
	LastSequence     int64   `json:"last_sequence"`
	Dropped          int64   `json:"dropped"`
	AcceptedSequence int64   `json:"accepted_sequence"`
	PrunedCount      int64   `json:"pruned_count"`
	HeadSequence     *int64  `json:"retained_head_sequence,omitempty"`
	HeadSHA256       *string `json:"retained_head_sha256,omitempty"`
}

// Raw evidence is only for the exact selected sequence at or below
// the restored accepted frontier, not an inspection of all history.
type SavedTelemetryPayload struct {
	Digest         string `json:"digest"`
	RecordedDigest string `json:"recorded_digest"`
}

type TelemetryPositionComparison struct {
	State                string                 `json:"state"`
	AllocationRegressed  bool                   `json:"allocation_regressed"`
	LossCounterRegressed bool                   `json:"loss_counter_regressed"`
	Retained             *SavedTelemetryPayload `json:"retained,omitempty"`
}

type TelemetryComparison struct {
	FailureSQLState   string                       `json:"failure_sqlstate,omitempty"`
	State             string                       `json:"state"`
	Agent             *AgentTelemetryObservation   `json:"agent,omitempty"`
	ControllerStreams []SavedTelemetryStream       `json:"controller_streams"`
	Next              *TelemetryPositionComparison `json:"next,omitempty"`
	Pending           *TelemetryPositionComparison `json:"pending,omitempty"`
	FailureStage      string                       `json:"failure_stage,omitempty"`
	FailureClass      string                       `json:"failure_class,omitempty"`
}

// Compare only the evidence at an exact saved publication position.
// This describes the observed restored database, not future admission,
// authorization, current Controller progress, or a command to ACK/replay.
// In particular, a counter gap is not an exact lost-observation count.
func CompareTelemetryPosition(p protocol.TelemetryPosition, stream *SavedTelemetryStream, retained *SavedTelemetryPayload) TelemetryPositionComparison {
	out := TelemetryPositionComparison{Retained: retained}
	if stream == nil {
		out.State = "stream_not_observed"
		return out
	}
	out.AllocationRegressed = p.LastSequence < stream.LastSequence
	out.LossCounterRegressed = p.Dropped < stream.Dropped
	switch {
	case p.Sequence == 0:
		if out.AllocationRegressed || out.LossCounterRegressed {
			out.State = "status_regressed"
		} else {
			out.State = "status_not_regressed"
		}
	case p.Sequence > stream.AcceptedSequence:
		if out.AllocationRegressed || out.LossCounterRegressed {
			out.State = "above_frontier_regressed"
		} else {
			out.State = "above_accepted_frontier"
		}
	case retained != nil:
		switch {
		case retained.Digest != retained.RecordedDigest:
			out.State = "inconsistent_retained_digest"
		case retained.Digest == p.PayloadSHA256:
			out.State = "matching_retained_digest"
		default:
			out.State = "different_retained_payload"
		}
	case p.Sequence == stream.AcceptedSequence && (stream.HeadSequence != nil || stream.HeadSHA256 != nil):
		if stream.HeadSequence == nil || *stream.HeadSequence != p.Sequence ||
			stream.HeadSHA256 == nil || !protocol.ValidDigest(*stream.HeadSHA256) {
			out.State = "inconsistent_saved_head_proof"
		} else if *stream.HeadSHA256 == p.PayloadSHA256 {
			out.State = "matching_saved_head_proof"
		} else {
			out.State = "different_saved_head_proof"
		}
	default:
		out.State = "no_retained_proof"
	}
	return out
}
