package recovery

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSavedTelemetryPositionComparison(t *testing.T) {
	digest, different := protocol.Digest([]byte("saved")), protocol.Digest([]byte("different"))
	head := int64(4)
	stream := SavedTelemetryStream{Stream: "fixture", LastSequence: 6, Dropped: 2, AcceptedSequence: 4, HeadSequence: &head, HeadSHA256: &digest}
	at := func(seq, last, drop int64) protocol.TelemetryPosition {
		return protocol.TelemetryPosition{Stream: "fixture", Sequence: seq, LastSequence: last, Dropped: drop, PayloadSHA256: digest}
	}
	badProof := stream
	badProof.HeadSequence = nil
	noProof := stream
	noProof.HeadSequence, noProof.HeadSHA256 = nil, nil
	otherProof := stream
	otherProof.HeadSHA256 = &different
	tests := []struct {
		name                               string
		position                           protocol.TelemetryPosition
		stream                             *SavedTelemetryStream
		raw                                *SavedTelemetryPayload
		want                               string
		allocationRegressed, lossRegressed bool
	}{
		{"missing", at(4, 6, 2), nil, nil, "stream_not_observed", false, false},
		{"status", at(0, 6, 2), &stream, nil, "status_not_regressed", false, false},
		{"status-regressed", at(0, 5, 2), &stream, nil, "status_regressed", true, false},
		{"ahead", at(5, 6, 2), &stream, nil, "above_accepted_frontier", false, false},
		{"ahead-regressed", at(5, 6, 1), &stream, nil, "above_frontier_regressed", false, true},
		{"exact-stale-raw", at(4, 4, 0), &stream, &SavedTelemetryPayload{Digest: digest, RecordedDigest: digest}, "matching_retained_digest", true, true},
		{"different-raw", at(4, 6, 2), &stream, &SavedTelemetryPayload{Digest: different, RecordedDigest: different}, "different_retained_payload", false, false},
		{"inconsistent-raw", at(4, 6, 2), &stream, &SavedTelemetryPayload{Digest: different, RecordedDigest: digest}, "inconsistent_retained_digest", false, false},
		{"compact-proof", at(4, 4, 0), &stream, nil, "matching_saved_head_proof", true, true},
		{"other-proof", at(4, 6, 2), &otherProof, nil, "different_saved_head_proof", false, false},
		{"partial-proof", at(4, 6, 2), &badProof, nil, "inconsistent_saved_head_proof", false, false},
		{"pruned", at(4, 6, 2), &noProof, nil, "no_retained_proof", false, false},
		{"earlier-absent", at(3, 6, 2), &stream, nil, "no_retained_proof", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := CompareTelemetryPosition(tt.position, tt.stream, tt.raw)
			if got.State != tt.want || got.AllocationRegressed != tt.allocationRegressed || got.LossCounterRegressed != tt.lossRegressed || got.Retained != tt.raw {
				t.Fatal("incorrect saved position comparison", got)
			}
		})
	}
}
