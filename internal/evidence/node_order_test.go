package evidence

import (
	"crypto/sha256"
	"fmt"
	"github.com/AChWorks/nodrix/internal/protocol"
	"testing"
)

func TestRetainedNodeAcquisitionOrder(t *testing.T) {
	for _, tc := range []struct {
		extra string
		want  protocol.RuntimeOrder
	}{
		{`,"counter_series":"native","counter_sequence":7`, protocol.RuntimeOrder{Series: "native", Sequence: 7}},
		{"", protocol.RuntimeOrder{}},
		{`,"counter_series":"native"`, protocol.RuntimeOrder{}},
	} {
		raw := []byte(`{"node":"node-a","epoch":"epoch-a","resource":"node:resources","started_at":"2026-01-01T00:00:00Z","observed_at":"2026-01-01T00:00:01Z"` + tc.extra + "}")
		ref := ObservationRef{Sequence: 99, PayloadSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
		id, err := DecodeRetainedIdentity("node-a", "epoch-a", protocol.TelemetryNodeResource, ref, raw)
		if err != nil || id.RuntimeOrder != tc.want {
			t.Fatalf("%s: got %+v, want %+v: %v", tc.extra, id.RuntimeOrder, tc.want, err)
		}
	}
}
