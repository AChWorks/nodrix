package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPairedReceiverProgress(t *testing.T) {
	const forward = `{"version":1,"block_bytes":40,"completed_blocks":3,"max_gap_ns":100,"max_gap_end_offset_ns":100}`
	const reverse = `{"version":1,"block_bytes":100,"completed_blocks":1,"max_gap_ns":100,"max_gap_end_offset_ns":100}`
	type progressCase struct {
		name, backendReceiver, clientReceiver, clientSender string
		forwardState, reverseState                          string
	}
	cases := []progressCase{
		{"legacy", "", "", "", "", ""},
		{"both", forward, reverse, "", "observed", "observed"},
		{"receiver_only", forward, "", "", "observed", ""},
		{"sender_cannot_supply", "", reverse, forward, "", "observed"},
		{"malformed", "[]", reverse, "", "unknown", "observed"},
		{"unsupported", strings.Replace(forward, `"version":1`, `"version":2`, 1), reverse, "", "unknown", "observed"},
		{"zero_block", strings.Replace(forward, `"block_bytes":40`, `"block_bytes":0`, 1), reverse, "", "unknown", "observed"},
		{"wrong_count", strings.Replace(forward, `"completed_blocks":3`, `"completed_blocks":2`, 1), reverse, "", "unknown", "observed"},
		{"gap_larger_than_window", strings.Replace(forward, `"max_gap_end_offset_ns":100`, `"max_gap_end_offset_ns":201`, 1), reverse, "", "unknown", "observed"},
		{"gap_less_than_mean_ceiling", strings.Replace(forward, `"max_gap_ns":100`, `"max_gap_ns":66`, 1), reverse, "", "unknown", "observed"},
		{"impossible_split", `{"version":1,"block_bytes":50,"completed_blocks":2,"max_gap_ns":100,"max_gap_end_offset_ns":150}`, reverse, "", "unknown", "observed"},
		{"end_before_gap", strings.Replace(forward, `"max_gap_end_offset_ns":100`, `"max_gap_end_offset_ns":99`, 1), reverse, "", "unknown", "observed"},
		{"missing_gap", strings.Replace(forward, `,"max_gap_ns":100`, "", 1), reverse, "", "unknown", "observed"},
		{"null", "null", reverse, "", "unknown", "observed"},
		{"one_block_wrong_elapsed", forward, strings.Replace(reverse, `"max_gap_ns":100`, `"max_gap_ns":99`, 1), "", "observed", "unknown"},
		{"negative_gap", forward, strings.Replace(reverse, `"max_gap_ns":100`, `"max_gap_ns":-1`, 1), "", "observed", "unknown"},
	}
	i := serviceFixture()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := pairedFixture(t, i)
			put := func(stream map[string]json.RawMessage, raw string) {
				if raw != "" {
					stream["receiver_progress"] = json.RawMessage(raw)
				}
			}
			marshal := func(v any) []byte {
				b, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			var client map[string]json.RawMessage
			if err := json.Unmarshal(c.ClientJSON, &client); err != nil {
				t.Fatal(err)
			}
			var streams []map[string]json.RawMessage
			if err := json.Unmarshal(client["streams"], &streams); err != nil {
				t.Fatal(err)
			}
			put(streams[0], tc.clientSender)
			put(streams[1], tc.clientReceiver)
			client["streams"] = marshal(streams)
			c.ClientJSON = marshal(client)
			lines := strings.Split(string(c.BackendLog), "\n")
			var backend map[string]json.RawMessage
			if err := json.Unmarshal([]byte(lines[2]), &backend); err != nil {
				t.Fatal(err)
			}
			put(backend, tc.backendReceiver)
			lines[2] = string(marshal(backend))
			c.BackendLog = []byte(strings.Join(lines, "\n"))
			r, err := i.AssessPairedService(&c)
			if err != nil || r.State != "verified_workload" || r.ContinuityState != "unmeasured" ||
				r.Forward == nil || r.Reverse == nil || r.Forward.GoodputBPS != 4e9 || r.Reverse.GoodputBPS != 8e9 {
				t.Fatalf("optional progress changed independent payload evidence: %+v %v", r, err)
			}
			check := func(m *ServiceDirectionMeasurement, state string, blockBytes, blocks uint64) {
				t.Helper()
				p := m.ReceiverProgress
				if state == "" {
					if p != nil || strings.Contains(string(marshal(m)), "ReceiverProgress") {
						t.Fatal("missing/legacy progress was invented", p)
					}
					return
				}
				if p == nil || p.State != state {
					t.Fatalf("progress %+v, want %s", p, state)
				}
				if state == "observed" {
					if p.MaxGap != 100 || p.MaxGapEndOffset != 100 || p.BlockBytes != blockBytes || p.CompletedBlocks != blocks {
						t.Fatalf("wrong receiver progress %+v", p)
					}
				} else if p.MaxGap != 0 || p.MaxGapEndOffset != 0 || p.BlockBytes != 0 || p.CompletedBlocks != 0 {
					t.Fatal("unknown evidence promoted numeric measurement", p)
				}
			}
			check(r.Forward, tc.forwardState, 40, 3)
			check(r.Reverse, tc.reverseState, 100, 1)
			// Even valid progress cannot replace the exact independent
			// matching receipt or prove payload after a capture conflict.
			c.BackendLog = []byte(strings.Replace(string(c.BackendLog), `"elapsed_ns":200`, `"elapsed_ns":201`, 1))
			r, err = i.AssessPairedService(&c)
			if err != nil || r.State != "unknown" || r.Forward != nil || r.Reverse != nil {
				t.Fatal("invalid receiver receipt promoted progress", r, err)
			}
		})
	}
}
