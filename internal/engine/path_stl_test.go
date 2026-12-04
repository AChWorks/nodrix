package engine

import (
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/protocol"
	"slices"
	"testing"
)

func TestSTLThroughputCapabilityFit(t *testing.T) {
	// Actual released capability JSON shape, fixture values only.
	raw := []byte(`{"schema_version":1,"operation":"link_throughput_capabilities","native_evidence_schema_version":1,"attempt_schema_version":1,"native_local_role_verification":true,"tool_status":"available","protocols":["tcp","udp"],"directions":["send","receive"],"seconds":{"min":1,"max":86400},"parallel":{"min":1,"max":128},"port":{"min":1,"max":65535},"bitrate_bps_per_stream":{"min":0,"max":9007199254740991},"udp_explicit_bitrate_required":true,"udp_payload_bytes":{"min":16,"max":65507},"tcp_block_bytes":{"min":1,"max":1048576},"expected_link_revision_version":1,"expected_ifindex_supported":true}`)
	var c stlThroughputCapabilities
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	block := uint32(8192)
	d := protocol.PathDirection{Protocol: "tcp", DurationSeconds: 3, Streams: 2, Port: 55001, PayloadBytes: &block}
	if !c.supports(d) {
		t.Fatal("TCP explicit block omitted native support")
	}
	s := STLPathSender{linkID: "lnk_11111111111111111111111111111111", revision: "v1:" + protocol.Digest([]byte("selection")), index: 7}
	args := s.args(protocol.PathTask{Direction: d})
	if !slices.Contains(args, "--tcp-block") || slices.Contains(args, "--payload") || slices.Contains(args, "--bitrate") || !slices.Contains(args, s.revision) {
		t.Fatal(args)
	}
	d.Protocol = "udp"
	if c.supports(d) {
		t.Fatal("invented UDP rate")
	}
	rate := uint64(0)
	d.Bitrate = &rate
	if !c.supports(d) {
		t.Fatal("explicit unlimited rate differs from omitted")
	}
	args = s.args(protocol.PathTask{Direction: d})
	if !slices.Contains(args, "--payload") || slices.Contains(args, "--tcp-block") || !slices.Contains(args, "0") {
		t.Fatal(args)
	}
	d.Streams = 129
	if c.supports(d) {
		t.Fatal("ignored actual provider capacity")
	}
	d.Streams = 2
	c.LocalRole = false
	if c.supports(d) {
		t.Fatal("unverified provider role")
	}
	c.LocalRole = true
	c.IfIndex = false
	if c.supports(d) {
		t.Fatal("provider lacks exact attachment admission")
	}
	c.IfIndex = true
	c.Bitrate.Min = nil
	if c.supports(d) {
		t.Fatal("unknown capability fabricated")
	}
}
