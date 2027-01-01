package controller

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestAgentRuntimeIsLatestContactEvidence(t *testing.T) {
	now := time.Now().UTC()
	gen := protocol.Digest([]byte("writer"))
	r := protocol.AgentRuntimeReport{Identity: protocol.AgentRuntimeIdentity{Artifact: artifact.Identity{SHA256: protocol.Digest([]byte("actual executable")), Bytes: 17},
		OS: "linux", Arch: "amd64", PID: 42, BootID: "test-boot", StartTicks: "1234"}, ManagementPath: 1, ManagementPaths: &protocol.ManagementPathSelection{Node: "test-node", Epoch: "epoch", ControllerURL: "https://controller.example:8443", Alternates: []string{"relay.example:9443"}}}
	missing := false
	r.IPerf3Available = &missing
	raw, err := json.Marshal(map[string]any{"report": r, "received_at": now, "writer_generation": gen})
	if err != nil {
		t.Fatal(err)
	}
	n := protocol.NodeInventory{Node: "test-node", Enrolled: true, LastSeen: &now, WriterGeneration: gen, ControllerWriterGeneration: gen}
	observed := decodeAgentRuntime(n, raw)
	if observed == nil || !reflect.DeepEqual(observed.AgentRuntimeReport, r) || !observed.ReceivedAt.Equal(now) {
		t.Fatal(observed)
	}
	later := now.Add(time.Second)
	for _, change := range []func(*protocol.NodeInventory){
		func(n *protocol.NodeInventory) { n.LastSeen = &later },
		func(n *protocol.NodeInventory) { n.LastSeen = nil },
		func(n *protocol.NodeInventory) { n.Revoked = true },
		func(n *protocol.NodeInventory) { n.Enrolled = false },
		func(n *protocol.NodeInventory) { n.ControllerWriterGeneration = protocol.Digest([]byte("new writer")) },
	} {
		next := n
		change(&next)
		if got := decodeAgentRuntime(next, raw); got != nil {
			t.Fatal("stale runtime interpreted as latest contact", got)
		}
	}
	r.ManagementPath = 2
	if encodeAgentRuntime(&r) != nil {
		t.Fatal("out-of-range route index accepted")
	}
	r.ManagementPath = 1
	r.ManagementPaths.Alternates[0] = "host:0"
	if encodeAgentRuntime(&r) != nil {
		t.Fatal("invalid retained route accepted")
	}
	r.ManagementPaths = nil
	r.Identity.Artifact.SHA256 = "invalid"
	if encodeAgentRuntime(&r) != nil || decodeAgentRuntime(n, []byte("invalid")) != nil {
		t.Fatal("unqualified runtime report")
	}
}
