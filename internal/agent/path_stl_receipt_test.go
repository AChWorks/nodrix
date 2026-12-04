package agent

import (
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSTLPathReceiptCapability(t *testing.T) {
	v := Evidence{
		Command: protocol.Command{Action: "path_measure", Path: &protocol.PathTask{}},
		Receipt: protocol.Receipt{PathResult: &protocol.PathAttempt{
			Native: &protocol.PathNativeContext{Executor: protocol.PathSTLExecutor},
		}},
	}
	old := &Syncer{peerPathWorkload: true, peerPathService: true}
	if old.acceptsPathReceipt(v) {
		t.Fatal("old peer admitted the native STL report format")
	}
	current := &Syncer{peerPathWorkload: true, peerPathSTLNativeReport: true}
	if !current.acceptsPathReceipt(v) {
		t.Fatal("compatible report consumer deferred the receipt")
	}
	v.Receipt.PathResult.Native.Executor = "iperf3"
	if !old.acceptsPathReceipt(v) {
		t.Fatal("generic receipt unnecessarily deferred")
	}
	v.Command.Action = protocol.PathServiceAction
	if !old.acceptsPathReceipt(v) || current.acceptsPathReceipt(v) {
		t.Fatal("service receipt capability changed")
	}
}
