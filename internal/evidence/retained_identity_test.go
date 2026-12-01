package evidence

import (
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/protocol"
	"testing"
	"time"
)

func TestDecodeRetainedIdentity(t *testing.T) {
	const node, epoch, resource = "node-a", "epoch-a", "stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	now := time.Now().UTC()
	sample := ManagedLinkEvidence{Node: node, Epoch: epoch, Resource: resource, StartedAt: now, ObservedAt: now, RuntimeOrder: protocol.RuntimeOrder{Series: "collector", Sequence: 2}}
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	ref := ObservationRef{Stream: "stream", Sequence: 1, PayloadSHA256: protocol.Digest(raw)}
	id, err := DecodeRetainedIdentity(node, epoch, resource, ref, raw)
	if err != nil || id.RuntimeOrder != sample.RuntimeOrder || id.Node != node || !id.ObservedAt.Equal(now) {
		t.Fatal(id, err)
	}
	for _, scope := range [][3]string{{"foreign", epoch, resource}, {node, "foreign", resource}, {node, epoch, "backhaul:foreign"}} {
		if _, err := DecodeRetainedIdentity(scope[0], scope[1], scope[2], ref, raw); err == nil {
			t.Fatal("wrong scope accepted", scope)
		}
	}
	bad := ref
	bad.PayloadSHA256 = protocol.Digest([]byte("wrong"))
	if _, err = DecodeRetainedIdentity(node, epoch, resource, bad, raw); err == nil {
		t.Fatal("wrong digest accepted")
	}
	for _, value := range []string{`{"not_json":`, `{"node":"node-a","epoch":"epoch-a","resource":"stl:lnk_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`} {
		bad.PayloadSHA256 = protocol.Digest([]byte(value))
		if _, err := DecodeRetainedIdentity(node, epoch, resource, bad, []byte(value)); err == nil {
			t.Fatal("invalid acquisition accepted")
		}
	}
}
