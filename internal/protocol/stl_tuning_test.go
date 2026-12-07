package protocol

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSTLTuningExactTarget(t *testing.T) {
	key := uint32(4)
	v := Resource{Engine: "stl", Instance: "lnk_1234567890abcdef1234567890abcdef", Link: &Link{Backend: STLModeGREGue, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30", UDPPort: 4400, Key: &key, Native: &STLPlainConfig{GRE: &STLGREOptions{TTL: 42}, MTU: &STLMTUPolicy{Mode: "manual", Bytes: 1280}}}}
	d := Digest([]byte("selection"))
	c := Command{ID: "tune", Node: "node-a", Epoch: "epoch-a", Actor: "actor", Action: STLTuneAction, Version: CommandSTLTuningVersion, Resource: v, STLTuning: &STLTuning{Selection: InstanceLifecycleSelection{Revision: d, NativeIdentity: d, NativeRevision: d, NativeState: InstanceStopped}, Activation: InstanceStopped, TXQueue: &STLTXQueuePolicy{Managed: true}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.ResourceFeatureSupported([]string{ResourceFeatureSTLPlain}) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("new tuning negotiation lost")
	}
	raw, _ := json.Marshal(c)
	var decoded Command
	if json.Unmarshal(raw, &decoded) != nil || decoded.Fingerprint() != c.Fingerprint() {
		t.Fatal("fingerprint drift")
	}
	target, err := c.VerifiedResource()
	if err != nil || target.Key() != v.Key() || target.Link.Native.TXQueue == nil || !target.Link.Native.TXQueue.Managed || target.Link.Native.TXQueue.Packets != 0 || v.Link.Native.TXQueue != nil {
		t.Fatal(target, err)
	}
	copyLink := *target.Link
	copyNative := *copyLink.Native
	copyNative.TXQueue = nil
	copyLink.Native = &copyNative
	if !reflect.DeepEqual(&copyLink, v.Link) {
		t.Fatal("tuning changed unrelated fields")
	}
	c.Version = CommandSTLPlainVersion
	if c.Validate() == nil {
		t.Fatal("lossy predecessor command accepted")
	}
	c.Version = CommandSTLTuningVersion
	c.STLTuning.MTU = &STLMTUPolicy{Mode: "auto"}
	if c.Validate() == nil {
		t.Fatal("combined non-atomic native operations accepted")
	}
	c.STLTuning.MTU = nil
	c.STLTuning.TXQueue = &STLTXQueuePolicy{Packets: 1}
	if c.Validate() == nil {
		t.Fatal("ambiguous unmanaged queue accepted")
	}
}
