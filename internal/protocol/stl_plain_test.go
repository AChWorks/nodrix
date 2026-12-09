package protocol

import (
	"encoding/json"
	"testing"
)

func TestNativeSTLPlainProfiles(t *testing.T) {
	for _, mode := range STLPlainModes() {
		t.Run(mode, func(t *testing.T) {
			v := Resource{Engine: "stl", Instance: "lnk_1234567890abcdef1234567890abcdef", Link: &Link{Backend: mode, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30", Native: &STLPlainConfig{MTU: &STLMTUPolicy{Mode: "manual", Bytes: 1380}}}}
			b, e := v.Link.STLNativeMode()
			if b == "gre" {
				key := uint32(0)
				v.Link.Key = &key
				v.Link.Native.GRE = &STLGREOptions{TTL: 42, TOS: 16, Checksum: true, Sequence: true}
			}
			if b == "gre" && e != "native" {
				v.Link.UDPPort = 4500
			}
			if err := v.Validate(); err != nil {
				t.Fatal(err)
			}
			c := Command{Version: CommandSTLPlainVersion, ID: "op", Node: "node-a", Epoch: "epoch-a", Actor: "local", Action: "ensure", Resource: v}
			if c.Validate() != nil || c.ResourceFeatureSupported([]string{ResourceFeatureGREFou}) || !c.ResourceFeatureSupported([]string{ResourceFeatureSTLPlain}) {
				t.Fatal("native feature boundary", c.Validate())
			}
			raw, _ := json.Marshal(c)
			var decoded Command
			if json.Unmarshal(raw, &decoded) != nil || decoded.Fingerprint() != c.Fingerprint() {
				t.Fatal("native command fingerprint changed")
			}
			c.Version = Version
			if c.Validate() == nil {
				t.Fatal("lossy legacy version accepted")
			}
			if b == "ipip" && e != "native" {
				if got := v.Link.EffectiveUDPPort(v.Instance); got != 53812 {
					t.Fatal("native derived port", got)
				}
				v.Link.UDPPort = 50001
				if v.Link.PlainEnsureSchema() != 7 || v.Link.EffectiveUDPPort(v.Instance) != 50001 {
					t.Fatal("configured native IPIP port lost")
				}
			} else if v.Link.PlainEnsureSchema() != 2 {
				t.Fatal("wrong MTU schema")
			}
			v.Link.Native.MTU.Bytes = 0
			if v.Validate() == nil {
				t.Fatal("invalid native MTU accepted")
			}
		})
	}
}
