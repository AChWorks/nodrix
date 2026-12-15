package protocol

import "testing"

func TestInstanceLifecycleCodec(t *testing.T) {
	v := Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	c := Command{Version: CommandInstanceLifecycleVersion, ID: "inspect", Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Resource: v, Action: "inspect", InstanceLifecycle: &InstanceLifecycleSelection{}}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	if c.ResourceFeatureSupported([]string{ResourceFeatureEngineMigration}) || !c.ResourceFeatureSupported(ResourceFeatures()) {
		t.Fatal("wire capability")
	}
	r := NewReceipt(c, "verified", "fixture")
	r.Observed = "present"
	r.DesiredLifecycle = InstanceActive
	r.NativeLifecycle = InstanceActive
	r.LifecycleRevision = Digest([]byte("ownership"))
	r.NativeInstanceIdentity = Digest([]byte("identity"))
	r.NativeInstanceRevision = Digest([]byte("native"))
	stop, e := InstanceActionFromInspection(c, r, "stop", "stop")
	if e != nil {
		t.Fatal(e)
	}
	if stop.Version != CommandInstanceLifecycleVersion || stop.InstanceLifecycle.NativeRevision != r.NativeInstanceRevision || stop.InstanceLifecycle.Revision != r.LifecycleRevision {
		t.Fatal(stop)
	}
	bad := stop
	bad.Version = Version
	if bad.Validate() == nil {
		t.Fatal("downgraded codec accepted")
	}
	bad = stop
	bad.InstanceLifecycle = nil
	if bad.Validate() == nil {
		t.Fatal("missing lifecycle guard")
	}
	effect := NewReceipt(stop, "verified", "fixture")
	effect.Observed = "present"
	effect.DesiredLifecycle = InstanceStopped
	effect.NativeLifecycle = InstanceStopped
	effect.LifecycleRevision = stop.InstanceLifecycle.Revision
	effect.NativeInstanceIdentity = stop.InstanceLifecycle.NativeIdentity
	effect.NativeInstanceRevision = Digest([]byte("new"))
	if e := effect.ValidateFor(stop, "remote"); e != nil {
		t.Fatal(e)
	}
	effect.NativeInstanceIdentity = Digest([]byte("replacement"))
	if effect.ValidateFor(stop, "remote") == nil {
		t.Fatal("replacement receipt accepted")
	}
}

func TestSelectedInstanceRemovalCodec(t *testing.T) {
	v := Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	i := Command{Version: CommandInstanceLifecycleVersion, ID: "inspect", Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Resource: v, Action: "inspect", InstanceLifecycle: &InstanceLifecycleSelection{}}
	for _, state := range []string{InstanceActive, InstanceStopped, InstanceDrifted} {
		r := NewReceipt(i, "verified", "fixture")
		r.Observed = "present"
		r.DesiredLifecycle = InstanceActive
		r.NativeLifecycle = state
		r.LifecycleRevision = Digest([]byte("ownership"))
		r.NativeInstanceIdentity = Digest([]byte("native"))
		r.NativeInstanceRevision = Digest([]byte("revision"))
		c, e := InstanceActionFromInspection(i, r, "remove", "remove")
		if e != nil {
			t.Fatal(state, e)
		}
		if c.InstanceLifecycle == nil || c.InstanceLifecycle.Revision != r.LifecycleRevision || c.InstanceLifecycle.NativeIdentity != r.NativeInstanceIdentity || c.InstanceLifecycle.NativeRevision != r.NativeInstanceRevision {
			t.Fatal("missing removal selection")
		}
		effect := NewReceipt(c, "verified", "fixture")
		effect.Observed = "absent"
		if e = effect.ValidateFor(c, "remote"); e != nil {
			t.Fatal(e)
		}
		effect.Observed = "present"
		if effect.ValidateFor(c, "remote") == nil {
			t.Fatal("present resource accepted as removed")
		}
		effect.Observed = ""
		if effect.ValidateFor(c, "local") == nil {
			t.Fatal("selected local removal accepted without absence")
		}
		bad := c
		bad.InstanceLifecycle = &InstanceLifecycleSelection{Revision: r.LifecycleRevision}
		if bad.Validate() == nil {
			t.Fatal("missing native selection accepted")
		}
		r.DesiredLifecycle = InstanceDetached
		if _, e = InstanceActionFromInspection(i, r, "detached", "remove"); e == nil {
			t.Fatal("detached resource qualified for removal")
		}
	}
}
