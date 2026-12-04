package protocol

import "testing"

func TestRepairOperationContract(t *testing.T) {
	v := Resource{Engine: "backhaul", Instance: "existing", Backhaul: &Backhaul{Role: BackhaulClient, Transport: BackhaulTCP, Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	c := Command{Version: Version, ID: "repair", Node: "node", Epoch: "epoch", Actor: "owner", Action: "repair", Resource: v, RepairRevision: Digest([]byte("owned-revision"))}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	r := NewReceipt(c, "verified", "native readback")
	if r.ValidateFor(c, "remote") == nil {
		t.Fatal("repair without exact present readback accepted")
	}
	r.Observed = "present"
	if err := r.ValidateFor(c, "remote"); err != nil {
		t.Fatal(err)
	}
	changed := c
	changed.RepairRevision = Digest([]byte("changed"))
	if changed.Fingerprint() == c.Fingerprint() || r.ValidateFor(changed, "remote") == nil {
		t.Fatal("repair revision excluded from receipt identity")
	}
	bad := c
	bad.RepairRevision = ""
	if bad.Validate() == nil {
		t.Fatal("repair without revision accepted")
	}
	bad = c
	bad.Action = "ensure"
	if bad.Validate() == nil {
		t.Fatal("repair revision silently ignored on ensure")
	}
	bad.RepairRevision = ""
	if err := bad.Validate(); err != nil {
		t.Fatal("ordinary ensure narrowed", err)
	}
}
