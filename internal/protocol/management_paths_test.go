package protocol

import "testing"

func TestManagementPathSelectionIdentity(t *testing.T) {
	p := ManagementPathSelection{Node: "node-a", Epoch: "epoch-a", ControllerURL: "https://controller.example.invalid:7443", Primary: "relay.example.invalid:17443"}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	q := p
	q.Alternates = []string{}
	if q.Fingerprint() != p.Fingerprint() || !q.SameAuthority(p) {
		t.Fatal("equivalent empty selections differ")
	}
	p.Alternates = []string{"[2001:db8::20]:7443", "relay-b.example.invalid:17443"}
	q.Alternates = []string{p.Alternates[1], p.Alternates[0]}
	if p.Validate() != nil || q.Validate() != nil || p.Fingerprint() == q.Fingerprint() || !p.SameAuthority(q) {
		t.Fatal("ordered routes or authority were not distinguished")
	}
	q = p
	q.ServerName = "another.example.invalid"
	if p.SameAuthority(q) || p.Fingerprint() == q.Fingerprint() {
		t.Fatal("different TLS authority accepted")
	}
	for _, invalid := range []string{"https://relay.example.invalid:443", "relay.example.invalid:0", "relay.example.invalid:65536", "2001:db8::20:443", ":443"} {
		q = p
		q.Primary = invalid
		if q.Validate() == nil {
			t.Fatalf("invalid locator accepted: %q", invalid)
		}
	}
}
