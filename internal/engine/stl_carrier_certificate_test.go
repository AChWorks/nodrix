package engine

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestReviewedCarrierCertificateSelection(t *testing.T) {
	root := filepath.Join(t.TempDir(), "certificates")
	cert, key, err := certificates.SelfSigned([]string{"fixture.example"}, 24*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	m, err := certificates.Publish(context.Background(), root, cert, key, []string{"fixture.example"})
	if err != nil {
		t.Fatal(err)
	}
	p := reviewedCarrierFixture("masque")
	c := p.Carrier
	c.MASQUE.ServerTrust = "system"
	if c.Validate() == nil {
		t.Fatal("system trust without selected local certificate accepted")
	}
	c.ListenerCertificateGeneration = m.Generation
	s := STL{Certificates: root}
	caps := carrierCapabilitiesFixture("masque")
	r, err := reviewedCarrierRequest(*c, caps)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), m.Generation) || strings.Contains(string(raw), root) {
		t.Fatal("local material references entered provider request")
	}
	for _, role := range []string{"dial", "listen"} {
		c.MASQUE.Role = role
		for _, recipient := range []bool{false, true} {
			want := (role == "listen") != recipient
			local, err := s.reviewedCarrierLocalOptions(*c, recipient)
			if err != nil {
				t.Fatal(role, recipient, err)
			}
			if want {
				if local.CertificateFile != m.CertificatePath || local.PrivateKeyFile != m.KeyPath {
					t.Fatal("incorrect listener material selection")
				}
				if _, err = (STL{}).reviewedCarrierLocalOptions(*c, recipient); err == nil {
					t.Fatal("missing local store accepted")
				}
			} else if local != (STLCarrierLocalOptions{}) {
				t.Fatal("dialer received local certificate path")
			}
		}
	}
	cmd := protocol.Command{Version: protocol.CommandSTLQuickPairingVersion, ID: "create", Node: p.Handoff.Sender, Epoch: "epoch", Actor: "owner", Action: "ensure", QuickPairing: &protocol.STLQuickPairingOperation{Selection: p}}
	cmd.Resource, _ = p.Reservation(cmd.Node)
	if err := cmd.Validate(); err != nil || !cmd.ResourceFeatureSupported(protocol.ResourceFeatures()) {
		t.Fatal("reviewed command", err)
	}
	old := slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == protocol.ResourceFeatureSTLCarrierCertificate })
	if cmd.ResourceFeatureSupported(old) {
		t.Fatal("older Agent can discard listener certificate generation")
	}
	c.ListenerCertificateGeneration = "cert-" + strings.Repeat("b", 64)
	c.MASQUE.Role = "listen"
	if _, err = s.reviewedCarrierLocalOptions(*c, false); err == nil {
		t.Fatal("substituted missing generation")
	}
	c.ListenerCertificateGeneration = "../unrelated"
	if c.Validate() == nil {
		t.Fatal("path input accepted")
	}
	c.ListenerCertificateGeneration = m.Generation
	c.MASQUE.ServerTrust = ""
	if c.Validate() == nil {
		t.Fatal("unrelated local certificate selection accepted")
	}
}
