package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func ipsecIntentFixture(t *testing.T, encap string) (stlSavedIntent, protocol.Resource, stlResult, kernelLink) {
	t.Helper()
	raw := fmt.Sprintf(`{"schema_version":1,"link_id":%q,"saved_state":"committed","retained_identity":true,"known_dependent_links":[],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],"link":{"id":%q,"backend":"ipsec","encapsulation":%q,"local_address":"10.1.0.0/31","peer_address":"10.1.0.1/31","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2","desired_lifecycle":"active","provider_identity":{"incarnation":%q,"revision":%q},"mtu":{"mode":"manual","bytes":1360}}}`, providerFixtureID, providerFixtureID, encap, providerIncarnation, providerRevision)
	i, err := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ipsecResource(i)
	if err != nil {
		t.Fatal(err)
	}
	name := "provider-selected"
	sa := false
	s := stlResult{Schema: 1, MachineDecoded: true, Verified: true, Link: i.Link.stlLink, SavedConsistency: "canonical_link_lease", LocalActivation: &stlLocalActivation{State: "up", IfIndex: 7}, IPsec: &stlIPsecStatus{Interface: name, IfIndex: 7, SA: &sa}}
	var k kernelLink
	if err = json.Unmarshal([]byte(fmt.Sprintf(`{"ifname":%q,"ifalias":%q,"ifindex":7,"flags":["UP"],"mtu":1360,"stats64":{"rx":{"bytes":10},"tx":{"bytes":20}}}`, name, "stl:"+v.Instance)), &k); err != nil {
		t.Fatal(err)
	}
	return i, v, s, k
}

func TestIPsecProviderLocalConfiguration(t *testing.T) {
	for _, encap := range []string{"esp", "nat-t"} {
		t.Run(encap, func(t *testing.T) {
			i, v, s, k := ipsecIntentFixture(t, encap)
			if o := stlProviderObservation(v, i, s, &k, "digest"); !o.Exact || !o.Owned || o.PassiveLink == nil {
				t.Fatal("local config without SA lost", o)
			}
			if s.IPsec.SA == nil || *s.IPsec.SA {
				t.Fatal("SA fixture not separate")
			}
			if _, err := marshalPlainSTLEnsure(v); err == nil {
				t.Fatal("protected link encoded as ordinary ensure")
			}
			i.PendingOperations = []string{"ipsec_pending"}
			if o := stlProviderObservation(v, i, s, &k, "digest"); o.Exact {
				t.Fatal("pending effect qualified")
			}
		})
	}
}

func TestIPsecCreatorAndPreview(t *testing.T) {
	cap, err := decodeSTLProviderCapabilities([]byte(providerCapabilitiesFixture))
	if err != nil {
		t.Fatal(err)
	}
	for _, encap := range []string{"esp", "nat-t"} {
		i, v, _, _ := ipsecIntentFixture(t, encap)
		_ = i
		m := STLProviderMode{Backend: "ipsec", Encapsulation: encap, Implementation: "supported", CreateCommand: "create-ipsec", PairingFormat: "quick_link", PairingSchemas: []int{2}, CreateSchemas: []int{1, 2}, UnderlayFamilies: []string{"ipv4"}, LinkAddressFamilies: []string{"ipv4"}}
		cap.Modes = append(cap.Modes, m)
		c := IPsecCreate{IPsecEndpoint: ipsecEndpoint(v)}
		r, err := c.request(cap)
		if err != nil || r.Schema != 1 {
			t.Fatal(r, err)
		}
		c.MTU = v.Link.Native.MTU
		r, err = c.request(cap)
		if err != nil || r.Schema != 2 {
			t.Fatal(r, err)
		}
		e := c.IPsecEndpoint.inverse()
		obj := map[string]any{"schema_version": 1, "pairing_schema_version": 2, "mode": "quick", "link_id": e.LinkID, "backend": "ipsec", "encapsulation": encap, "local_underlay": e.UnderlayLocal, "peer_underlay": e.UnderlayPeer, "local_address": e.Local, "peer_address": e.Peer, "has_credential": true, "sensitive": true, "credential_kind": "ipsec_psk", "import_confirmation": protocol.Digest([]byte("test fixture")), "psk": "DO_NOT_RETAIN"}
		raw, _ := json.Marshal(obj)
		p, err := decodeIPsecPreview(raw)
		if err != nil || p.Endpoint != e || p.Endpoint.inverse() != c.IPsecEndpoint || p.Confirmation == "" {
			t.Fatal(p, err)
		}
		b, _ := json.Marshal(p)
		if strings.Contains(string(b), "DO_NOT_RETAIN") {
			t.Fatal("secret retained")
		}
		delete(obj, "import_confirmation")
		raw, _ = json.Marshal(obj)
		p, err = decodeIPsecPreview(raw)
		if err != nil || p.Confirmation != "" {
			t.Fatal("legacy preview", p, err)
		}
		obj["sensitive"] = false
		raw, _ = json.Marshal(obj)
		if _, err = decodeIPsecPreview(raw); err == nil {
			t.Fatal("contradictory credential metadata")
		}
	}
}

// Opt-in: actual published binary and locally generated private canonical
// Quick Link fixtures, never a production credential or printed payload.
func TestReleasedSTLIPsecPreview(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_IPSEC_PREVIEW_DIR")
	if dir == "" {
		t.Skip("select exact released artifact and disposable private fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	caps, err := s.providerCapabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"esp", "nat-t"} {
		path := filepath.Join(dir, mode)
		p, err := s.PreviewIPsec(ctx, path)
		if err != nil || p.Endpoint.Encapsulation != mode || p.Endpoint.UnderlayLocal != "192.0.2.2" || p.Endpoint.Local != "10.1.0.1/31" || !protocol.ValidDigest(p.Confirmation) {
			t.Fatal("actual released preview not verified", mode, err)
		}
		req, err := (IPsecCreate{IPsecEndpoint: p.Endpoint.inverse(), MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1360}}).request(caps)
		if err != nil || req.Schema != 2 {
			t.Fatal("native creator schema unavailable", mode, err)
		}
		wrong := p
		wrong.Confirmation = protocol.Digest([]byte("different selected bytes"))
		if _, err = s.ImportIPsec(ctx, path, wrong); err == nil || !strings.Contains(err.Error(), "differs from reviewed selection") {
			t.Fatal("changed preview was not rejected before mutation", mode, err)
		}
		legacy, err := s.PreviewIPsec(ctx, filepath.Join(dir, mode+"-legacy"))
		if err != nil || legacy.Confirmation != "" {
			t.Fatal("legacy preview contract", mode, err)
		}
		if _, err = s.ImportIPsec(ctx, filepath.Join(dir, mode+"-legacy"), legacy); err == nil {
			t.Fatal("non-importable legacy offer accepted")
		}
		t.Log("STL_RELEASED_IPSEC_PREVIEW_PASS", mode)
	}
}

func TestIPsecInitiationReceipt(t *testing.T) {
	raw := fmt.Sprintf(`{"schema_version":1,"operation":"link_connect-ipsec","link_id":%q,"initiation":"accepted","psk":"DO_NOT_RETAIN"}`, providerFixtureID)
	r, err := decodeIPsecInitiation([]byte(raw), providerFixtureID)
	if err != nil || r.Initiation != "accepted" || r.ID != providerFixtureID {
		t.Fatal(r, err)
	}
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "DO_NOT_RETAIN") || strings.Contains(string(b), "security_association_present") {
		t.Fatal("native acceptance misrepresented", string(b), err)
	}
	for _, bad := range []string{
		strings.Replace(raw, providerFixtureID, providerSiblingID, 1),
		strings.Replace(raw, "accepted", "unknown", 1),
		strings.Replace(raw, "link_connect-ipsec", "link_status", 1),
		strings.Replace(raw, `"schema_version":1`, `"schema_version":2`, 1),
	} {
		if _, err := decodeIPsecInitiation([]byte(bad), providerFixtureID); err == nil {
			t.Fatal("invalid acceptance admitted", bad)
		}
	}
}

func TestIPsecObservationSeparatesOptionalSA(t *testing.T) {
	i, v, s, _ := ipsecIntentFixture(t, "esp")
	absent, present := false, true
	for _, want := range []*bool{nil, &absent, &present} {
		s.IPsec.SA = want
		o, err := ipsecObservation(v, i, s)
		if err != nil || !o.LocalConfigured || o.SecurityAssociationPresent != want {
			t.Fatal(o, err)
		}
	}
	s.IPsec = nil
	if o, err := ipsecObservation(v, i, s); err != nil || !o.LocalConfigured || o.SecurityAssociationPresent != nil {
		t.Fatal("missing optional status changed local configuration", o, err)
	}
	s.Verified = false
	if _, err := ipsecObservation(v, i, s); err == nil {
		t.Fatal("failed provider verification accepted")
	}
}
