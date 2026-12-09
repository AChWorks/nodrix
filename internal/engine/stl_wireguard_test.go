package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func wireGuardIntentFixture(t *testing.T) (stlSavedIntent, protocol.Resource, stlResult, kernelLink) {
	t.Helper()
	key := func(v byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{v}, 32)) }
	raw := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"committed","retained_identity":true,"known_dependent_links":[],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],"link":{"id":"` + providerFixtureID + `","backend":"wireguard","encapsulation":"udp","local_address":"10.1.0.1/30","peer_address":"10.1.0.2/30","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2","desired_lifecycle":"active","provider_identity":{"incarnation":"` + providerIncarnation + `","revision":"` + providerRevision + `"},"wireguard":{"local_public_key":"` + key(1) + `","peer_public_key":"` + key(2) + `","listen_port":51820,"peer_port":51821,"local_keepalive":0,"peer_keepalive":20,"local_routed_prefixes":["10.2.0.1/32"],"peer_routed_prefixes":["10.2.0.2/32"],"expected_allowed_ips":["10.1.0.2/32","10.2.0.2/32"]}}}`
	i, err := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wireGuardResource(i)
	if err != nil {
		t.Fatal(err)
	}
	status := stlResult{Schema: 1, MachineDecoded: true, Verified: true, Link: i.Link.stlLink, SavedConsistency: "canonical_link_lease",
		LocalActivation: &stlLocalActivation{State: "up", IfIndex: 7}, WireGuard: stlWireGuardStatus{Interface: "wgfixture", IfIndex: 7}}
	k := kernelLink{Name: "wgfixture", Alias: "stl:" + providerFixtureID, Index: json.RawMessage("7"), Flags: json.RawMessage(`["UP"]`),
		Stats64: json.RawMessage(`{"rx":{"bytes":10},"tx":{"bytes":20}}`)}
	k.Info.Kind = "wireguard"
	return i, v, status, k
}

func TestWireGuardProviderOwnershipAndRouteFit(t *testing.T) {
	i, v, s, k := wireGuardIntentFixture(t)
	o := stlProviderObservation(v, i, s, &k, protocol.Digest([]byte("artifact")))
	if !o.Exact || !o.Owned || o.PassiveLink == nil || o.PassiveLink.IfIndex != 7 || *o.PassiveLink.Ingress.Bytes != 10 || *o.PassiveLink.Egress.Bytes != 20 {
		t.Fatal(o)
	}
	// Route fit consumes the provider's declared policy rather than
	// reconstructing a second AllowedIPs implementation.
	prefixes := i.Link.WireGuard.ExpectedAllowedIPs
	if !wireGuardAllowsDestination(prefixes, "10.1.0.2") || !wireGuardAllowsDestination(prefixes, "10.2.0.2") || wireGuardAllowsDestination(prefixes, "10.2.0.3") {
		t.Fatal("wrong route fit")
	}
	if _, err := marshalPlainSTLEnsure(v); err == nil {
		t.Fatal("protected link encoded as plain ensure")
	}
	clone := *v.Link
	w := *clone.WireGuard
	clone.WireGuard = &w
	other := v
	other.Link = &clone
	w.ProviderIncarnation = "i1:22222222222222222222222222222222"
	if sameWireGuardResource(v, other) {
		t.Fatal("different lifetime accepted")
	}
	w.ProviderIncarnation = ""
	if !sameWireGuardResource(other, v) {
		t.Fatal("unknown historical lifetime fabricated")
	}
	// A native future expansion is not an adapter-generated restriction.
	i.Link.WireGuard.ExpectedAllowedIPs = []string{"10.0.0.0/8"}
	if _, err := wireGuardResource(i); err != nil || !wireGuardAllowsDestination(i.Link.WireGuard.ExpectedAllowedIPs, "10.9.0.1") {
		t.Fatal("provider policy replaced by local derivation", err)
	}
}

func TestWireGuardCreatorAndPreview(t *testing.T) {
	cap, err := decodeSTLProviderCapabilities([]byte(providerCapabilitiesFixture))
	if err != nil {
		t.Fatal(err)
	}
	c := WireGuardCreate{LinkID: providerFixtureID, UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.1.0.1/30", Peer: "10.1.0.2/30", ListenPort: 51820, PeerPort: 51821}
	r, err := c.request(cap)
	if err != nil || r.Schema != 1 || r.Routing != nil {
		t.Fatal("default v3 pairing changed", r, err)
	}
	c.LocalRoutedPrefixes, c.PeerRoutedPrefixes = []string{"10.2.0.1/32"}, []string{"10.2.0.2/32"}
	r, err = c.request(cap)
	if err != nil || r.Schema != 3 || r.Routing == nil || !slices.Equal(r.Routing.Peer, c.PeerRoutedPrefixes) {
		t.Fatal("wrong routed creator", r, err)
	}
	unsupported := cap
	unsupported.Modes = slices.Clone(cap.Modes)
	unsupported.Modes[1].PairingSchemas = []int{3}
	if _, err = c.request(unsupported); err == nil {
		t.Fatal("unadvertised routed pairing selected")
	}
	_, v, _, _ := wireGuardIntentFixture(t)
	raw, err := json.Marshal(map[string]any{"schema_version": 1, "pairing_schema_version": 5, "mode": "quick", "link_id": v.Instance, "backend": "wireguard", "encapsulation": "udp",
		"local_underlay": v.Link.UnderlayLocal, "peer_underlay": v.Link.UnderlayPeer, "local_address": v.Link.Local, "peer_address": v.Link.Peer,
		"has_credential": true, "sensitive": true, "credential_kind": "wireguard_private_key", "import_confirmation": protocol.Digest([]byte("fixture")),
		"wireguard": v.Link.WireGuard, "wireguard_routing": r.Routing, "private_key": "DO_NOT_RETAIN"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := decodeWireGuardPreview(raw)
	if err != nil || p.Resource.Link.WireGuard.ProviderIncarnation != "" || !slices.Equal(p.Resource.Link.WireGuard.PeerRoutedPrefixes, c.PeerRoutedPrefixes) {
		t.Fatal(p, err)
	}
	sender := invertWireGuardPreview(p.Resource)
	if sender.Link.Local != p.Resource.Link.Peer || sender.Link.WireGuard.LocalPublicKey != p.Resource.Link.WireGuard.PeerPublicKey ||
		sender.Link.WireGuard.ListenPort != p.Resource.Link.WireGuard.PeerPort || !reflect.DeepEqual(sender.Link.WireGuard.LocalRoutedPrefixes, p.Resource.Link.WireGuard.PeerRoutedPrefixes) {
		t.Fatal("incorrect endpoint attribution")
	}
	projected, _ := json.Marshal(p)
	if strings.Contains(string(projected), "DO_NOT_RETAIN") {
		t.Fatal("secret-bearing unknown fields retained")
	}
	for _, bad := range []string{strings.Replace(string(raw), `"pairing_schema_version":5`, `"pairing_schema_version":3`, 1), strings.Replace(string(raw), `"sensitive":true`, `"sensitive":false`, 1)} {
		if _, err = decodeWireGuardPreview([]byte(bad)); err == nil {
			t.Fatal("inconsistent protected preview accepted")
		}
	}
}
func TestWireGuardHandoffPrivateFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "private")
	if err := os.WriteFile(path, []byte("fixture opaque bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openSTLHandoff(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	link := filepath.Join(dir, "symlink")
	if err = os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if f, err = openSTLHandoff(link); err == nil {
		f.Close()
		t.Fatal("symlink accepted")
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if f, err = openSTLHandoff(path); err == nil {
		f.Close()
		t.Fatal("unprotected file accepted")
	}
}
