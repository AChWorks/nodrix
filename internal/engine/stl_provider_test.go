package engine

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const providerFixtureID = "lnk_11111111111111111111111111111111"
const providerSiblingID = "lnk_22222222222222222222222222222222"
const providerIncarnation = "i1:11111111111111111111111111111111"
const providerRevision = "r1:22222222222222222222222222222222"

const providerCapabilitiesFixture = `{
"schema_version":1,"intent_schema_version":1,"response_schema_version":1,
"conditional_operations":["ensure","remove","repair"],
"expected_absent_operations":["ensure","create-wireguard"],"expected_dependent_operations":["pause"],
"replacement_expected_phase":true,"modes":[
{"backend":"gre","encapsulation":"native","implementation":"supported","ensure_schema_versions":[1,2]},
{"backend":"wireguard","encapsulation":"udp","implementation":"supported","underlay_families":["ipv4"],"link_address_families":["ipv4"],"create_command":"create-wireguard","create_schema_versions":[1,2,3],"pairing_format":"quick_link","pairing_schema_versions":[3,5],"routed_peer_prefixes":true},
{"backend":"wireguard-wss","encapsulation":"udp","implementation":"supported","create_schema_versions":[1],"pairing_schema_versions":[1]}]}`

func TestSTLProviderCapabilitySelection(t *testing.T) {
	c, err := decodeSTLProviderCapabilities([]byte(providerCapabilitiesFixture))
	if err != nil || !c.routedWireGuard() {
		t.Fatal(c, err)
	}
	if m, ok := c.mode("gre", "native"); !ok || !reflect.DeepEqual(m.EnsureSchemas, []int{1, 2}) {
		t.Fatal("legacy native mode unavailable")
	}
	for _, tc := range []struct{ old, new string }{
		{`"routed_peer_prefixes":true`, `"routed_peer_prefixes":false`},
		{`"create_schema_versions":[1,2,3]`, `"create_schema_versions":[1,2]`},
		{`"pairing_schema_versions":[3,5]`, `"pairing_schema_versions":[3]`},
		{`"intent_schema_version":1`, `"intent_schema_version":2`},
		{`"backend":"wireguard"`, `"backend":"other-provider"`},
	} {
		other, err := decodeSTLProviderCapabilities([]byte(strings.Replace(providerCapabilitiesFixture, tc.old, tc.new, 1)))
		if err != nil || other.routedWireGuard() {
			t.Fatal("unsupported exact routed capability qualified", tc, err)
		}
	}
	for _, raw := range []string{"{}", strings.Replace(providerCapabilitiesFixture, `"backend":"wireguard-wss"`, `"backend":"wireguard"`, 1), strings.Replace(providerCapabilitiesFixture, `"schema_version":1`, `"schema_version":2`, 1)} {
		if _, err := decodeSTLProviderCapabilities([]byte(raw)); err == nil {
			t.Fatal("malformed or unknown provider inventory admitted")
		}
	}
}

func TestSTLProviderPublicProjection(t *testing.T) {
	raw := strings.Replace(providerCapabilitiesFixture, `"backend":"gre"`, `"backend":"gre","role_semantics":"symmetric","local_activation":true,"local_mtu_edit":false,"local_tx_queue_edit":true,"local_prerequisites":"not_checked","private_key":"DO_NOT_RETAIN"`, 1)
	raw = strings.Replace(raw, `"replacement_expected_phase":true`, `"replacement_expected_phase":true,"throughput_discovery_command":"stl link throughput-capabilities --json"`, 1)
	c, err := decodeSTLProviderCapabilities([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := c.mode("gre", "native")
	if !ok || m.RoleSemantics != "symmetric" || m.LocalPrerequisites != "not_checked" ||
		!providerAdvertises(m.LocalActivation) || m.LocalMTUEdit == nil || *m.LocalMTUEdit || !providerAdvertises(m.LocalTXQueueEdit) ||
		c.Modes[1].LocalMTUEdit != nil || c.ThroughputDiscoveryCommand == "" {
		t.Fatalf("native public metadata lost: %+v", m)
	}
	b, err := json.Marshal(c)
	if err != nil || strings.Contains(string(b), "DO_NOT_RETAIN") {
		t.Fatal("nonprojected data retained", err)
	}
	roundTrip, err := decodeSTLProviderCapabilities(b)
	if err != nil || !reflect.DeepEqual(c, roundTrip) {
		t.Fatal("provider projection round trip changed", err)
	}
	clone := c.Clone()
	clone.ConditionalOperations[0] = "other"
	clone.Modes[0].EnsureSchemas[0] = 42
	*clone.Modes[0].LocalMTUEdit = true
	*clone.ReplacementExpectedPhase = false
	if c.ConditionalOperations[0] != "ensure" || c.Modes[0].EnsureSchemas[0] != 1 || *c.Modes[0].LocalMTUEdit || !*c.ReplacementExpectedPhase {
		t.Fatal("provider snapshot aliases original")
	}
}

func TestSTLSavedIntentProjection(t *testing.T) {
	raw := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"committed","retained_identity":true,"known_dependent_links":["` + providerSiblingID + `"],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],"link":{"id":"` + providerFixtureID + `","backend":"wireguard","encapsulation":"udp","local_address":"10.0.0.1/30","peer_address":"10.0.0.2/30","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2","desired_lifecycle":"active","provider_identity":{"incarnation":"` + providerIncarnation + `","revision":"` + providerRevision + `"},"wireguard":{"local_public_key":"local-public","peer_public_key":"peer-public","listen_port":1234,"peer_port":1235,"local_routed_prefixes":["10.1.0.1/32"],"peer_routed_prefixes":["10.1.0.2/32"],"expected_allowed_ips":["10.0.0.2/32","10.1.0.2/32"],"private_key":"DO_NOT_RETAIN"},"unknown":"DO_NOT_RETAIN"}}`
	i, err := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
	if err != nil || i.Link == nil || i.Link.ProviderIdentity.Revision != providerRevision || i.Link.WireGuard == nil || i.Link.WireGuard.ListenPort != 1234 ||
		len(i.Link.WireGuard.ExpectedAllowedIPs) != 2 || len(i.KnownDependents) != 1 {
		t.Fatal("wrong projection", err)
	}
	b, err := json.Marshal(i)
	if err != nil || strings.Contains(string(b), "DO_NOT_RETAIN") {
		t.Fatal("nonprojected content retained", err)
	}
	legacy := strings.Replace(raw, `"incarnation":"`+providerIncarnation+`","revision":"`+providerRevision+`"`, "", 1)
	if i, err = decodeSTLSavedIntent([]byte(legacy), providerFixtureID); err != nil || i.Link.ProviderIdentity != (stlProviderIdentity{}) {
		t.Fatal("legacy unknown identity fabricated", err)
	}
	for _, invalid := range []string{
		strings.Replace(raw, providerFixtureID, providerSiblingID, 1),
		strings.Replace(raw, providerRevision, "bad", 1),
		strings.Replace(raw, `"saved_state":"committed"`, `"saved_state":"absent"`, 1),
		strings.Replace(raw, `"known_dependent_links":["`+providerSiblingID+`"]`, `"known_dependent_links":null`, 1),
	} {
		if _, err := decodeSTLSavedIntent([]byte(invalid), providerFixtureID); err == nil {
			t.Fatal("inconsistent selection accepted")
		}
	}
	absent := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"absent","retained_identity":true,"known_dependent_links":[],"pending_operations":[],"removal_receipts":["wireguard"],"recovery_receipts":[]}`
	i, err = decodeSTLSavedIntent([]byte(absent), providerFixtureID)
	if err != nil || i.Link != nil || !*i.RetainedIdentity || len(i.RemovalReceipts) != 1 {
		t.Fatal("retained absence lost", err)
	}
	pending := strings.Replace(strings.Replace(absent, `"saved_state":"absent"`, `"saved_state":"pending"`, 1), `"pending_operations":[]`, `"pending_operations":["sender"]`, 1)
	if i, err = decodeSTLSavedIntent([]byte(pending), providerFixtureID); err != nil || i.State != "pending" {
		t.Fatal("pending handoff lost", err)
	}
}

func TestSTLExplicitGuardArgumentsAndNoEffect(t *testing.T) {
	c, err := decodeSTLProviderCapabilities([]byte(providerCapabilitiesFixture))
	if err != nil {
		t.Fatal(err)
	}
	p := STLSavedPrecondition{LinkID: providerFixtureID, ExpectedIncarnation: providerIncarnation, ExpectedRevision: providerRevision}
	want := []string{"--expected-incarnation", providerIncarnation, "--expected-revision", providerRevision}
	for _, op := range []string{"ensure", "remove", "repair"} {
		if args, err := p.args(c, op, providerFixtureID); err != nil || !reflect.DeepEqual(args, want) {
			t.Fatal(args, err)
		}
	}
	for _, tc := range []struct {
		p      STLSavedPrecondition
		op, id string
	}{
		{p, "remove", providerSiblingID},
		{p, "pause", providerFixtureID},
		{STLSavedPrecondition{LinkID: providerFixtureID, ExpectedAbsent: true}, "remove", providerFixtureID},
		{STLSavedPrecondition{LinkID: providerFixtureID, ExpectedAbsent: true, ExpectedRevision: providerRevision}, "ensure", providerFixtureID},
		{STLSavedPrecondition{LinkID: providerFixtureID}, "ensure", providerFixtureID},
	} {
		if _, err := tc.p.args(c, tc.op, tc.id); err == nil {
			t.Fatal("invalid or unavailable selected guard admitted")
		}
	}
	if args, err := (STLSavedPrecondition{LinkID: providerFixtureID, ExpectedAbsent: true}).args(c, "ensure", providerFixtureID); err != nil || !reflect.DeepEqual(args, []string{"--expected-absent"}) {
		t.Fatal(args, err)
	}
	raw := `{"schema_version":1,"outcome":"unconfirmed","reconciliation_required":true,"error":{"code":"conflict","object_id":"` + providerFixtureID + `","reason_code":"saved_link_precondition_failed","evidence":{"stage":"preflight","host_mutation":"not_attempted","desired_state":"no_commit_attempted","rollback":"not_required"}}}`
	check := func(raw string) bool {
		var r stlResult
		r.MachineDecoded = json.Unmarshal([]byte(raw), &r) == nil
		return r.guardedNoEffect(providerFixtureID)
	}
	if !check(raw) {
		t.Fatal("canonical no-effect evidence rejected")
	}
	for _, invalid := range []string{
		strings.Replace(raw, providerFixtureID, providerSiblingID, 1),
		strings.Replace(raw, `"stage":"preflight"`, `"stage":"plan"`, 1),
		strings.Replace(raw, `"host_mutation":"not_attempted"`, `"host_mutation":"unknown"`, 1),
		strings.Replace(raw, `"rollback":"not_required"`, `"rollback":"attempted"`, 1),
		strings.Replace(raw, `"desired_state":"no_commit_attempted"`, `"desired_state":"committed"`, 1),
		strings.Replace(raw, `"rollback":"not_required"`, `"rollback":"not_required","credential_provision":"attempted"`, 1),
		strings.Replace(raw, `"error":{`, `"partial_result":{},"error":{`, 1),
		raw + "invalid",
	} {
		if check(invalid) {
			t.Fatal("uncertain outcome promoted to no-effect")
		}
	}
}

// Private, unprivileged release fixture only. This verifies the actual
// published executable's read-only public capability response with an
// independently selected checksum. The production root-owned engine
// executable admission is deliberately not relaxed for the fixture.
func TestReleasedSTLProviderCapabilities(t *testing.T) {
	path := os.Getenv("NODRIX_TEST_STL_PROVIDER_BINARY")
	if path == "" {
		t.Skip("select an exact verified published provider fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	observe := func(path, digest string) ([]byte, error) {
		t.Helper()
		if !filepath.IsAbs(path) {
			t.Fatal("absolute private fixture path required")
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		err = verifyArtifactDigest(ctx, f, digest)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		return exec.CommandContext(ctx, path, "link", "capabilities", "--json").Output()
	}
	raw, err := observe(path, os.Getenv("NODRIX_TEST_STL_PROVIDER_DIGEST"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := decodeSTLProviderCapabilities(raw)
	if err != nil || !c.routedWireGuard() {
		t.Fatal("actual published routed capability missing", err)
	}
	for _, mode := range [][2]string{{"gre", "native"}, {"gre", "fou"}, {"ipip", "native"}} {
		if _, ok := c.mode(mode[0], mode[1]); !ok {
			t.Fatal("existing native mode unavailable", mode)
		}
	}
	t.Log("STL_RELEASED_PROVIDER_CAPABILITIES_PASS actual published artifact, native routed WG create v3/pairing v5 and existing native modes")
	if old := os.Getenv("NODRIX_TEST_STL_LEGACY_PROVIDER_BINARY"); old != "" {
		raw, err = observe(old, os.Getenv("NODRIX_TEST_STL_LEGACY_PROVIDER_DIGEST"))
		if err == nil {
			if _, err = decodeSTLProviderCapabilities(raw); err == nil {
				t.Fatal("fixture is not a legacy pre-contract provider")
			}
		}
		t.Log("STL_LEGACY_PROVIDER_DISCOVERY_UNKNOWN_PASS no version-based operation restriction")
	}
}

func TestSTLRejectedCreatePlan(t *testing.T) {
	const raw = `{"schema_version":1,"error":{"code":"conflict","operation":"link_ensure","object_id":"` + providerFixtureID + `","reason_code":"rejected_before_host_apply","evidence":{"stage":"plan","host_mutation":"not_attempted","desired_state":"no_commit_attempted","rollback":"not_required"}},"outcome":"unconfirmed","reconciliation_required":true}`
	check := func(s string) bool {
		var r stlResult
		r.MachineDecoded = json.Unmarshal([]byte(s), &r) == nil
		return r.rejectedCreatePlan(providerFixtureID)
	}
	if !check(raw) {
		t.Fatal("guarded conflict before apply should permit correction")
	}
	for _, change := range [][2]string{
		{providerFixtureID, providerSiblingID}, {"link_ensure", "link_remove"}, {"plan", "apply"}, {"not_attempted", "unknown"}, {"no_commit_attempted", "committed"}, {"not_required", "attempted"},
		{`"stage":`, `"credential_provision":"attempted","stage":`},
		{`"error":`, `"partial_result":{},"error":`}, {`"error":`, `"changed":true,"error":`},
		{`"evidence":`, `"missing":`}, {"rejected_before_host_apply", "saved_link_precondition_failed"},
	} {
		if check(strings.Replace(raw, change[0], change[1], 1)) {
			t.Errorf("uncertain evidence accepted: %s", change[0])
		}
	}
}
