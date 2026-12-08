package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func carrierIntentFixture(t *testing.T, mode, role string) stlSavedIntent {
	t.Helper()
	encap, local, peer := "udp", "10.90.0.1/30", "10.90.0.2/30"
	opts := map[string]any{}
	fwd := 0
	if role == "dial" {
		fwd = 51900
	}
	switch mode {
	case protocol.STLModeWSS:
		opts["wss"] = map[string]any{"role": role, "tcp_port": 443, "forward_udp_port": fwd, "tls_server_name": "example.test", "public_tls": false}
	case protocol.STLModeQUIC:
		opts["quic"] = map[string]any{"role": role, "udp_port": 443, "forward_udp_port": fwd, "tls_server_name": "example.test", "obfuscation": "salamander", "public_http3": false}
	case protocol.STLModeMASQUE:
		encap, local, peer = "tls", "10.90.0.1/32", "10.90.0.2/32"
		opts["masque"] = map[string]any{"role": role, "tcp_port": 0, "udp_port": 443, "transport": "h3", "tls_server_name": "example.test", "public_tls": false, "server_trust": "system", "material_mtu": 1400, "planned_runtime_mtu": 1360}
	}
	if mode != protocol.STLModeMASQUE {
		opts["wireguard"] = map[string]any{"local_public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", "listen_port": 51820, "peer_port": 51821, "local_keepalive": 0, "peer_keepalive": 25, "local_routed_prefixes": []string{}, "peer_routed_prefixes": []string{}, "expected_allowed_ips": []string{"10.90.0.2/32"}}
	}
	link := map[string]any{"id": providerFixtureID, "backend": mode, "encapsulation": encap, "local_address": local, "peer_address": peer, "local_underlay": "192.0.2.1", "peer_underlay": "192.0.2.2", "desired_lifecycle": "active", "throughput_interface": "stl-carrier", "provider_identity": map[string]string{"incarnation": providerIncarnation, "revision": providerRevision}, "mtu": map[string]any{"mode": "manual", "bytes": 1360}, "tx_queue": map[string]any{"managed": true, "packets": 0}}
	for k, v := range opts {
		link[k] = v
	}
	raw, _ := json.Marshal(map[string]any{"schema_version": 1, "link_id": providerFixtureID, "saved_state": "committed", "retained_identity": true, "known_dependent_links": []string{}, "pending_operations": []string{}, "removal_receipts": []string{}, "recovery_receipts": []string{}, "link": link})
	i, err := decodeSTLSavedIntent(raw, providerFixtureID)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func TestManagedCarrierProjectionClaimsAndWitness(t *testing.T) {
	for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE} {
		for _, role := range []string{"dial", "listen"} {
			t.Run(mode+"/"+role, func(t *testing.T) {
				i := carrierIntentFixture(t, mode, role)
				v, err := carrierResource(i)
				if err != nil || !exactCarrierIntent(v, i) {
					t.Fatal("native projection", err)
				}
				want := []string{"udp:[::]:51820"}
				if mode == protocol.STLModeMASQUE {
					want = nil
					if role == "listen" {
						want = []string{"udp:192.0.2.1:443"}
					}
				} else if role == "dial" {
					want = append(want, "udp:127.0.0.1:51900")
				} else if mode == protocol.STLModeWSS {
					want = append(want, "tcp:192.0.2.1:443")
				} else {
					want = append(want, "udp:192.0.2.1:443")
				}
				if got := (STL{}).Claims(v); !reflect.DeepEqual(got, want) {
					t.Fatal("claims", got, want)
				}
				status := stlResult{MachineDecoded: true, Schema: 1, Verified: true, Link: i.Link.stlLink, LocalActivation: &stlLocalActivation{State: "up", IfIndex: 11}, SavedConsistency: "canonical_link_lease"}
				if mode == protocol.STLModeQUIC {
					status.SavedConsistency = "same_saved_record_at_boundaries"
				}
				if !stlProviderActive(v, i, status) {
					t.Fatal("native active not recognized")
				}
				if !carrierAllowsDestination(i, "10.90.0.2") || carrierAllowsDestination(i, "10.90.0.3") {
					t.Fatal("peer policy lost")
				}
				bad := status
				bad.Link.ProviderIdentity.Revision = "r1:33333333333333333333333333333333"
				if stlProviderActive(v, i, bad) {
					t.Fatal("stale revision accepted")
				}
				bad = status
				bad.Link.ThroughputInterface = "foreign"
				if stlProviderActive(v, i, bad) {
					t.Fatal("foreign attachment accepted")
				}
				bad = status
				bad.SavedConsistency = "same_saved_record_at_boundaries"
				if mode != protocol.STLModeQUIC && stlProviderActive(v, i, bad) {
					t.Fatal("wrong consistency accepted")
				}
				bad = status
				bad.LocalActivation = &stlLocalActivation{State: "unknown"}
				if stlProviderActive(v, i, bad) {
					t.Fatal("unknown activation promoted")
				}
				i.PendingOperations = []string{"replace"}
				if exactCarrierIntent(v, i) {
					t.Fatal("pending native operation accepted")
				}
				i.PendingOperations = nil
				i.Link.ProviderIdentity.Incarnation = "i1:33333333333333333333333333333333"
				if exactCarrierIntent(v, i) {
					t.Fatal("replaced provider lifetime accepted")
				}
			})
		}
	}
}

func TestManagedMASQUERouteRemovalPreflight(t *testing.T) {
	i := carrierIntentFixture(t, protocol.STLModeMASQUE, "listen")
	v, err := carrierResource(i)
	if err != nil {
		t.Fatal(err)
	}
	raw := `[{"type":"1","dst":"10.90.0.2","dev":"stl-carrier","protocol":"3","scope":"253","prefsrc":"10.90.0.1","table":"254","flags":[]}]`
	if err = preflightSTLRoutes([]byte(raw), v, "stl-carrier"); err != nil {
		t.Fatal(err)
	}
	// Real ip -j -d -N -4 route show table all dev <interface>
	// omits dev because the dump itself is scoped to that device.
	filtered := strings.Replace(raw, `"dev":"stl-carrier",`, "", 1)
	if err = preflightSTLRoutes([]byte(filtered), v, "stl-carrier"); err != nil {
		t.Fatal("native device-filtered MASQUE route rejected", err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"dev":"stl-carrier"`, `"dev":"foreign"`, 1),
		strings.Replace(raw, `"dev":"stl-carrier"`, `"dev":null`, 1),
		strings.Replace(raw, `"dev":"stl-carrier"`, `"dev":""`, 1),
		strings.Replace(filtered, `"254"`, `"100"`, 1),
		strings.Replace(filtered, `"10.90.0.2"`, `"10.90.0.3"`, 1),
		strings.Replace(raw, `"254"`, `"100"`, 1), strings.Replace(raw, `"3"`, `"4"`, 1),
		strings.Replace(raw, `"10.90.0.2"`, `"10.90.0.3"`, 1),
		strings.Replace(raw, `"10.90.0.1"`, `"10.90.0.3"`, 1),
		strings.Replace(raw, `"flags":[]`, `"metric":1,"flags":[]`, 1),
		strings.Replace(raw, `"flags":[]`, `"gateway":"192.0.2.2","flags":[]`, 1),
	} {
		if preflightSTLRoutes([]byte(bad), v, "stl-carrier") == nil {
			t.Fatal("foreign route allowed", bad)
		}
	}
	if preflightRoutes([]byte(raw)) == nil || preflightRoutes([]byte(filtered)) == nil || preflightSTLRoutes([]byte(filtered), v, "foreign") == nil {
		t.Fatal("MASQUE exception applied without selected intent")
	}
}
func TestCarrierRenamedOrphanSelection(t *testing.T) {
	for _, alias := range []string{"stl:" + providerFixtureID + ":tx:fixture", "stl:quic:" + providerFixtureID + ":tx:fixture", "stl:masque:" + providerFixtureID} {
		k, err := selectedResourceKernel([]kernelLink{{Name: "renamed", Alias: alias}}, providerFixtureID, "expected")
		if err != nil || k == nil {
			t.Fatal("orphan missed", alias, err)
		}
		if _, err = selectedResourceKernel([]kernelLink{{Name: "renamed", Alias: alias}, {Name: "expected"}}, providerFixtureID, "expected"); err == nil {
			t.Fatal("ambiguous attachment")
		}
	}
}
