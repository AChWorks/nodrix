package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCarrierNativeStatusProjection(t *testing.T) {
	for _, tc := range []struct{ mode, fields, expected string }{
		{"wss", `"wss_state":{"schema_version":1,"link_id":"ID","wss_helper_active":false,"wireguard_handshake_observed":false,"rx_bytes":0,"secret":"DO_NOT_RETAIN"}`, `"wss_helper_active":false`},
		{"quic", `"quic_state":{"schema_version":1,"link_id":"ID","quic_helper_loaded":false,"quic_helper_active":false,"rx_bytes":0,"secret":"DO_NOT_RETAIN"}`, `"quic_helper_loaded":false`},
		{"masque", `"masque_state":{"unit_owned":true,"runtime_ready":false,"secret":"DO_NOT_RETAIN"},"masque_mtu":{"saved":{"mode":"auto"},"startup_bytes":1280,"effective_bytes":null}`, `"runtime_ready":false`},
		{"spoof", `"spoof_state":{"helper_executable_generation":"stale","runtime_ready":true,"runtime":{"schema_version":1,"link_id":"ID","state":"active","authenticated":true,"bilateral_confirmed":false,"private_l3_status":"UNVERIFIED","sent_private_packets":0,"selected_rtt_ms":3.5,"selected_loss_percent":0,"tunnel_mtu":1300,"mtu_status":"observed","verified_mtu":1280,"recovery_stage":"recovering","private_icmp_last_check_at":"2026-12-08T00:00:00Z","updated_at":"2026-12-08T00:00:01Z","last_authenticated_at":"0001-01-01T00:00:00Z","selected_source":"DO_NOT_RETAIN","last_error":"DO_NOT_RETAIN","secret":"DO_NOT_RETAIN"}}`, `"bilateral_confirmed":false`},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			raw := `{"schema_version":1,"link_id":"` + providerFixtureID + `","saved_state":"committed","retained_identity":true,"known_dependent_links":[],"pending_operations":[],"removal_receipts":[],"recovery_receipts":[],"link":{"id":"` + providerFixtureID + `","backend":"` + STLCarrierBackend(tc.mode) + `","encapsulation":"udp","local_address":"10.0.0.1/30","peer_address":"10.0.0.2/30","local_underlay":"192.0.2.1","peer_underlay":"192.0.2.2","desired_lifecycle":"active","throughput_interface":"stl-fixture","provider_identity":{"incarnation":"` + providerIncarnation + `","revision":"` + providerRevision + `"}}}`
			i, e := decodeSTLSavedIntent([]byte(raw), providerFixtureID)
			if e != nil {
				t.Fatal(e)
			}
			s := stlResult{}
			if e = json.Unmarshal([]byte("{"+strings.ReplaceAll(tc.fields, "ID", providerFixtureID)+"}"), &s); e != nil {
				t.Fatal(e)
			}
			s.Schema = 1
			s.MachineDecoded = true
			s.Link = i.Link.stlLink
			s.SavedConsistency = "canonical_link_lease"
			s.Connectivity = "not_measured"
			no := false
			s.Link.LocalActivationSupported = &no
			o, e := projectCarrierStatus(STLProtectedIntent{STLCarrierBackend(tc.mode), i}, s)
			if e != nil {
				t.Fatal(e)
			}
			b, _ := json.Marshal(o)
			result := string(b)
			if !strings.Contains(result, tc.expected) || strings.Contains(result, "DO_NOT_RETAIN") || !strings.Contains(result, `"local_activation_supported":false`) || o.LocalActivation != nil || o.InterfaceVerified || o.Connectivity != "not_measured" {
				t.Fatal(result)
			}
			if tc.mode == "wss" && (o.WSS.TXBytes != nil || o.WSS.RXBytes == nil || *o.WSS.RXBytes != 0) {
				t.Fatal("unknown versus zero lost")
			}
			if tc.mode == "masque" && (o.MASQUEMTU.EffectiveBytes != nil || o.MASQUEMTU.StartupBytes == nil || *o.MASQUEMTU.StartupBytes != 1280) {
				t.Fatal("MTU observation lost")
			}
			if tc.mode == "spoof" {
				r := o.Spoof.Runtime
				if o.Spoof.HelperExecutableGeneration != "stale" || r.SelectedRTTMs == nil || *r.SelectedRTTMs != 3.5 ||
					r.SelectedLossPercent == nil || *r.SelectedLossPercent != 0 || r.SelectedJitterMs != nil ||
					r.TunnelMTU == nil || *r.TunnelMTU != 1300 || r.VerifiedMTU == nil || *r.VerifiedMTU != 1280 ||
					r.MTUStatus != "observed" || r.RecoveryStage != "recovering" || r.UpdatedAt == nil ||
					r.PrivateICMPLastCheckAt == nil || r.PrivateICMPLastSuccessAt != nil || r.LastAuthenticatedAt != nil {
					t.Fatal("native Spoof runtime observations or unknown values lost", r)
				}
			}
			// Foreign nested observations cannot be attributed to this Link.
			if s.WSS != nil {
				s.WSS.ID = providerSiblingID
			}
			if s.QUIC != nil {
				s.QUIC.ID = providerSiblingID
			}
			if s.Spoof != nil {
				s.Spoof.Runtime.ID = providerSiblingID
			}
			o, e = projectCarrierStatus(STLProtectedIntent{STLCarrierBackend(tc.mode), i}, s)
			if e != nil || o.WSS != nil || o.QUIC != nil || o.Spoof != nil && o.Spoof.Runtime != nil {
				t.Fatal("foreign nested report retained", o, e)
			}
			s.Link.ThroughputInterface = "different"
			if _, e = projectCarrierStatus(STLProtectedIntent{STLCarrierBackend(tc.mode), i}, s); e == nil {
				t.Fatal("stale interface identity accepted")
			}
		})
	}
}

func TestProtectedAbsenceScope(t *testing.T) {
	v := protocol.Resource{Engine: "stl", Link: &protocol.Link{Backend: protocol.STLModeIPsecESP}}
	i := stlSavedIntent{RemovalReceipts: []string{"ipsec"}}
	d := stlProtectedAbsenceDetail(v, i, "absent")
	if !strings.Contains(d, "receipt retained") || !strings.Contains(d, "retirement is not established") {
		t.Fatal(d)
	}
	i.RemovalReceipts = nil
	d = stlProtectedAbsenceDetail(v, i, "absent")
	if strings.Contains(d, "receipt retained") || !strings.Contains(d, "retirement is not established") {
		t.Fatal(d)
	}
	v.Link.Backend = "gre"
	if d = stlProtectedAbsenceDetail(v, i, "absent"); d != "absent" {
		t.Fatal(d)
	}
}
