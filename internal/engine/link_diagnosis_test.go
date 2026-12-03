package engine

import (
	"encoding/json"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestNativeLinkDiagnosisProjection(t *testing.T) {
	for _, backend := range []string{"gre", "ipip"} {
		t.Run(backend, func(t *testing.T) {
			status, k, v := nativeEvidenceFixture(t, backend, "")
			digest := protocol.Digest([]byte("artifact"))
			reading := nativeLinkObservation(status, &k, v, digest).PassiveLink
			var native stlResult
			raw := []byte(`{"schema_version":1,"link_id":"` + v.Instance + `","backend":"` + backend + `","mtu":{"mode":"auto","choice":"probe_confirmed","selected_mtu":1472,"effective_link_mtu":1472,"observed_underlay_ceiling_mtu":1500,"ceiling_mtu":1472,"probe_attempts":1,"verified":true},"quality":{"status":"measured","probe_calls":5,"packets_sent":5,"packets_received":5,"packet_loss_pct":0,"reachable":true,"min_rtt_ms":1,"avg_rtt_ms":2,"max_rtt_ms":3,"jitter_ms":0},"state":{"interface":"stl_test","ifindex":6,"encapsulation":"native"}}`)
			if err := json.Unmarshal(raw, &native); err != nil {
				t.Fatal(err)
			}
			native.ReportSHA256 = protocol.Digest(raw)
			for _, tc := range []struct {
				name         string
				change       func(*stlResult, *NativeLinkReading)
				want         string
				mtu, quality bool
			}{
				{"full", func(*stlResult, *NativeLinkReading) {}, "observed", true, true},
				{"missing MTU", func(s *stlResult, _ *NativeLinkReading) { s.MTUDiagnosis = nil }, "partial", false, true},
				{"invalid quality", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"measured","packets_sent":5,"packets_received":6}`)
				}, "partial", true, false},
				{"confirmed without attempts", func(s *stlResult, _ *NativeLinkReading) {
					s.MTUDiagnosis = json.RawMessage(`{"mode":"auto","choice":"probe_confirmed","selected_mtu":1472,"ceiling_mtu":1472,"effective_link_mtu":1472,"probe_attempts":0,"verified":true}`)
				}, "partial", false, true},
				{"ceiling inconsistent with device", func(s *stlResult, _ *NativeLinkReading) {
					s.MTUDiagnosis = json.RawMessage(`{"mode":"auto","choice":"probe_confirmed","selected_mtu":1480,"ceiling_mtu":1480,"effective_link_mtu":1472,"probe_attempts":1,"verified":true}`)
				}, "partial", false, true},
				{"incomplete measured calls", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"measured","probe_calls":5,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true}`)
				}, "partial", true, false},
				{"contradictory percentiles", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"measured","probe_calls":5,"packets_sent":5,"packets_received":5,"packet_loss_pct":0,"reachable":true,"min_rtt_ms":1,"max_rtt_ms":10,"p50_rtt_ms":8,"p95_rtt_ms":2}`)
				}, "partial", true, false},
				{"manual", func(s *stlResult, _ *NativeLinkReading) {
					s.MTUDiagnosis = json.RawMessage(`{"mode":"manual","choice":"manual","selected_mtu":1400,"ceiling_mtu":1472,"probe_attempts":0,"verified":false}`)
				}, "partial", true, true},
				{"partial quality", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"partial","probe_calls":5,"packets_sent":4,"packets_received":4,"packet_loss_pct":0,"reachable":true}`)
				}, "partial", true, true},
				{"fallback", func(s *stlResult, _ *NativeLinkReading) {
					s.MTUDiagnosis = json.RawMessage(`{"mode":"auto","choice":"conservative_fallback","selected_mtu":1200,"ceiling_mtu":1472,"probe_attempts":3,"verified":false}`)
				}, "partial", true, true},
				{"no samples", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"unavailable","probe_calls":0,"packets_sent":0,"packets_received":0,"reachable":false}`)
				}, "partial", true, true},
				{"actual loss", func(s *stlResult, _ *NativeLinkReading) {
					s.QualityDiagnosis = json.RawMessage(`{"status":"measured","probe_calls":5,"packets_sent":5,"packets_received":0,"packet_loss_pct":100,"reachable":false}`)
				}, "observed", true, true},
				{"changed effective", func(_ *stlResult, r *NativeLinkReading) { n := 1400; r.MTUBytes = &n }, "partial", false, true},
				{"wrong interface", func(_ *stlResult, r *NativeLinkReading) { r.IfIndex++ }, "", false, false},
				{"wrong resource", func(s *stlResult, _ *NativeLinkReading) { s.ID = "lnk_22222222222222222222222222222222" }, "", false, false},
				{"changed artifact", func(_ *stlResult, r *NativeLinkReading) { r.ArtifactSHA256 = protocol.Digest([]byte("other")) }, "", false, false},
				{"no valid evidence", func(s *stlResult, _ *NativeLinkReading) { s.MTUDiagnosis = nil; s.QualityDiagnosis = nil }, "", false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					s, a := native, *reading
					tc.change(&s, &a)
					got, err := projectLinkDiagnosis(v, s, reading, &a)
					if tc.want == "" {
						if err == nil {
							t.Fatal("unverified identity accepted")
						}
						return
					}
					if err != nil || got.Outcome() != tc.want || (got.MTU != nil) != tc.mtu || (got.Quality != nil) != tc.quality || got.ReportSHA256 != native.ReportSHA256 {
						t.Fatalf("got %+v %v", got, err)
					}
					if tc.name == "no samples" && got.Quality.LossPct != nil {
						t.Fatal("fabricated loss")
					}
					if tc.name == "actual loss" && (got.Quality.LossPct == nil || *got.Quality.LossPct != 100) {
						t.Fatal("real loss not retained")
					}
				})
			}
		})
	}
}
