package protocol

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLinkDiagnosisIntrinsicConsistency(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"confirmed", `{"mode":"auto","choice":"probe_confirmed","selected_mtu":1480,"ceiling_mtu":1480,"effective_link_mtu":1480,"observed_underlay_ceiling_mtu":1500,"probe_attempts":1,"verified":true}`, true},
		{"unknown optional ceilings", `{"mode":"auto","choice":"probe_confirmed","selected_mtu":1400,"ceiling_mtu":1480,"probe_attempts":4,"verified":true}`, true},
		{"manual unprobed", `{"mode":"manual","choice":"manual","selected_mtu":1400,"ceiling_mtu":1480,"effective_link_mtu":1480,"probe_attempts":0,"verified":false}`, true},
		{"fallback without probe adapter", `{"mode":"auto","choice":"conservative_fallback","selected_mtu":1280,"ceiling_mtu":1480,"probe_attempts":0,"verified":false,"reason":"probe_adapter_unavailable"}`, true},
		{"fallback after failed attempts", `{"mode":"auto","choice":"conservative_fallback","selected_mtu":1280,"ceiling_mtu":1480,"probe_attempts":3,"verified":false}`, true},
		{"confirmation without attempt", `{"mode":"auto","choice":"probe_confirmed","selected_mtu":1480,"ceiling_mtu":1480,"probe_attempts":0,"verified":true}`, false},
		{"selected above device", `{"mode":"auto","choice":"probe_confirmed","selected_mtu":1480,"ceiling_mtu":1480,"effective_link_mtu":1400,"probe_attempts":1,"verified":true}`, false},
		{"ceiling above device", `{"mode":"auto","choice":"conservative_fallback","selected_mtu":1280,"ceiling_mtu":1480,"effective_link_mtu":1400,"probe_attempts":2,"verified":false}`, false},
		{"ceiling ignores overhead", `{"mode":"auto","choice":"probe_confirmed","selected_mtu":1400,"ceiling_mtu":1500,"observed_underlay_ceiling_mtu":1500,"probe_attempts":1,"verified":true}`, false},
		{"manual with attempts", `{"mode":"manual","choice":"manual","selected_mtu":1400,"ceiling_mtu":1480,"probe_attempts":1,"verified":false}`, false},
	} {
		t.Run("mtu/"+tc.name, func(t *testing.T) {
			var m LinkMTUDiagnosis
			if err := json.Unmarshal([]byte(tc.raw), &m); err != nil {
				t.Fatal(err)
			}
			if err := m.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
	for _, tc := range []struct {
		name, raw string
		valid     bool
	}{
		{"zero loss", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true,"min_rtt_ms":0,"p50_rtt_ms":0,"p95_rtt_ms":0,"max_rtt_ms":0,"jitter_ms":0}`, true},
		{"total loss", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":0,"packet_loss_pct":100,"reachable":false}`, true},
		{"partial observed", `{"status":"partial","probe_calls":4,"packets_sent":3,"packets_received":2,"packet_loss_pct":33.333333333333336,"reachable":true,"p50_rtt_ms":1,"p95_rtt_ms":3}`, true},
		{"partial total loss", `{"status":"partial","probe_calls":4,"packets_sent":3,"packets_received":0,"packet_loss_pct":100,"reachable":false}`, true},
		{"unavailable", `{"status":"unavailable","probe_calls":1,"packets_sent":0,"packets_received":0,"reachable":false}`, true},
		{"measured incomplete", `{"status":"measured","probe_calls":5,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true}`, false},
		{"partial fully completed", `{"status":"partial","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true}`, false},
		{"reversed percentiles", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true,"min_rtt_ms":1,"max_rtt_ms":10,"p50_rtt_ms":8,"p95_rtt_ms":2}`, false},
		{"reversed percentiles without bounds", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true,"p50_rtt_ms":8,"p95_rtt_ms":2}`, false},
		{"only minimum excludes avg", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true,"min_rtt_ms":5,"avg_rtt_ms":2}`, false},
		{"only maximum excludes percentile", `{"status":"measured","probe_calls":3,"packets_sent":3,"packets_received":3,"packet_loss_pct":0,"reachable":true,"max_rtt_ms":5,"p95_rtt_ms":8}`, false},
	} {
		t.Run("quality/"+tc.name, func(t *testing.T) {
			var q LinkQualityDiagnosis
			if err := json.Unmarshal([]byte(tc.raw), &q); err != nil {
				t.Fatal(err)
			}
			if err := q.Validate(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
}

func TestLinkDiagnosisReceiptRejectsContradictoryEvidence(t *testing.T) {
	v := Resource{Engine: "stl", Instance: "lnk_0123456789abcdef0123456789abcdef", Link: &Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "10.0.0.1/30", Peer: "10.0.0.2/30"}}
	c := Command{Version: Version, ID: "diagnose", Node: "node", Epoch: "epoch", Actor: "local-uid:0", Action: "measure", Resource: v}
	raw, _ := json.Marshal(v)
	var m LinkMTUDiagnosis
	var q LinkQualityDiagnosis
	if err := json.Unmarshal([]byte(`{"mode":"auto","choice":"probe_confirmed","selected_mtu":1476,"ceiling_mtu":1476,"effective_link_mtu":1476,"observed_underlay_ceiling_mtu":1500,"probe_attempts":1,"verified":true}`), &m); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"status":"measured","probe_calls":5,"packets_sent":5,"packets_received":5,"packet_loss_pct":0,"reachable":true,"p50_rtt_ms":1,"p95_rtt_ms":2}`), &q); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r := NewReceipt(c, "verified", "sample")
	r.LinkDiagnosis = &LinkDiagnosisAttempt{StartedAt: now, ObservedAt: now, SpecSHA256: Digest(raw), Outcome: "observed", Reason: "native_boundary_samples_qualified", Reading: &NativeLinkDiagnosis{Source: "stl_link_diagnose_v1", LinkID: v.Instance, Backend: v.Link.Backend, Interface: "fixture", IfIndex: 1, ArtifactSHA256: Digest([]byte("artifact")), ReportSHA256: Digest([]byte("report")), MTU: &m, Quality: &q}}
	if err := r.ValidateFor(c, "remote"); err != nil {
		t.Fatal(err)
	}
	original, _ := json.Marshal(r)
	for _, tc := range []struct {
		name   string
		change func(*NativeLinkDiagnosis)
	}{
		{"zero attempts", func(n *NativeLinkDiagnosis) { *n.MTU.Attempts = 0 }},
		{"effective conflict", func(n *NativeLinkDiagnosis) { *n.MTU.Effective = 1400 }},
		{"incomplete calls", func(n *NativeLinkDiagnosis) { *n.Quality.ProbeCalls = 6 }},
		{"percentiles", func(n *NativeLinkDiagnosis) { *n.Quality.P50RTTMS = 3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bad Receipt
			if err := json.Unmarshal(original, &bad); err != nil {
				t.Fatal(err)
			}
			tc.change(bad.LinkDiagnosis.Reading)
			for _, outcome := range []string{"observed", "partial"} {
				bad.LinkDiagnosis.Outcome = outcome
				if bad.ValidateFor(c, "remote") == nil || bad.ValidateFor(c, "local") == nil {
					t.Fatal("contradictory receipt qualified")
				}
			}
		})
	}
}
