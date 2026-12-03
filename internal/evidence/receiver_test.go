package evidence

import (
	"encoding/json"
	"github.com/AChWorks/nodrix/internal/protocol"
	"math"
	"net/netip"
	"os"
	"reflect"
	"testing"
)

func reportFixture(p NativeL3Pair, d Direction, proto string, reverse bool) map[string]any {
	send, recv, _ := p.directions(d)
	w := map[string]any{"protocol": proto, "num_streams": 1, "blksize": 1428, "omit": 0, "duration": 3, "bytes": 0, "blocks": 0, "reverse": 0, "bidir": 0, "tos": 0, "target_bitrate": 5000000, "fqrate": 0}
	start := map[string]any{"version": "iperf 3.18", "test_start": w, "sock_bufsize": 0, "connected": []map[string]any{{"local_host": recv.Resource.Route.Source, "remote_host": send.Resource.Route.Source}}}
	if reverse {
		w["reverse"] = 1
		start["connecting_to"] = map[string]any{"host": send.Resource.Route.Source}
	} else {
		start["accepted_connection"] = map[string]any{"host": send.Resource.Route.Source}
	}
	if proto == "TCP" {
		start["tcp_mss_default"] = 1460
	}
	sum := map[string]any{"sender": false, "bytes": 1500000, "seconds": 3.0}
	if proto == "UDP" {
		sum["packets"] = 1051
		sum["lost_packets"] = 0
		sum["jitter_ms"] = 0.0
	}
	return map[string]any{"start": start, "end": map[string]any{"sum_received": sum}}
}

func captureFixture(t *testing.T, p NativeL3Pair, d Direction, id string, report map[string]any) ReceiverCapture {
	t.Helper()
	_, recv, _ := p.directions(d)
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	return ReceiverCapture{Node: recv.Node, RunID: id, ComparisonContext: "matched-workload", Raw: raw}
}
func reportStart(r map[string]any) map[string]any { return r["start"].(map[string]any) }
func reportWorkload(r map[string]any) map[string]any {
	return reportStart(r)["test_start"].(map[string]any)
}
func reportSum(r map[string]any) map[string]any {
	return r["end"].(map[string]any)["sum_received"].(map[string]any)
}

func TestReceiverMeasurementDirections(t *testing.T) {
	for _, d := range []Direction{AtoB, BtoA} {
		for _, proto := range []string{"TCP", "UDP"} {
			for _, reverse := range []bool{false, true} {
				p := pairFixture()
				report := reportFixture(p, d, proto, reverse)
				cap := captureFixture(t, p, d, "run", report)
				got, err := p.DecodeIPerf3Receiver(d, cap)
				send, recv, _ := p.directions(d)
				if err != nil || got.Bytes != 1500000 || got.Seconds != 3 || got.GoodputBPS != 4000000 ||
					got.Receiver != recv.Node || got.Sender != send.Node || got.Source != send.Resource.Route.Source ||
					got.Destination != recv.Resource.Route.Source || got.PlannedPair != p.ID || got.PairRevision != p.Revision ||
					got.Direction != d || !got.Workload.comparable() {
					t.Fatalf("%+v %v", got, err)
				}
				if proto == "UDP" {
					if got.Packets == nil || *got.Packets != 1051 || got.LostPackets == nil || *got.LostPackets != 0 || got.JitterMS == nil || *got.JitterMS != 0 {
						t.Fatalf("lost zero evidence %+v", got)
					}
				} else if got.Packets != nil || got.LostPackets != nil || got.JitterMS != nil {
					t.Fatal("fabricated UDP metrics")
				}
			}
		}
	}
}

func TestReceiverMultipleStreamsAndPartialProfile(t *testing.T) {
	p := pairFixture()
	r := reportFixture(p, AtoB, "TCP", false)
	w := reportWorkload(r)
	w["num_streams"] = 3
	delete(w, "target_bitrate")
	reportStart(r)["connected"] = []map[string]any{
		{"local_host": "192.0.2.2", "remote_host": "192.0.2.1"},
		{"local_host": "::ffff:192.0.2.2", "remote_host": "::ffff:192.0.2.1"},
		{"local_host": "192.0.2.2", "remote_host": "192.0.2.1"},
	}
	got, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "multistream", r))
	if err != nil || got.Workload.Streams == nil || *got.Workload.Streams != 3 ||
		got.GoodputBPS != 4000000 || got.Workload.TargetBitrate != nil || got.Workload.comparable() {
		t.Fatalf("partial workload lost or made comparable: %+v %v", got, err)
	}
}

func TestReceiverRejectsUnverifiedReports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"sender_summary", func(r map[string]any) {
			s := reportStart(r)
			delete(s, "accepted_connection")
			s["connecting_to"] = map[string]any{"host": "192.0.2.2"}
		}},
		{"reverse_sender", func(r map[string]any) { reportWorkload(r)["reverse"] = 1 }},
		{"ambiguous_role", func(r map[string]any) { reportStart(r)["connecting_to"] = map[string]any{"host": "192.0.2.2"} }},
		{"empty_role", func(r map[string]any) { reportStart(r)["accepted_connection"] = map[string]any{} }},
		{"wrong_socket", func(r map[string]any) {
			reportStart(r)["connected"] = []map[string]any{{"local_host": "192.0.2.1", "remote_host": "192.0.2.2"}}
		}},
		{"missing_stream", func(r map[string]any) { reportWorkload(r)["num_streams"] = 2 }},
		{"missing_direction", func(r map[string]any) { delete(reportWorkload(r), "reverse") }},
		{"bidir", func(r map[string]any) { reportWorkload(r)["bidir"] = 1 }},
		{"failed", func(r map[string]any) { r["error"] = "interrupted" }},
		{"sender_flag", func(r map[string]any) { reportSum(r)["sender"] = true }},
		{"unknown_sender", func(r map[string]any) { delete(reportSum(r), "sender") }},
		{"missing_bytes", func(r map[string]any) { delete(reportSum(r), "bytes") }},
		{"null_bytes", func(r map[string]any) { reportSum(r)["bytes"] = nil }},
		{"negative_bytes", func(r map[string]any) { reportSum(r)["bytes"] = -1 }},
		{"zero_seconds", func(r map[string]any) { reportSum(r)["seconds"] = 0 }},
		{"missing_seconds", func(r map[string]any) { delete(reportSum(r), "seconds") }},
		{"bad_jitter", func(r map[string]any) { reportSum(r)["jitter_ms"] = -1 }},
		{"bad_loss", func(r map[string]any) { reportSum(r)["lost_packets"] = 1052 }},
		{"invalid_profile", func(r map[string]any) { reportWorkload(r)["omit"] = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			r := reportFixture(p, AtoB, "UDP", false)
			tc.change(r)
			if _, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "run", r)); err == nil {
				t.Fatal("unverified report accepted")
			}
		})
	}
	p := pairFixture()
	c := captureFixture(t, p, AtoB, "run", reportFixture(p, AtoB, "TCP", false))
	c.Node = p.AtoB.Node
	if _, err := p.DecodeIPerf3Receiver(AtoB, c); err == nil {
		t.Fatal("wrong capture node accepted")
	}
}

func TestReceiverZeroAndUnknownOptionalUDP(t *testing.T) {
	p := pairFixture()
	r := reportFixture(p, AtoB, "UDP", false)
	s := reportSum(r)
	s["bytes"] = 0
	s["packets"] = 0
	delete(s, "lost_packets")
	s["jitter_ms"] = nil
	got, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "run", r))
	if err != nil || got.Bytes != 0 || got.GoodputBPS != 0 || got.Packets == nil || *got.Packets != 0 || got.LostPackets != nil || got.JitterMS != nil {
		t.Fatalf("%+v %v", got, err)
	}
}

// iperf3 3.18 iperf_api.c:3973-3996 emits legacy sum bytes
// from total_sent, even when sender=false. sum_received uses total_received.
func TestReceiverUDPAggregateProvenance(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		orientation := "forward_server"
		if reverse {
			orientation = "reverse_client"
		}
		for _, tc := range []struct {
			name      string
			change    func(map[string]any)
			wantBytes uint64
			wantErr   bool
		}{
			{"dedicated_lossy", nil, 1200000, false},
			{"dedicated_zero", func(r map[string]any) { reportSum(r)["bytes"] = 0 }, 0, false},
			{"legacy_only", func(r map[string]any) { delete(r["end"].(map[string]any), "sum_received") }, 0, true},
			{"null_receiver", func(r map[string]any) { r["end"].(map[string]any)["sum_received"] = nil }, 0, true},
			{"receiver_bytes_missing", func(r map[string]any) { delete(reportSum(r), "bytes") }, 0, true},
			{"receiver_bytes_malformed", func(r map[string]any) { reportSum(r)["bytes"] = "1200000" }, 0, true},
			{"malformed_ignored_legacy", func(r map[string]any) { r["end"].(map[string]any)["sum"] = "not evidence" }, 1200000, false},
			{"missing_optional", func(r map[string]any) {
				delete(reportSum(r), "packets")
				delete(reportSum(r), "lost_packets")
				delete(reportSum(r), "jitter_ms")
			}, 1200000, false},
			{"null_optional", func(r map[string]any) {
				reportSum(r)["packets"] = nil
				reportSum(r)["lost_packets"] = nil
				reportSum(r)["jitter_ms"] = nil
			}, 1200000, false},
			{"malformed_packets", func(r map[string]any) { reportSum(r)["packets"] = "1051" }, 0, true},
			{"malformed_loss", func(r map[string]any) { reportSum(r)["lost_packets"] = -1 }, 0, true},
			{"malformed_jitter", func(r map[string]any) { reportSum(r)["jitter_ms"] = "unknown" }, 0, true},
		} {
			t.Run(orientation+"/"+tc.name, func(t *testing.T) {
				p := pairFixture()
				r := reportFixture(p, AtoB, "UDP", reverse)
				end := r["end"].(map[string]any)
				reportSum(r)["bytes"] = 1200000
				reportSum(r)["lost_packets"] = 210
				end["sum_sent"] = map[string]any{"sender": true, "bytes": 1500000, "seconds": 3.0}
				end["sum"] = map[string]any{"sender": false, "bytes": 1500000, "seconds": 3.0, "packets": 1051, "lost_packets": 210, "jitter_ms": 0.0}
				if tc.change != nil {
					tc.change(r)
				}
				got, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "run", r))
				if tc.wantErr {
					if err == nil {
						t.Fatalf("unqualified aggregate accepted: bytes=%d goodput=%g", got.Bytes, got.GoodputBPS)
					}
					return
				}
				if err != nil || got.Bytes != tc.wantBytes || got.GoodputBPS != float64(tc.wantBytes)*8/3 {
					t.Fatalf("receiver bytes=%d goodput=%g err=%v", got.Bytes, got.GoodputBPS, err)
				}
				if tc.name == "missing_optional" || tc.name == "null_optional" {
					if got.Packets != nil || got.LostPackets != nil || got.JitterMS != nil {
						t.Fatal("legacy metrics filled receiver availability")
					}
				} else if got.Packets == nil || *got.Packets != 1051 || got.LostPackets == nil || *got.LostPackets != 210 || got.JitterMS == nil || *got.JitterMS != 0 {
					t.Fatal("receiver optional metric lost")
				}
			})
		}
	}
}

func TestReceiverMSSComparison(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second map[string]any
		want          bool
	}{
		{"explicit_equal", map[string]any{"tcp_mss": 1200}, map[string]any{"tcp_mss": 1200}, true},
		{"explicit_different", map[string]any{"tcp_mss": 1200}, map[string]any{"tcp_mss": 1360}, false},
		{"explicit_vs_default", map[string]any{"tcp_mss": 1200}, map[string]any{"tcp_mss_default": 1200}, false},
		{"default_equal", map[string]any{"tcp_mss_default": 1460}, map[string]any{"tcp_mss_default": 1460}, true},
		{"default_different", map[string]any{"tcp_mss_default": 1460}, map[string]any{"tcp_mss_default": 1360}, false},
		{"missing_both", nil, nil, false},
		{"null_both", map[string]any{"tcp_mss": nil}, map[string]any{"tcp_mss": nil}, false},
		{"default_null", map[string]any{"tcp_mss_default": nil}, map[string]any{"tcp_mss_default": nil}, false},
		{"default_zero", map[string]any{"tcp_mss_default": 0}, map[string]any{"tcp_mss_default": 0}, false},
		{"configured_zero", map[string]any{"tcp_mss": 0}, map[string]any{"tcp_mss": 0}, false},
		{"missing_vs_known", nil, map[string]any{"tcp_mss": 1200}, false},
		{"malformed_explicit", map[string]any{"tcp_mss": "1200"}, map[string]any{"tcp_mss": "1200"}, false},
		{"fractional_explicit", map[string]any{"tcp_mss": 1200.5}, map[string]any{"tcp_mss": 1200.5}, false},
		{"overflow_explicit", map[string]any{"tcp_mss": json.RawMessage("18446744073709551616")}, map[string]any{"tcp_mss": json.RawMessage("18446744073709551616")}, false},
		{"malformed_default", map[string]any{"tcp_mss_default": -1}, map[string]any{"tcp_mss_default": -1}, false},
		{"invalid_with_known", map[string]any{"tcp_mss": 1200, "tcp_mss_default": true}, map[string]any{"tcp_mss": 1200, "tcp_mss_default": true}, false},
		{"both_observed_equal", map[string]any{"tcp_mss": 1200, "tcp_mss_default": 1460}, map[string]any{"tcp_mss": 1200, "tcp_mss_default": 1460}, true},
		{"both_observed_different", map[string]any{"tcp_mss": 1200, "tcp_mss_default": 1460}, map[string]any{"tcp_mss": 1360, "tcp_mss_default": 1460}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			decode := func(id string, settings map[string]any, bytes int) ReceiverMeasurement {
				r := reportFixture(p, AtoB, "TCP", true)
				start := reportStart(r)
				delete(start, "tcp_mss_default")
				for key, value := range settings {
					start[key] = value
				}
				reportSum(r)["bytes"] = bytes
				got, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, id, r))
				if err != nil || got.Bytes != uint64(bytes) {
					t.Fatalf("valid payload lost because of MSS metadata: bytes=%d err=%v", got.Bytes, err)
				}
				return got
			}
			a := decode("run1", tc.first, 1500000)
			p.Revision++
			b := decode("run2", tc.second, 1800000)
			if got := ComparableReceiverWorkload(a, b); got != tc.want {
				t.Fatalf("comparable=%v want=%v", got, tc.want)
			}
		})
	}
}

// The fields retain their distinct values and availability independently of
// comparison qualification (including the reported control-socket zero).
func TestReceiverMSSProjection(t *testing.T) {
	value := func(v uint64) *uint64 { return &v }
	for _, tc := range []struct {
		name                       string
		start                      map[string]any
		configured, controlDefault *uint64
		malformed, comparable      bool
	}{
		{"configured", map[string]any{"tcp_mss": 1200}, value(1200), nil, false, true},
		{"default", map[string]any{"tcp_mss_default": 1460}, nil, value(1460), false, true},
		{"both", map[string]any{"tcp_mss": 1200, "tcp_mss_default": 1460}, value(1200), value(1460), false, true},
		{"zero_default", map[string]any{"tcp_mss_default": 0}, nil, value(0), false, false},
		{"missing", nil, nil, nil, false, false},
		{"null", map[string]any{"tcp_mss": nil, "tcp_mss_default": nil}, nil, nil, false, false},
		{"malformed_with_default", map[string]any{"tcp_mss": "1200", "tcp_mss_default": 1460}, nil, value(1460), true, false},
		{"malformed_with_configured", map[string]any{"tcp_mss": 1200, "tcp_mss_default": false}, value(1200), nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pairFixture()
			r := reportFixture(p, AtoB, "TCP", false)
			start := reportStart(r)
			delete(start, "tcp_mss_default")
			for k, v := range tc.start {
				start[k] = v
			}
			got, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "run", r))
			if err != nil || got.Bytes != 1500000 || got.Workload.MSSMalformed != tc.malformed ||
				!reflect.DeepEqual(got.Workload.TCPMSS, tc.configured) ||
				!reflect.DeepEqual(got.Workload.TCPMSSDefault, tc.controlDefault) ||
				got.Workload.comparable() != tc.comparable {
				t.Fatalf("workload=%+v payload=%d err=%v", got.Workload, got.Bytes, err)
			}
		})
	}
}

func TestReceiverWorkloadComparison(t *testing.T) {
	p := pairFixture()
	first, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "run1", reportFixture(p, AtoB, "TCP", false)))
	if err != nil {
		t.Fatal(err)
	}
	p.ID = "other-pair"
	p.Revision++
	p.AtoB.Resource.Route.LinkID = "lnk_33333333333333333333333333333333"
	for _, tc := range []struct {
		name   string
		want   bool
		change func(map[string]any, *ReceiverCapture)
	}{
		{"other_path", true, nil},
		{"target_rate", false, func(r map[string]any, c *ReceiverCapture) { reportWorkload(r)["target_bitrate"] = 10000000 }},
		{"duration", false, func(r map[string]any, c *ReceiverCapture) { reportWorkload(r)["duration"] = 5 }},
		{"missing_rate", false, func(r map[string]any, c *ReceiverCapture) { delete(reportWorkload(r), "target_bitrate") }},
		{"different_context", false, func(r map[string]any, c *ReceiverCapture) { c.ComparisonContext = "different" }},
		{"missing_context", false, func(r map[string]any, c *ReceiverCapture) { c.ComparisonContext = "" }},
		{"duplicate_run", false, func(r map[string]any, c *ReceiverCapture) { c.RunID = "run1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reportFixture(p, AtoB, "TCP", false)
			reportSum(r)["bytes"] = 1800000
			c := captureFixture(t, p, AtoB, "run2", r)
			if tc.change != nil {
				tc.change(r, &c)
				c.Raw, _ = json.Marshal(r)
			}
			second, err := p.DecodeIPerf3Receiver(AtoB, c)
			if err != nil || ComparableReceiverWorkload(first, second) != tc.want {
				t.Fatalf("comparison=%v want=%v err=%v", ComparableReceiverWorkload(first, second), tc.want, err)
			}
		})
	}
	duplicate := first
	duplicate.RunID = "run2"
	if ComparableReceiverWorkload(first, duplicate) {
		t.Fatal("duplicate report compared")
	}
	rev, err := p.DecodeIPerf3Receiver(BtoA, captureFixture(t, p, BtoA, "reverse", reportFixture(p, BtoA, "TCP", false)))
	if err != nil || ComparableReceiverWorkload(first, rev) {
		t.Fatal("opposite direction compared", err)
	}
}

// Replay retained evidence on the authorized lab guest. The pair identity
// here is a fixture context, not a claim that the historical switch ran
// under the new pair model or used one fixed path.
func TestRetainedIPerf3Receiver(t *testing.T) {
	receiverPath := os.Getenv("NODRIX_TEST_IPERF_RECEIVER_FILE")
	senderPath := os.Getenv("NODRIX_TEST_IPERF_SENDER_FILE")
	if receiverPath == "" || senderPath == "" {
		t.Skip("requires retained lab receiver and sender reports")
	}
	p := pairFixture()
	p.ID = "historical-switch-fixture"
	p.AtoB.Resource.Route.Source = "10.231.43.1"
	p.AtoB.Resource.Route.Destination = "10.231.43.2"
	p.BtoA.Resource.Route.Source = "10.231.43.2"
	p.BtoA.Resource.Route.Destination = "10.231.43.1"
	raw, err := os.ReadFile(receiverPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.DecodeIPerf3Receiver(AtoB, ReceiverCapture{Node: p.BtoA.Node, RunID: "historical-switch", Raw: raw})
	if err != nil || got.Bytes != 18874368 || math.Abs(got.Seconds-30.003688) > 1e-6 || math.Abs(got.GoodputBPS-5032546.1323288) > 0.1 || got.Workload.Protocol != "TCP" {
		t.Fatalf("%+v %v", got, err)
	}
	if got.Workload.TCPMSS != nil || got.Workload.TCPMSSDefault == nil || *got.Workload.TCPMSSDefault != 0 || got.Workload.MSSMalformed || got.Workload.comparable() {
		t.Fatalf("unexpected historical control-socket MSS evidence: %+v", got.Workload)
	}
	t.Logf("receiver report digest=%s bytes=%d seconds=%.6f goodput_bps=%.3f tcp_mss_default=%d comparable=%v", got.ReportSHA256, got.Bytes, got.Seconds, got.GoodputBPS, *got.Workload.TCPMSSDefault, got.Workload.comparable())
	raw, err = os.ReadFile(senderPath)
	if err != nil {
		t.Fatal(err)
	}
	// Even if a caller mislabels the sender summary as a receiver capture,
	// the report itself must not pass the local-receiver role checks.
	if _, err = p.DecodeIPerf3Receiver(BtoA, ReceiverCapture{Node: p.AtoB.Node, RunID: "historical-sender", Raw: raw}); err == nil {
		t.Fatal("sender-side report accepted as local receiver")
	}
	t.Logf("sender-only report rejected: %v", err)
}

func TestDirectedReceiverIndependentOfSTL(t *testing.T) {
	for _, ends := range [][2]string{{"10.189.189.11", "10.189.189.12"}, {"2001:db8::1", "2001:db8::2"}} {
		p := pairFixture()
		report := reportFixture(p, AtoB, "UDP", false)
		reportStart(report)["connected"] = []map[string]any{{"local_host": ends[1], "remote_host": ends[0]}}
		reportStart(report)["accepted_connection"] = map[string]any{"host": ends[0]}
		cap := captureFixture(t, p, AtoB, "direct", report)
		i := DirectedReceiverIntent{PlanID: "direct-no-link", Revision: 1, Direction: AtoB, Sender: p.AtoB.Node, Receiver: p.BtoA.Node, Source: netip.MustParseAddr(ends[0]), Destination: netip.MustParseAddr(ends[1]), RunID: cap.RunID}
		got, err := i.DecodeIPerf3Receiver(cap)
		if err != nil || got.Source != ends[0] || got.Destination != ends[1] || got.GoodputBPS != 4000000 {
			t.Fatalf("direct receiver %+v %v", got, err)
		}
		changed := i
		changed.RunID = "other"
		if _, err = changed.DecodeIPerf3Receiver(cap); err == nil {
			t.Fatal("foreign run accepted")
		}
		changed = i
		changed.Source, changed.Destination = i.Destination, i.Source
		if _, err = changed.DecodeIPerf3Receiver(cap); err == nil {
			t.Fatal("foreign socket accepted")
		}
		cap.Node = i.Sender
		if _, err = i.DecodeIPerf3Receiver(cap); err == nil {
			t.Fatal("sender capture accepted")
		}
	}
}

func TestNativeDirectReceiverReport(t *testing.T) {
	path := os.Getenv("NODRIX_TEST_DIRECT_RECEIVER_REPORT")
	if path == "" {
		t.Skip("requires captured receiver report from authorized private lab")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p := pairFixture()
	i := DirectedReceiverIntent{PlanID: "private-underlay", Revision: 1, Direction: AtoB, Sender: p.AtoB.Node, Receiver: p.BtoA.Node, Source: netip.MustParseAddr("10.189.189.11"), Destination: netip.MustParseAddr("10.189.189.12"), RunID: "private-direct"}
	got, err := i.DecodeIPerf3Receiver(ReceiverCapture{Node: i.Receiver, RunID: i.RunID, ComparisonContext: "private-underlay", Raw: raw})
	if err != nil || got.Bytes == 0 || got.GoodputBPS <= 0 {
		t.Fatalf("native direct receiver %+v %v", got, err)
	}
	t.Logf("DIRECT_RECEIVER_PASS protocol=%s bytes=%d seconds=%f goodput_bps=%f digest=%s", got.Workload.Protocol, got.Bytes, got.Seconds, got.GoodputBPS, got.ReportSHA256)
}

func TestReceiverParameterComparison(t *testing.T) {
	p := pairFixture()
	first := reportFixture(p, AtoB, "UDP", false)
	second := reportFixture(p, AtoB, "UDP", false)
	reportSum(second)["bytes"] = 1600000
	a, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "first", first))
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.DecodeIPerf3Receiver(AtoB, captureFixture(t, p, AtoB, "second", second))
	if err != nil {
		t.Fatal(err)
	}
	b.ComparisonContext = ""
	if ReceiverParameterComparison(a, b) != "matching_parameters" || ComparableReceiverWorkload(a, b) {
		t.Fatal("matched parameters mistaken for matched external conditions")
	}
	for _, tc := range []struct {
		want string
		edit func(*ReceiverMeasurement)
	}{
		{"same_capture", func(x *ReceiverMeasurement) { x.RunID = a.RunID }},
		{"different_endpoints", func(x *ReceiverMeasurement) { x.Direction = BtoA }},
		{"different_endpoints", func(x *ReceiverMeasurement) { x.Destination = "192.0.2.88" }},
		{"unknown_parameters", func(x *ReceiverMeasurement) { x.Workload.BlockSize = nil }},
		{"different_parameters", func(x *ReceiverMeasurement) { n := uint64(1400); x.Workload.BlockSize = &n }},
	} {
		c := b
		tc.edit(&c)
		if got := ReceiverParameterComparison(a, c); got != tc.want {
			t.Fatalf("got %s want %s", got, tc.want)
		}
	}
}

func TestTranslatedReceiverParameterComparison(t *testing.T) {
	a := ReceiverMeasurement{RunID: "first", ReportSHA256: protocol.Digest([]byte("first")), Direction: AtoB, Source: "192.0.2.1", Destination: "192.0.2.2",
		Service:        &protocol.PathService{Entry: "192.0.2.10:5201", ConnectorRole: "receiver"},
		ServiceProfile: &protocol.PathServiceProfile{DurationSeconds: 2, Streams: 1, BlockBytes: 1000, Bitrate: 1000000}, ServiceListener: "192.0.2.1:55211",
		Workload: IPerfWorkload{Version: "paired-tcp/1"}}
	b := a
	b.RunID, b.ReportSHA256 = "second", protocol.Digest([]byte("second"))
	if got := ReceiverParameterComparison(a, b); got != "matching_parameters" {
		t.Fatal(got)
	}
	b.ServiceListener = "192.0.2.1:55212"
	if got := ReceiverParameterComparison(a, b); got != "different_endpoints" {
		t.Fatal(got)
	}
	b.ServiceListener = ""
	if got := ReceiverParameterComparison(a, b); got != "unknown_parameters" {
		t.Fatal(got)
	}
	b = a
	b.RunID, b.ReportSHA256 = "second", protocol.Digest([]byte("second"))
	b.Service = nil
	if got := ReceiverParameterComparison(a, b); got != "different_parameters" {
		t.Fatal(got)
	}
}
