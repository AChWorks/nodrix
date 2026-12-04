package evidence

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestSTLPathIndependentReceiverCorrelation(t *testing.T) {
	rate := uint64(1000000)
	block := uint32(1200)
	link := "lnk_11111111111111111111111111111111"
	d := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a", Address: "10.0.0.1", Interface: "stlfixture", Dependencies: []protocol.ProbeDependency{{Node: "a", Epoch: "epoch", Resource: "stl:" + link, Fence: 1, SpecSHA256: protocol.Digest([]byte("fixture-spec"))}}}, Receiver: protocol.PathEndpoint{Node: "b", Address: "10.0.0.2"}, Port: 55231, Protocol: "udp", DurationSeconds: 2, Streams: 2, Bitrate: &rate, PayloadBytes: &block}
	run := protocol.PathRun{ID: "run", PlanID: "plan", WindowSeconds: 20, Directions: []protocol.PathDirection{d}}
	command := func(role string) protocol.Command {
		task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, WindowSeconds: run.WindowSeconds, Direction: d, Role: role}
		return protocol.Command{Version: protocol.Version, ID: task.OperationID(), Node: task.Endpoint().Node, Epoch: "epoch", Actor: "owner", Action: "path_measure", Path: &task}
	}
	cookie := "123456789012345678901234567890123456"
	token := protocol.Digest([]byte("receiver"))
	now := time.Now()
	code := 0
	sender, receiver := command("sender"), command("receiver")
	sa := protocol.PathAttempt{StartedAt: now, ObservedAt: now, Outcome: "completed", Reason: "native_report_captured", Cleanup: "reaped", Process: protocol.Digest([]byte("sender")), ReceiverProcess: token, Native: &protocol.PathNativeContext{Executor: protocol.PathSTLExecutor, ArtifactSHA256: protocol.Digest([]byte("artifact")), ExitCode: &code}}
	att := protocol.PathInterfaceObservation{Name: d.Sender.Interface, Index: 17, MTU: 1476, ObservedAt: now}
	sa.Native.Before, sa.Native.After = &att, &att
	revision := "v1:" + protocol.Digest([]byte("selected-link"))
	ra := protocol.PathAttempt{StartedAt: now, ObservedAt: now, Outcome: "completed", Reason: "native_report_captured", Cleanup: "reaped", Process: token}
	send := map[string]any{"schema_version": 1, "operation": "link_throughput", "link_id": link, "direction": "local_to_peer", "protocol": "udp", "seconds": 2, "parallel": 2, "port": 55231, "requested_bitrate_bps_per_stream": rate, "requested_udp_payload_bytes": block, "received_bytes": 99999999, "native_evidence": map[string]any{"evidence_schema_version": 1, "status": "complete", "report_origin": "stl_client_invocation", "peer_correlation": "not_performed", "endpoint_role": "client", "traffic_role": "sender", "iperf3_version": "3.18", "session_cookie_sha256": protocol.Digest([]byte(cookie)), "observed_control_peer": "10.0.0.2:55231", "reported_workload": map[string]any{"protocol": "udp", "parallel": 2, "seconds": 2, "reverse": false, "block_bytes": 1200, "target_bitrate_bps_per_stream": 1000000, "fq_rate_bps": 0}, "local_aggregate": map[string]any{"bytes": 480000, "seconds": 2, "bits_per_second": 1920000}, "streams": []any{map[string]any{"local_socket": 3, "observed_local": "10.0.0.1:48001", "observed_remote": "10.0.0.2:55231"}, map[string]any{"local_socket": 4, "observed_local": "10.0.0.1:48002", "observed_remote": "10.0.0.2:55231"}}}}
	attachment := map[string]any{"interface": att.Name, "ifindex": att.Index, "mtu": att.MTU}
	send["attempt"] = map[string]any{"attempt_schema_version": 1, "stage": "completed", "outcome": "completed", "payload_client": "started", "owned_child_cleanup": "reaped", "direction": "local_to_peer", "expected_link_revision": revision, "admitted_link_revision": revision, "expected_ifindex": att.Index, "requested_workload": map[string]any{"protocol": "udp", "direction": "send", "seconds": 2, "parallel": 2, "port": 55231, "bitrate_bps_per_stream": rate, "udp_payload_bytes": block}, "attachment": map[string]any{"admitted_interface": att.Name, "admitted_local_address": "10.0.0.1/30", "admitted_peer_address": "10.0.0.2/30", "status": "observed_same", "selected": attachment, "before_client": attachment, "after_client": attachment}}
	native := send["native_evidence"].(map[string]any)
	native["local_role_verified"] = true
	w := native["reported_workload"].(map[string]any)
	w["omit_seconds"], w["target_bytes"], w["target_blocks"], w["bidir"] = 0, 0, 0, 0
	raw := map[string]any{"start": map[string]any{"version": "iperf 3.18", "cookie": cookie, "accepted_connection": map[string]any{"host": "10.0.0.1"}, "connected": []any{map[string]any{"local_host": "10.0.0.2", "remote_host": "10.0.0.1", "local_port": 55231, "remote_port": 48002}, map[string]any{"local_host": "10.0.0.2", "remote_host": "10.0.0.1", "local_port": 55231, "remote_port": 48001}}, "test_start": map[string]any{"protocol": "UDP", "num_streams": 2, "blksize": 1200, "omit": 0, "duration": 2, "bytes": 0, "blocks": 0, "reverse": 0, "bidir": 0, "target_bitrate": 1000000, "fqrate": 0}}, "end": map[string]any{"sum_received": map[string]any{"sender": false, "bytes": 470000, "seconds": 2, "packets": 400, "lost_packets": 5, "jitter_ms": 0.2}}}
	bind := func(a protocol.PathAttempt, v any) protocol.PathAttempt {
		a.Report, _ = json.Marshal(v)
		a.ReportSHA256 = protocol.Digest(a.Report)
		return a
	}
	sa, ra = bind(sa, send), bind(ra, raw)
	m, err := CorrelatePathReports(sender, receiver, sa, ra)
	if err != nil || m.Bytes != 470000 || m.GoodputBPS != 1880000 || m.ReportSHA256 != ra.ReportSHA256 {
		t.Fatal(m, err)
	}
	for _, c := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"unverified local role", func(r map[string]any) { r["local_role_verified"] = false }},
		{"missing native role", func(r map[string]any) { delete(r, "local_role_verified") }},
		{"wrong version", func(r map[string]any) { r["evidence_schema_version"] = 2 }},
		{"partial report", func(r map[string]any) { r["status"] = "partial" }},
		{"wrong role", func(r map[string]any) { r["traffic_role"] = "receiver" }},
		{"wrong cookie", func(r map[string]any) { r["session_cookie_sha256"] = protocol.Digest([]byte("other")) }},
		{"contradictory port", func(r map[string]any) { r["observed_control_peer"] = "10.0.0.2:55232" }},
		{"duplicate socket", func(r map[string]any) { r["streams"].([]any)[1].(map[string]any)["local_socket"] = float64(3) }},
		{"wrong tuple", func(r map[string]any) { r["streams"].([]any)[1].(map[string]any)["observed_local"] = "10.0.0.1:48003" }},
		{"missing block size", func(r map[string]any) { delete(r["reported_workload"].(map[string]any), "block_bytes") }},
		{"different pacing", func(r map[string]any) { r["reported_workload"].(map[string]any)["fq_rate_bps"] = float64(1) }},
		{"wrong origin", func(r map[string]any) { r["report_origin"] = "provided_native_server_report" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var x map[string]any
			_ = json.Unmarshal(sa.Report, &x)
			c.change(x["native_evidence"].(map[string]any))
			if _, err := CorrelatePathReports(sender, receiver, bind(sa, x), ra); err == nil {
				t.Fatal("invalid native evidence qualified")
			}
		})
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"admitted revision", func(a map[string]any) { a["admitted_link_revision"] = "v1:" + protocol.Digest([]byte("changed")) }},
		{"cleanup unknown", func(a map[string]any) { a["owned_child_cleanup"] = "unknown" }},
		{"changed attachment", func(a map[string]any) { a["attachment"].(map[string]any)["status"] = "changed" }},
		{"wrong attachment index", func(a map[string]any) {
			a["attachment"].(map[string]any)["before_client"].(map[string]any)["ifindex"] = 99
		}},
		{"wrong workload", func(a map[string]any) { a["requested_workload"].(map[string]any)["udp_payload_bytes"] = 1234 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var x map[string]any
			_ = json.Unmarshal(sa.Report, &x)
			tc.edit(x["attempt"].(map[string]any))
			if _, err := CorrelatePathReports(sender, receiver, bind(sa, x), ra); err == nil {
				t.Fatal("invalid attempt qualified")
			}
		})
	}
	if _, err := CorrelatePathReports(sender, receiver, sa, sa); err == nil {
		t.Fatal("client alone supplied independent receiver")
	}
}

// Validate the actual official offline projector representation against
// the independent receiver report. This does not turn that report into
// a native sender invocation or prove installed dispatch.
func TestSTLReleasedReceiverProjection(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_STL_PROJECTION_DIR")
	if dir == "" {
		t.Skip("select retained official artifact receiver projection")
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var projection stlPathReport
	if err := json.Unmarshal(read("receiver-projection.json"), &projection); err != nil {
		t.Fatal(err)
	}
	n := projection.Native
	if projection.Schema != 1 || n.Version != 1 || n.Status != "complete" ||
		n.Origin != "provided_native_server_report" || n.PeerCorrelation != "not_performed" ||
		n.EndpointRole != "server" || n.TrafficRole != "receiver" || n.Workload == nil ||
		n.LocalAggregate == nil || n.LocalAggregate.Bytes == nil || len(n.Streams) == 0 {
		t.Fatal("official artifact receiver contract incomplete")
	}
	raw := read("receiver.json")
	var capture iperfReport
	if err := json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	first := n.Streams[0]
	src, dst := first.Remote.Addr(), first.Local.Addr()
	w := n.Workload
	d := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a", Address: src.String()}, Receiver: protocol.PathEndpoint{Node: "b", Address: dst.String()}, Port: first.Local.Port(), Protocol: w.Protocol, DurationSeconds: w.Seconds, Streams: uint32(w.Parallel), Bitrate: w.TargetBitrate}
	if w.BlockBytes != nil {
		b := uint32(*w.BlockBytes)
		d.PayloadBytes = &b
	}
	run := protocol.PathRun{ID: "official-projection", PlanID: "fixture", WindowSeconds: w.Seconds + 20, Directions: []protocol.PathDirection{d}}
	task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, WindowSeconds: run.WindowSeconds, Direction: d, Role: "receiver"}
	now := time.Now()
	a := protocol.PathAttempt{StartedAt: now, ObservedAt: now, Outcome: "completed", Reason: "native_report_captured", Cleanup: "reaped", Process: protocol.Digest([]byte("fixture-receiver")), Report: raw, ReportSHA256: protocol.Digest(raw)}
	r, err := DecodePathReport(task, "epoch", a)
	if err != nil || r.Receiver == nil {
		t.Fatal("independent raw receiver could not qualify", err)
	}
	if r.CookieSHA256 != n.Cookie || r.Receiver.Bytes != *n.LocalAggregate.Bytes || !stlReceiverWorkloadMatches(w, r.Receiver.Workload) {
		t.Fatal("projected receiver representation disagrees with raw capture")
	}
	for _, stream := range n.Streams {
		if r.Connections[netip.AddrPortFrom(stream.Remote.Addr(), stream.Remote.Port())] != stream.Local {
			t.Fatal("official projected stream differs from raw receiver")
		}
	}
	t.Logf("OFFICIAL_STL_RECEIVER_CONSUMER_PASS bytes=%d report=%s streams=%d", r.Receiver.Bytes, r.Receiver.ReportSHA256, len(n.Streams))
}
