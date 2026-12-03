package evidence

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestCoordinatedPathReportCorrelation(t *testing.T) {
	bitrate := uint64(1000000)
	payload := uint32(1200)
	d := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "node-a", Address: "192.0.2.1"}, Receiver: protocol.PathEndpoint{Node: "node-b", Address: "192.0.2.2"}, Port: 55231, Protocol: "udp", DurationSeconds: 2, Streams: 1, Bitrate: &bitrate, PayloadBytes: &payload}
	run := protocol.PathRun{ID: "run", PlanID: "plan", WindowSeconds: 20, Directions: []protocol.PathDirection{d}}
	command := func(role string) protocol.Command {
		task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, WindowSeconds: run.WindowSeconds, Direction: d, Role: role}
		return protocol.Command{Version: protocol.Version, ID: task.OperationID(), Node: task.Endpoint().Node, Epoch: "epoch", Actor: "owner", Action: "path_measure", Path: &task}
	}
	send, recv := command("sender"), command("receiver")
	token := protocol.Digest([]byte("receiver"))
	raw := func(role, cookie string, port uint16) []byte {
		local, remote, lp, rp := d.Sender.Address, d.Receiver.Address, uint16(48001), port
		if role == "receiver" {
			local, remote, lp, rp = remote, local, rp, lp
		}
		start := map[string]any{"version": "iperf 3.18", "cookie": cookie, "connected": []any{map[string]any{"local_host": local, "remote_host": remote, "local_port": lp, "remote_port": rp}}, "test_start": map[string]any{"protocol": "UDP", "num_streams": 1, "blksize": 1200, "omit": 0, "duration": 2, "bytes": 0, "blocks": 0, "reverse": 0, "bidir": 0, "target_bitrate": 1000000}}
		if role == "receiver" {
			start["accepted_connection"] = map[string]any{"host": remote}
		} else {
			start["connecting_to"] = map[string]any{"host": remote}
		}
		b, _ := json.Marshal(map[string]any{"start": start, "end": map[string]any{"sum_sent": map[string]any{"sender": true, "bytes": 240000, "seconds": 2}, "sum_received": map[string]any{"sender": false, "bytes": 240000, "seconds": 2, "packets": 200, "lost_packets": 0, "jitter_ms": 0.2}}})
		return b
	}
	attempt := func(role, cookie string, port uint16) protocol.PathAttempt {
		b := raw(role, cookie, port)
		a := protocol.PathAttempt{StartedAt: time.Now(), ObservedAt: time.Now(), Outcome: "completed", Reason: "native_report_captured", Cleanup: "reaped", Process: token, Report: b, ReportSHA256: protocol.Digest(b)}
		if role == "sender" {
			a.Process = protocol.Digest([]byte("sender"))
			a.ReceiverProcess = token
		}
		return a
	}
	sa, ra := attempt("sender", "native-session", d.Port), attempt("receiver", "native-session", d.Port)
	m, err := CorrelatePathReports(send, recv, sa, ra)
	if err != nil || m.Bytes != 240000 || m.GoodputBPS != 960000 {
		t.Fatal(m, err)
	}
	for _, tc := range []struct {
		name string
		a    protocol.PathAttempt
	}{
		{"foreign cookie", attempt("receiver", "other-session", d.Port)},
		{"wrong port", attempt("receiver", "native-session", d.Port+1)},
		{"sender report substitution", attempt("sender", "native-session", d.Port)},
		{"different receiver process", func() protocol.PathAttempt { v := ra; v.Process = protocol.Digest([]byte("other-process")); return v }()},
		{"changed raw report", func() protocol.PathAttempt { v := ra; v.Report = append(append([]byte{}, v.Report...), ' '); return v }()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CorrelatePathReports(send, recv, sa, tc.a); err == nil {
				t.Fatal("foreign or changed capture qualified")
			}
		})
	}
	bad := recv
	copyTask := *recv.Path
	copyTask.Revision++
	bad.Path = &copyTask
	if _, err := CorrelatePathReports(send, bad, sa, ra); err == nil {
		t.Fatal("changed revision qualified")
	}
}
