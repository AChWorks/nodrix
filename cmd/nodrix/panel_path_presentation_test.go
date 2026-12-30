package main

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPathReadingsRespectDirectionAndZero(t *testing.T) {
	match := controller.PathRunDirectionSummary{Direction: "a_to_b", Sender: "a", Receiver: "b", Workload: "tcp"}
	rows := []controller.PathRunSummary{
		{ID: "old", Matches: []controller.PathRunDirectionSummary{match}},
		{ID: "new", Matches: []controller.PathRunDirectionSummary{match}},
		{ID: "pending", Matches: []controller.PathRunDirectionSummary{match}},
	}
	current := &evidence.ReceiverMeasurement{CapturedAt: time.Unix(2, 0)}
	readings := latestPathReadings(rows, map[string][]controller.PathDirectionResult{
		"old":     {{Direction: match.Direction, State: "observed", Receiver: &evidence.ReceiverMeasurement{GoodputBPS: 500, CapturedAt: time.Unix(1, 0)}}},
		"new":     {{Direction: match.Direction, State: "observed", Receiver: current}, {Direction: "b_to_a", State: "observed", Receiver: current}},
		"pending": {{Direction: match.Direction, State: "pending"}},
	})
	if len(readings) != 1 || readings[0].ID != "new" || readings[0].Reading != current || panelBitrate(current.GoodputBPS) != "0 bit/s" || panelBitrate(2e6) != "2 Mbit/s" {
		t.Fatal(readings)
	}
}

func TestPathReviewAndChildReceipts(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	direction := protocol.PathDirection{
		Direction: "a_to_b",
		Sender: protocol.PathEndpoint{Node: "node-a", Address: "192.0.2.1", Interface: "eth0",
			Dependencies: []protocol.ProbeDependency{{Node: "node-a", Resource: "stl:link", Fence: 7, SpecSHA256: "selected-digest"}}},
		Receiver: protocol.PathEndpoint{Node: "node-b", Address: "192.0.2.2"},
		Port:     5201, Protocol: "tcp", DurationSeconds: 5, Streams: 1,
	}
	run := protocol.PathRun{ID: "run-1", PlanID: "plan-1", Revision: 1, WindowSeconds: 30, Directions: []protocol.PathDirection{direction}}
	task := &protocol.PathTask{Direction: direction, Role: "sender"}
	view := controller.PathRunView{Intent: run, Children: []controller.PathRunChild{
		{Job: controller.Job{Command: protocol.Command{ID: "child-failed", Node: "node-a", Path: task}, State: "rejected", Receipt: &protocol.Receipt{State: "rejected", Detail: "listener <failed>"}}},
		{Job: controller.Job{Command: protocol.Command{ID: "child-pending", Node: "node-b", Path: &protocol.PathTask{Direction: direction, Role: "receiver"}}, State: "queued"}},
	}}
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang, func(t *testing.T) {
			page := operationalTemplateFixture(lang, "path_new")
			page.Ops.PathPrepared = &controller.PreparedPathRun{Intent: run}
			page.Ops.PreparedJSON, page.Ops.Signature = "prepared-exact", "signed-exact"
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "path_new", page); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`<details open>`, "node-a / eth0 → node-b</bdi>", "stl:link #7 / selected-digest", "192.0.2.2:5201", `name="csrf" value="fixture-csrf"`, `name="prepared" value="prepared-exact"`, `name="signature" value="signed-exact"`} {
				if !strings.Contains(b.String(), want) {
					t.Errorf("review missing %q", want)
				}
			}
			b.Reset()
			if err := tpl.ExecuteTemplate(&b, "path_children", map[string]any{"lang": lang, "view": view}); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"child-failed", "child-pending", "listener &lt;failed&gt;", panelText(lang, "receipt"), panelText(lang, "unknown")} {
				if !strings.Contains(b.String(), want) {
					t.Errorf("children missing %q", want)
				}
			}
			if strings.Contains(b.String(), "listener <failed>") {
				t.Error("receipt detail was not escaped")
			}
		})
	}
}

func TestRepeatReverseWorkloadKeepsScopeAndNewIdentity(t *testing.T) {
	rate := uint64(0)
	d := protocol.PathDirection{Direction: "b_to_a", Protocol: "tcp", Port: 5012, DurationSeconds: 4, Streams: 2, Bitrate: &rate,
		Sender:   protocol.PathEndpoint{Node: "two", Address: "192.0.2.2", Interface: "eth1"},
		Receiver: protocol.PathEndpoint{Node: "one", Address: "192.0.2.1"},
		Service:  &protocol.PathService{Entry: "192.0.2.3:1234", ConnectorRole: "receiver"}}
	run := protocol.PathRun{ID: "old", PlanID: "old-plan", Revision: 9, WindowSeconds: 15, Directions: []protocol.PathDirection{d}}
	fields := map[string]string{"run_id": "new", "plan_id": "new-plan", "revision": "1", "r_rate": "1000"}
	repeatPathForm(fields, run)
	if fields["node_a"] != "one" || fields["node_b"] != "two" || fields["mode"] != "reverse" {
		t.Fatal(fields)
	}
	got, err := parseNativePathForm(context.Background(), fields, nil)
	if err != nil || got.ID != "new" || got.PlanID != "new-plan" || got.Revision != 1 || !reflect.DeepEqual(got.Directions, run.Directions) {
		t.Fatalf("repeat %+v %v", got, err)
	}
	run.Directions[0].Bitrate = nil
	run.Directions[0].Receiver.Dependencies = []protocol.ProbeDependency{{Resource: "stl:one"}, {Resource: "address:two"}}
	repeatPathForm(fields, run)
	if fields["r_rate"] != "" || fields["r_receiver_deps"] != "stl:one address:two" {
		t.Fatal(fields)
	}
}

func TestPathTrendDirectionAndGaps(t *testing.T) {
	m := controller.PathRunDirectionSummary{Sender: "edge", Receiver: "origin", Direction: "a_to_b", Workload: "tcp"}
	var runs []controller.PathRunSummary
	one, zero, mss := uint64(1), uint64(0), uint64(1460)
	var z8 uint8
	var zf float64
	w := evidence.IPerfWorkload{Version: "iperf 3.18", Protocol: "TCP", Streams: &one, BlockSize: &one, OmitSeconds: &zf, DurationSeconds: &zf, TargetBytes: &zero, TargetBlocks: &zero, Reverse: &z8, Bidir: &z8, TOS: &z8, TargetBitrate: &zero, FQRate: &zero, SocketBuffer: &zero, TCPMSSDefault: &mss}
	results := map[string][]controller.PathDirectionResult{}
	for _, id := range []string{"new", "unrelated", "middle", "old"} {
		runs = append(runs, controller.PathRunSummary{ID: id, Matches: []controller.PathRunDirectionSummary{m}})
		group := "selected"
		if id == "unrelated" {
			group = "other"
		}
		results[id] = []controller.PathDirectionResult{
			{Direction: "a_to_b", State: "observed", Receiver: &evidence.ReceiverMeasurement{RunID: id, ReportSHA256: id, Workload: w}, SenderMeanRTTUS: 700, RTTGroup: group},
			{Direction: "b_to_a", State: "observed", Receiver: &evidence.ReceiverMeasurement{}, SenderMeanRTTUS: 800, RTTGroup: "reverse"},
		}
	}
	trends := pathLatencyHistory(runs, results)
	if len(trends) != 1 || len(trends[0].Samples) != 3 || trends[0].High != 700 || pathRTT(700) != "0.700 ms" || pathRTT(0) != "—" {
		t.Fatal(trends)
	}
	points := trends[0].Samples
	if points[0].ID != "old" || !points[0].Join || points[1].Join || points[2].ID != "new" {
		t.Fatal(points)
	}
	other := uint64(1360)
	old := results["old"][0].Receiver
	old.Workload.TCPMSSDefault = &other
	if got := pathLatencyHistory(runs, results)[0].Samples; len(got) != 2 || got[0].Join {
		t.Fatal("changed receiver MSS", got)
	}
	old.Workload = w
	old.Workload.Version = "iperf 3.19"
	if got := pathLatencyHistory(runs, results)[0].Samples; len(got) != 2 {
		t.Fatal("changed receiver version", got)
	}
	old.Workload = w
	results["middle"][0].Receiver.Workload.TCPMSSDefault = &zero
	if got := pathLatencyHistory(runs, results)[0].Samples; len(got) != 3 || got[0].Join {
		t.Fatal("unknown receiver MSS", got)
	}
	jitter := 0.4265260220935513
	if pathJitter(&jitter) != "0.4265 ms" || pathJitter(nil) != "—" {
		t.Fatal("jitter precision")
	}
	packets, lost := uint64(200), uint64(0)
	reading := &evidence.ReceiverMeasurement{Packets: &packets, LostPackets: &lost}
	if pathLoss(reading) != "0%" || pathLoss(nil) != "—" {
		t.Fatal("missing or zero loss")
	}
	lost = 1
	if pathLoss(reading) != "0.5%" {
		t.Fatal(pathLoss(reading))
	}
	packets = 0
	if pathLoss(reading) != "—" {
		t.Fatal("undefined denominator")
	}
}

func TestPathGoodputUnitRounding(t *testing.T) {
	for rate, want := range map[float64]string{999499: "999 kbit/s", 999500: "1 Mbit/s", 999995: "1 Mbit/s", 1000000: "1 Mbit/s", 1049000: "1.05 Mbit/s", 999900000: "1 Gbit/s"} {
		if got := panelBitrate(rate); got != want {
			t.Errorf("%g: got %s, want %s", rate, got, want)
		}
	}
}
