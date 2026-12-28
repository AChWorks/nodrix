package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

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
		Port: 5201, Protocol: "tcp", DurationSeconds: 5, Streams: 1,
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
			for _, want := range []string{`<details open>`, "node-a / eth0", "stl:link #7 / selected-digest", "192.0.2.2:5201", `name="csrf" value="fixture-csrf"`, `name="prepared" value="prepared-exact"`, `name="signature" value="signed-exact"`} {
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
