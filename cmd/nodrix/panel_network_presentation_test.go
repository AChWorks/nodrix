package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestPathScheduleConfigurationUnavailable(t *testing.T) {
	for _, tc := range []struct {
		failures []string
		want     bool
	}{
		{nil, false},
		{[]string{"backup_schedules: invalid"}, false},
		{[]string{"backup_schedules: invalid", "path_schedules: invalid interval"}, true},
	} {
		if got := pathScheduleConfigUnavailable(tc.failures); got != tc.want {
			t.Errorf("failures %q: got %v, want %v", tc.failures, got, tc.want)
		}
	}
}

func TestNetworkTestPresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		t.Run(lang, func(t *testing.T) {
			page := operationalTemplateFixture(lang, "path_runs")
			page.Ops.PathRuns = []controller.PathRunSummary{{ID: "run-1", Sender: "a", Receiver: "b", Children: 4, Finished: 2}}
			page.Ops.PathNodeNames = map[string]string{"a": "Edge <A>", "b": "West"}
			page.Ops.PathScheduleUnavailable = true
			page.Uncertain = true
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "path_runs", page); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"Edge &lt;A&gt; (a) → West (b)", panelText(lang, "path_anchor_notice"), panelText(lang, "path_schedule_unavailable"), panelText(lang, "path_schedule_generation"), "/monitoring/reachability?node="} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q", want)
				}
			}
			if strings.Contains(out.String(), panelText(lang, "path_schedule_empty")) {
				t.Error("invalid schedule configuration presented as empty")
			}
			page.Ops.PathScheduleUnavailable = false
			out.Reset()
			if err := tpl.ExecuteTemplate(&out, "path_schedules", page); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), panelText(lang, "path_schedule_unavailable")) || strings.Contains(out.String(), panelText(lang, "path_schedule_empty")) {
				t.Error("uncertain generation presented as an empty schedule list")
			}
			page.Uncertain = false
			out.Reset()
			if err := tpl.ExecuteTemplate(&out, "path_schedules", page); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), panelText(lang, "path_schedule_empty")) || strings.Contains(out.String(), panelText(lang, "path_schedule_unavailable")) {
				t.Error("valid empty schedule list not distinguished from unavailable")
			}
			page.Ops.PathSchedules = []panelPathScheduleView{{
				ID: "schedule", Interval: "1h", Paused: true,
				Status:     controller.PathScheduleStatus{State: "paused"},
				Directions: []protocol.PathDirection{{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a"}, Receiver: protocol.PathEndpoint{Node: "b"}}},
			}}
			out.Reset()
			if err := tpl.ExecuteTemplate(&out, "path_schedules", page); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{panelText(lang, "paused"), "Edge &lt;A&gt; (a) → West (b)", "schedule"} {
				if !strings.Contains(out.String(), want) {
					t.Errorf("schedule missing %q", want)
				}
			}
		})
	}
}

func TestNetworkTestNodeSuggestionsAndNamedDirections(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	page := operationalTemplateFixture("en", "path_new")
	page.Ops.Nodes = []protocol.NodeInventory{{Node: "a", Metadata: &protocol.NodeMetadata{Labels: map[string]string{"name": "Edge"}}}}
	var out bytes.Buffer
	if err := tpl.ExecuteTemplate(&out, "path_new", page); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`list="connection-node-list"`, `data-node-options="/connectivity/connections/node-options"`, `id="pick-node_a"`, `id="pick-node_b"`, `<option value="a">Edge</option>`, `name="csrf" value="fixture-csrf"`, panelText("en", "connection_node_suggestions")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
	run := protocol.PathRun{ID: "run", Directions: []protocol.PathDirection{
		{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "a"}, Receiver: protocol.PathEndpoint{Node: "b"}},
		{Direction: "b_to_a", Sender: protocol.PathEndpoint{Node: "b"}, Receiver: protocol.PathEndpoint{Node: "a"}},
	}}
	out.Reset()
	if err := tpl.ExecuteTemplate(&out, "path_named_directions", map[string]any{"lang": "en", "run": run, "names": map[string]string{"a": "Edge"}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Edge (a) → b", "b → Edge (a)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPathComparisonMissingReceiverIsUnknown(t *testing.T) {
	a := &controller.PathRunView{Directions: []controller.PathDirectionResult{{Direction: "a_to_b"}}}
	b := &controller.PathRunView{Directions: []controller.PathDirectionResult{{Direction: "a_to_b"}}}
	got := pathComparisons(a, b)
	if len(got) != 1 || got[0].State != "unknown_parameters" {
		t.Fatalf("missing receiver evidence: %#v", got)
	}
}
