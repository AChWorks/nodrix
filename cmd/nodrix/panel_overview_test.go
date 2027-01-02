package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestOverviewApplicationEvidence(t *testing.T) {
	rows := []controller.OverviewConnectionTile{
		{Engine: "stl + backhaul", Delivery: "issue", NativeEvidence: []controller.ConnectionListMember{{State: "local_ready"}, {State: "local_ready"}}},
		{Engine: "frp", State: "running", Delivery: "observed", Samples: []controller.DeliverySamples{{Outcomes: []string{"response_issue_observed", "response_observed"}}}},
		{Engine: "frp", Delivery: "observed"},
		{Engine: "stl", Delivery: "stale"},
		{Engine: "backhaul", Delivery: "unmeasured"},
	}
	d := overviewDelivery(rows)
	if d.Total != 5 || d.Ready != 1 || d.NotReady != 4 || d.Failed != 1 || d.Healthy != 1 || d.Degraded != 1 {
		t.Fatalf("counts: %+v", d)
	}
	for i, s := range d.States {
		if s.Count != 1 || s.Stroke != "19.200000 100" || s.Offset != fmt.Sprintf("%.6f", -20*float64(i)-.4) {
			t.Errorf("slice %v", s)
		}
	}
	for _, s := range d.Engines {
		if s.Count != 2 {
			t.Errorf("engine count %v", s)
		}
	}
	if got := overviewDelivery(nil); got.Total != 0 || got.States[0].Stroke != "" {
		t.Fatal("empty overview invented a reading")
	}
}

func TestOverviewRecentOperationsAndLayout(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "overview")
		v.Ops.Jobs = nil
		for i := 0; i < 8; i++ {
			v.Ops.Jobs = append(v.Ops.Jobs, controller.OperationSummary{ID: fmt.Sprintf("action-%d", i), Node: "a&b", Action: "inspect", State: "verified", CurrentWriter: true})
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		initial, more, found := strings.Cut(out.String(), `id="ov-evidence"`)
		if !found || strings.Count(initial, `href="/operations/action-`) != 4 || !strings.Contains(initial, `href="/operations/action-3"`) || !strings.Contains(more, `href="/operations/action-7"`) {
			t.Fatal("expected four recent links and complete detailed records")
		}
		for _, marker := range []string{`data-widget="charts"`, `data-widget="board"`, `data-widget="recent"`, `data-reset-layout`, `class="ov-ring"`, `data-state-jump="degraded"`, `a&amp;b`, `data-engine-jump="stl"`, panelText(lang, "home_ready")} {
			if !strings.Contains(initial, marker) {
				t.Errorf("%s: missing %s", lang, marker)
			}
		}
		if strings.Contains(initial, "ZgotmplZ") {
			t.Fatal("unsafe template value rejected")
		}
	}
}

func TestOverviewInvestigationFollowsTheFailedPath(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	v := panelPresentationFixture("fa", "overview")
	o := v.Ops.MonitoringOverview
	o.ConnectionPreview = []controller.OverviewConnectionTile{
		{Kind: "group", ID: "first", Delivery: "observed"},
		{Kind: "workflow", ID: "second", Delivery: "issue"},
	}
	check := func(dest string) {
		t.Helper()
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(out.String(), "data-overview-findings>")
		notice, _, _ := strings.Cut(rest, "</section>")
		if !ok || !strings.Contains(notice, `class="button" href="`+dest+`"`) {
			t.Fatalf("wrong investigation link: %s", notice)
		}
	}
	check("/monitoring?view=quality&amp;connection=workflow:second")
	o.RecordedFindings = 2
	check("/monitoring?view=quality&amp;connection=workflow:second")
	o.ConnectionPreview = o.ConnectionPreview[:1]
	check("/monitoring?view=incidents&amp;state=active")
}
