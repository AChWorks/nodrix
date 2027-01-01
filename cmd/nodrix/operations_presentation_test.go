package main

import (
	"bytes"
	"encoding/json"
	"html"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestOperationEvidencePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	const detail = "failure <not markup>"
	const escapedDetail = "failure &lt;not markup&gt;"
	for _, lang := range []string{"en", "fa"} {
		for _, human := range []bool{false, true} {
			for _, receipt := range []bool{false, true} {
				v := operationalTemplateFixture(lang, "job")
				v.Ops.Job.Receipt.Detail = detail
				const workflow = "/connectivity/connections/workflow/fixture-pair#connection-view-history"
				v.Ops.JobWorkflowURL = workflow
				if !receipt {
					v.Ops.Job.Receipt = nil
				}
				if human {
					v.Human, v.Page = true, "human_job"
					v.HumanView = &panelHumanView{Selected: &controller.HumanAccount{Enabled: true}, Job: v.Ops.Job}
					v.Ops = nil
				}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
					t.Fatalf("%s human=%v receipt=%v: %v", lang, human, receipt, err)
				}
				body := out.String()
				if strings.Contains(body, workflow) == human || !strings.Contains(body, panelText(lang, "ops_rejected_next")) {
					t.Fatalf("wrong workflow visibility or missing next check for human=%v", human)
				}
				if strings.Count(body, `class="status s-rejected"`) != 1 || strings.Contains(body, panelText(lang, "observed")+": "+panelText(lang, "unknown")) {
					t.Fatalf("repeated status or contradictory receipt observation for human=%v", human)
				}
				if !strings.Contains(body, "data-job-evidence") || !strings.Contains(body, panelText(lang, "ops_progress_notice")) {
					t.Fatalf("missing qualified evidence: %s", body)
				}
				if receipt && !human && !strings.Contains(body, escapedDetail) {
					t.Fatalf("%s owner: missing escaped receipt detail", lang)
				}
				if receipt && !human && strings.Contains(body, detail) {
					t.Fatalf("%s owner: unescaped receipt detail", lang)
				}
				if human && (strings.Contains(body, escapedDetail) || strings.Contains(body, detail)) {
					t.Fatalf("%s restricted receipt=%v: private receipt detail exposed", lang, receipt)
				}
				if !receipt && !strings.Contains(body, panelText(lang, "human_no_receipt")) {
					t.Fatal("missing no-receipt explanation")
				}
				if human && strings.Contains(body, `href="/human/nodes/fixture-node"`) {
					t.Fatal("node link exposed without node grant")
				}
			}
		}
	}
}

func TestOperationsListAndTaskChoices(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"operations", "operation_new", "human_jobs"} {
			v := operationalTemplateFixture(lang, page)
			v.Ops.Jobs[0].FinishedAt = &v.Ops.Jobs[0].CreatedAt
			if page == "operation_new" {
				v.Ops.Prepared = nil
			}
			if page == "human_jobs" {
				v.Human = true
				v.HumanView = &panelHumanView{Selected: &controller.HumanAccount{Enabled: true}, Observed: true, Jobs: v.Ops.Jobs}
				v.Ops = nil
			}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
				t.Fatalf("%s %s: %v", lang, page, err)
			}
			body := out.String()
			if page == "operation_new" {
				for _, want := range []string{"native-operation-editor", "/connectivity/connections/new", "/connectivity", "/monitoring/reachability", `action="/operations/preview"`} {
					if !strings.Contains(body, want) {
						t.Errorf("%s missing %s", page, want)
					}
				}
			} else {
				for _, key := range []string{"ui_displayed_operations_help", "ops_recorded_observation", "ops_finished"} {
					if !strings.Contains(body, panelText(lang, key)) {
						t.Errorf("%s missing %s", page, key)
					}
				}
				base := "/operations"
				if page == "human_jobs" {
					base = "/human/jobs"
				}
				if !strings.Contains(body, base+"?state=uncertain") || !strings.Contains(body, `<details><summary aria-label="`+panelText(lang, "operation_id")+" · fixture-op") || !strings.Contains(body, `<bdi dir="ltr" class="mono">fixture-op</bdi>`) {
					t.Errorf("%s missing filter or operation ID disclosure", page)
				}
				if page == "human_jobs" && strings.Contains(body, `href="/human/nodes/fixture-node"`) {
					t.Fatal("node link exposed without node grant")
				}
			}
		}
	}
}

func TestDisplayedJobCountsAndPagination(t *testing.T) {
	jobs := []controller.OperationSummary{{State: "queued"}, {State: "rejected"}, {State: "queued"}}
	got := panelDisplayedJobCounts(jobs)
	if len(got) != 2 || got[1].State != "queued" || got[1].Count != 2 || got[0].State != "rejected" || got[0].Count != 1 {
		t.Fatal(got)
	}
	q := controller.BrowseQuery{Node: "selected-node", State: "rejected", Search: "address", Limit: 25}
	next := nextBrowse(q, "next-cursor")
	for _, want := range []string{"node=selected-node", "state=rejected", "q=address", "cursor=next-cursor"} {
		if !strings.Contains(next, want) {
			t.Fatalf("pagination lost %s: %s", want, next)
		}
	}
}

func TestConsoleOperationSummariesPreserveEvidence(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		var out bytes.Buffer
		c := operatorConsole{out: &out, lang: lang}
		page := controller.BrowsePage[controller.OperationSummary]{Items: []controller.OperationSummary{{ID: "op", Node: "node", Resource: "address:x", Action: "inspect", State: "uncertain", CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}, NextCursor: "next"}
		raw, _ := json.Marshal(page)
		c.operationSummary("jobs", raw)
		if !strings.Contains(out.String(), "2026-01-02T03:04:05Z") || !strings.Contains(out.String(), `"uncertain"`) {
			t.Fatal(out.String())
		}
		out.Reset()
		v := operationalTemplateFixture(lang, "job")
		v.Ops.Job.Receipt.Detail = "error \x1b[31m"
		raw, _ = json.Marshal(v.Ops.Job)
		c.operationSummary("job", raw)
		c.result(raw, nil)
		if strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), `\x1b`) || !strings.Contains(out.String(), `"receipt"`) {
			t.Fatal(out.String())
		}
		out.Reset()
		v.Ops.Job.Receipt = nil
		raw, _ = json.Marshal(v.Ops.Job)
		c.operationSummary("job", raw)
		if !strings.Contains(out.String(), c.tr("No Agent receipt", "رسید Agent")) {
			t.Fatal(out.String())
		}
		out.Reset()
		c.operationSummary("jobs", []byte(`{"items":`))
		if out.Len() != 0 {
			t.Fatal("malformed response received a summary")
		}
	}
}

func TestResourceReferencePreservesFullSelection(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, id := range []string{"stl:edge", "backhaul:transfer-0123456789abcdef0123456789abcdef"} {
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "resource_reference", map[string]string{"lang": lang, "id": id}); err != nil {
				t.Fatal(err)
			}
			body := b.String()
			if !strings.Contains(body, ">"+id+"</bdi>") || strings.Contains(body, "<details") != (len(id) > 30) {
				t.Fatalf("unexpected %s resource disclosure for %s: %s", lang, id, body)
			}
		}
	}
}

func TestOperationFilterAndIssueDirection(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	tile := controller.OverviewConnectionTile{Kind: "workflow", ID: "one", Name: "Shared", Samples: []controller.DeliverySamples{
		{Check: controller.ConnectionCheck{Node: "west", Target: "[2001:db8::1]:8000", State: "delivery_issue", HTTPStatus: 503, ObservedAt: at}},
		{Check: controller.ConnectionCheck{Node: "east", Target: "second", State: "delivery_reply", ObservedAt: at.Add(time.Minute)}},
		{Check: controller.ConnectionCheck{Node: "east", Target: "previous", State: "delivery_issue", ObservedAt: at.Add(-time.Minute)}},
	}}
	if tile.Issue() == nil || tile.Issue().Node != "west" {
		t.Fatal("lost reported direction")
	}
	for _, lang := range []string{"fa", "en"} {
		q := controller.BrowseQuery{Node: "west", Search: "bad & data", State: "attention", Limit: 25}
		for _, page := range []string{"operations", "job"} {
			v := operationalTemplateFixture(lang, page)
			v.Ops.Query = q
			v.Ops.JobFilters = q.Values().Encode()
			v.Ops.Delivery = &controller.BrowsePage[controller.OverviewConnectionTile]{AsOf: at, Items: []controller.OverviewConnectionTile{tile}}
			v.Ops.ReadComplete = true
			v.Ops.Jobs = []controller.OperationSummary{{ID: "exact-record", Action: "inspect", Node: "west", Resource: "frp:test", State: "uncertain"}}
			v.Ops.PathNodeNames = map[string]string{"west": "shared", "east": "shared"}
			var b bytes.Buffer
			if e := tpl.ExecuteTemplate(&b, "panel.html", v); e != nil {
				t.Fatal(e)
			}
			if page == "operations" {
				for _, key := range []string{"west → [2001:db8::1]:8000", "HTTP 503", "exact-record?history=", "shared (west)", "state%3dattention"} {
					if !strings.Contains(strings.ToLower(b.String()), strings.ToLower(key)) {
						t.Errorf("missing %s", key)
					}
				}
			} else if !strings.Contains(html.UnescapeString(b.String()), "/operations?"+v.Ops.JobFilters) {
				t.Errorf("history link lost filters: %s", strings.SplitN(strings.SplitN(b.String(), `class="back-link" href="`, 2)[1], `"`, 2)[0])
			}
		}
	}
}
