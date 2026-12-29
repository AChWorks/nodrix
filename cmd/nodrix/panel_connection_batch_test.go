package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/jackc/pgx/v5"
)

func TestConnectionBatchDraft(t *testing.T) {
	v := connectionFixtureForm()
	v.Add("entry", "192.0.2.11:19943")
	v.Add("backend", "127.0.0.1:18889")
	v.Add("end_port", "")
	v.Set("name", `path "one" & <two>`)
	v.Set("csrf", "test-csrf")
	v.Set("path_action", "add")
	d, editing, _, err := postedConnectionDraft(v, true)
	if err != nil || !editing || len(d.Staged()) != 1 || d.Values.Get("workflow_id") == v.Get("workflow_id") || d.Values.Get("node_b") != v.Get("node_b") || d.Values.Get("credential_a") != "" || strings.Contains(d.Values.Get(stagedPath), "test-csrf") {
		t.Fatal(err, "new path did not isolate draft inputs")
	}
	d.Values.Set("node_a", "another-source")
	d.Values.Set("name", "Second path")
	swapped, err := d.changePath("edit:0")
	if err != nil || swapped.Staged()[0].Get("name") != "Second path" || !reflect.DeepEqual(swapped.Values["entry"], v["entry"]) {
		t.Fatal(err, "swap lost draft")
	}
	if _, err := swapped.batchDraft(); err == nil {
		t.Fatal("metadata-only path accepted")
	}
	for _, action := range []string{"edit:1", "remove:-1", "bad", "remove:invalid"} {
		if _, err := swapped.changePath(action); err == nil {
			t.Fatal(action)
		}
	}
	first, err := swapped.changePath("remove:0")
	if err != nil || first.Values.Has(stagedPath) || first.Values.Get("name") != v.Get("name") {
		t.Fatal("remove changed remaining path")
	}
	d.Values.Set("configured_transfer", "none")
	d.Values.Set("transfer", "frp")
	d.Values.Set("path_action", "discard")
	first, editing, apply, err := postedConnectionDraft(d.Values, true)
	if !editing || apply {
		t.Fatal("discard of unfinished selection must restore the exact previous path")
	}
	if err != nil || first.Values.Has(stagedPath) || first.Values.Get("name") != v.Get("name") {
		t.Fatal("discard lost first path")
	}
}

func TestConnectionPairGroups(t *testing.T) {
	rows := []controller.ConnectionSummary{
		{ID: "first", Nodes: []string{"a", "b"}},
		{ID: "different", Nodes: []string{"c", "b"}},
		{ID: "reversed", Nodes: []string{"b", "a"}},
		{ID: "unpaired"}, {ID: "another"},
	}
	groups := connectionPairGroups(rows)
	if len(groups) != 4 || len(groups[0]) != 2 || groups[0][1].ID != "reversed" || groups[1][0].ID != "different" || rows[1].ID != "different" {
		t.Fatal(groups)
	}
}

func testConnectionBatchPanel(t *testing.T, ctx context.Context, store *controller.Store, client *panelTestClient, base string, nodes []string, human bool) {
	t.Helper()
	role, langPath, port := "owner", "/view-language", "201"
	if human {
		role, langPath, port = "human", "/human/catalog-language", "202"
	}
	makePath := func(id, offset string) url.Values {
		fields := connectionFixtureForm()
		fields.Set("workflow_id", "batch-"+role+"-"+id)
		fields.Set("name", role+" "+id)
		fields.Set("node_a", nodes[0])
		fields.Set("node_b", nodes[1])
		fields.Set("connectivity", "direct")
		fields.Set("server_side", "a")
		fields.Set("control_port", port+offset+"1")
		fields.Set("entry", "192.0.2.11:"+port+offset+"2")
		return fields
	}
	first := makePath("first", "0")
	first.Set("path_action", "add")
	raw, _ := client.post(base+"/preview?lang=en", first, 200)
	requirePanelText(t, raw, "data-staged-paths")
	requirePanelText(t, raw, role+" first")
	second := makePath("second", "1")
	second.Set(stagedPath, opsValue(t, raw, stagedPath))
	second.Set("control_port", first.Get("control_port"))
	status := 422
	if human {
		status = 400
	}
	rejected, _ := client.post(base+"/preview?lang=en", second, status)
	requirePanelText(t, rejected, panelText("en", "connection_bind_conflict"))
	requirePanelText(t, rejected, "data-staged-paths")
	second.Set("control_port", port+"11")
	review, _ := client.post(base+"/preview?lang=en", second, 200)
	if human {
		requirePanelText(t, review, panelText("en", "connection_batch_incomplete"))
	}
	if bytes.Count(review, []byte("data-path-review")) != 2 {
		t.Fatal("review lost a path")
	}
	back := backEditValues(t, review, base)
	if back.Get(stagedPath) != second.Get(stagedPath) || back.Has("prepared") {
		t.Fatal("review back lost a path or carried authority")
	}
	edit, _ := client.post(base+"/preview", back, 200)
	requirePanelText(t, edit, "data-staged-paths")
	requirePanelText(t, edit, role+" first")
	requirePanelText(t, edit, role+" second")
	translated, _ := client.post(langPath+"?lang=fa", humanCatalogViewValues(t, review), 200)
	form := url.Values{"prepared": {opsValue(t, translated, "prepared")}, "signature": {opsValue(t, translated, "signature")}, "batch": {opsValue(t, translated, "batch")}, "confirm": {"yes"}}
	if human {
		form.Set("review_revision", opsValue(t, translated, "review_revision"))
	}
	var batch controller.CreationBatchReview
	if json.Unmarshal([]byte(form.Get("prepared")), &batch) != nil || len(batch.Paths) != 2 {
		t.Fatal("incorrect batch")
	}
	form.Set("prepared", form.Get("prepared")+" ")
	client.post(base+"/confirm", form, 422)
	for _, p := range batch.Paths {
		if _, err := store.ReadCreationPlan(ctx, p.Plan.WorkflowID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("tampering caused write", err)
		}
	}
	form.Set("prepared", opsValue(t, review, "prepared"))
	for range 2 {
		results, _ := client.post(base+"/confirm", form, 200)
		if bytes.Count(results, []byte(`data-path-result="confirmed"`)) != 2 {
			t.Fatal("missing confirmation")
		}
		for _, p := range batch.Paths {
			if _, err := store.ReadCreationPlan(ctx, p.Plan.WorkflowID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestConnectionBatchPartialRetry(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, human := range []bool{false, true} {
		s := panelSession{ViewKey: "fixture-signing-key"}
		d := &panelConnectionDraft{}
		view := panelPage{Lang: "en", Human: human, Page: "connection_new", Ops: &panelOperations{ConnectionDraft: d}}
		if human {
			s.Human = &controller.HumanAccessSession{}
			view.HumanView = &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}
		}
		var batch controller.CreationBatchReview
		var result controller.CreationBatchResult
		for _, state := range []string{"confirmed", "unknown", "failed", "skipped"} {
			id := "path-" + state
			path := controller.CreationOwnerReview{InventoryIncomplete: true, ExistingResource: true, AddressOverlap: true}
			path.Plan.WorkflowID = id
			path.Plan.Name = "same display name"
			batch.Paths = append(batch.Paths, path)
			result.Paths = append(result.Paths, controller.CreationPathResult{WorkflowID: id, State: state})
		}
		if err = d.prepareBatch(batch, s, "revision"); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err = tpl.ExecuteTemplate(&buf, "panel.html", view); err != nil {
			t.Fatal(err)
		}
		for _, warning := range []string{"connection_batch_existing", "connection_batch_overlap", "connection_batch_incomplete"} {
			requirePanelText(t, buf.Bytes(), panelText("en", warning))
		}
		d.setBatchResult(&result, s)
		buf.Reset()
		if err = tpl.ExecuteTemplate(&buf, "panel.html", view); err != nil {
			t.Fatal(err)
		}
		if len(d.Retries) != 2 || strings.Count(buf.String(), panelText("en", "connection_batch_retry")) != 2 {
			t.Fatal("wrong set of retries")
		}
		for _, i := range []int{2, 3} {
			retry := d.Retries[i]
			sub := &panelConnectionDraft{Raw: retry.Raw, Signature: retry.Signature, ReviewRevision: d.ReviewRevision}
			if !sub.verifyBatch(s) || len(sub.Batch.Paths) != 1 || sub.Batch.Paths[0].Plan.WorkflowID != result.Paths[i].WorkflowID {
				t.Fatal("retry included the wrong path")
			}
			sub.Raw = d.Raw
			if sub.verifyBatch(s) {
				t.Fatal("retry proof accepted full envelope")
			}
		}
	}
}
