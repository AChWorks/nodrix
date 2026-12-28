package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func humanConnectionConfirmValues(t *testing.T, raw []byte) url.Values {
	t.Helper()
	return url.Values{"prepared": {opsValue(t, raw, "prepared")}, "signature": {opsValue(t, raw, "signature")}, "review_revision": {opsValue(t, raw, "review_revision")}, "confirm": {"yes"}}
}

func TestHumanConnectionTemplate(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, method := range []string{"direct", "existing", "new"} {
			for _, transfer := range []string{"none", "backhaul:tcp", "frp"} {
				values := connectionFixtureForm()
				values.Set("connectivity", method)
				values.Set("transfer", transfer)
				v := panelPage{Human: true, Page: "connection_new", Lang: lang, CSRF: "fixture", HumanView: &panelHumanView{CanConnectionNew: true, Selected: &controller.HumanAccount{ID: "fixture"}}, Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(values)}}
				var out bytes.Buffer
				if err := tpl.ExecuteTemplate(&out, "panel.html", v); err != nil {
					t.Fatal(lang, method, transfer, err)
				}
				requirePanelText(t, out.Bytes(), `action="/human/connections/preview"`)
				excludeConnectionText(t, out.Bytes(), `action="/connectivity/connections/`)
			}
		}
	}
}

func testHumanConnectionWorkflows(t *testing.T, ctx context.Context, store *controller.Store, login func(string) *panelTestClient, setGrants func(string, []controller.AccessGrant)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	nodes := []string{"fixture-human-create-a", "fixture-human-create-b"}
	const epoch = "human-panel-fixture"
	for _, node := range nodes {
		secret := strings.Repeat("private-synthetic-pair-", 3)
		cert := protocol.Digest([]byte(node))
		must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := store.Inventory(ctx, node)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
	}
	var creationGrants []controller.AccessGrant
	for _, node := range nodes {
		for _, op := range []string{"creation_pair_preview", "creation_confirm", "creation_correction_preview"} {
			creationGrants = append(creationGrants, controller.AccessGrant{Operation: op, Node: node, Resource: "*", Action: "ensure"})
		}
	}
	const creator = "operator-create-only"
	setGrants(creator, creationGrants)
	publishConnectionPlanningFixture(t, ctx, store, epoch, nodes[0], "192.0.2.71/24")
	publishConnectionPlanningFixture(t, ctx, store, epoch, nodes[1], "192.0.2.72/24")
	otherGrants := append([]controller.AccessGrant{}, creationGrants...)
	otherGrants = append(otherGrants, controller.AccessGrant{Operation: "capabilities", Node: nodes[0], Resource: "*"})
	setGrants("operator-other-create", otherGrants)
	p, other := login(creator), login("operator-other-create")
	const base = "/human/connections"
	raw := p.get(base+"/new?lang=en", 200)
	requirePanelText(t, raw, `action="/human/connections/new"`)
	excludeConnectionText(t, raw, "fixture-node-a", "fixture-human-create-a")
	p.get(base+"/node-options", 403) // advisory read is not required for native creation
	p.get(base, 403)
	values := connectionFixtureForm()
	values.Set("workflow_id", "human-create-workflow")
	values.Set("node_a", nodes[0])
	values.Set("node_b", nodes[1])
	query := url.Values{"node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "workflow_id": {"human-create-workflow"}, "lang": {"en"}}
	raw = p.get(base+"/new?"+query.Encode(), 200)
	excludeConnectionText(t, raw, "192.0.2.71", "192.0.2.72")
	requirePanelText(t, raw, panelText("en", "connection_profile_unknown"))
	excludeConnectionText(t, raw, panelText("en", "connection_profile_matches"))
	one := other.get(base+"/new?"+query.Encode(), 200)
	requirePanelText(t, one, "192.0.2.71")
	excludeConnectionText(t, one, "192.0.2.72")
	requirePanelText(t, one, panelText("en", "connection_profile_unknown"))
	excludeConnectionText(t, one, panelText("en", "connection_profile_matches"))
	if opsValue(t, one, "prefix_a") != "" || opsValue(t, one, "control_port") != "" {
		t.Fatal("missing peer capability invented complete proposal")
	}
	otherGrants = append(otherGrants, controller.AccessGrant{Operation: "capabilities", Node: nodes[1], Resource: "*"})
	setGrants("operator-other-create", otherGrants)
	other = login("operator-other-create")
	both := other.get(base+"/new?"+query.Encode(), 200)
	for _, text := range []string{panelText("en", "connection_profile_matches"), "STL: IPIP", "Reported at both endpoints", `value="gre" selected`} {
		requirePanelText(t, both, text)
	}
	if opsValue(t, both, "underlay_a") != "192.0.2.71" || opsValue(t, both, "underlay_b") != "192.0.2.72" || opsValue(t, both, "prefix_a") == "" || opsValue(t, both, "control_port") == "" {
		t.Fatal("authorized two-node proposal unavailable")
	}
	t.Log("HUMAN_CONNECTION_SUGGESTION_SCOPE_PASS")
	change := url.Values{}
	for k, val := range query {
		change[k] = append([]string(nil), val...)
	}
	for _, k := range connectionSelectionFields {
		change.Set("configured_"+k, opsValue(t, both, "configured_"+k))
	}
	for _, k := range []string{"underlay_a", "underlay_b", "prefix_a", "prefix_b", "control_port"} {
		change.Set(k, opsValue(t, both, k))
		change.Set("suggested_"+k, opsValue(t, both, "suggested_"+k))
	}
	change.Set("name", "Human preserved draft")
	change.Set("connectivity", "direct")
	change.Set("control_port", "19942")
	updated, _ := other.post(base+"/suggest?lang=en", change, 200)
	for _, text := range []string{"Selection updated.", "Human preserved draft", "192.0.2.71", "192.0.2.72"} {
		requirePanelText(t, updated, text)
	}
	if opsValue(t, updated, "control_port") != "19942" || bytes.Contains(updated, []byte("name=\"prepared\"")) || bytes.Contains(updated, []byte("name=\"prefix_a\"")) {
		t.Fatal("human reconfiguration lost manual setting or retained stale controls")
	}
	t.Log("HUMAN_CONNECTION_RECONFIGURE_PG_PASS")

	requirePanelText(t, raw, "Some inventory or capabilities could not be read.")
	excludeConnectionText(t, raw, "fixture-node-a", "fixture-node-b")
	raw, _ = p.post(base+"/preview?lang=en", values, 200)
	var review controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, raw, "prepared")), &review))
	if review.Plan.Actor != "human:"+creator || review.Plan.HumanAuthority == nil || len(review.Plan.Stages) != 2 {
		t.Fatal("incorrect human reviewed plan")
	}
	form := humanConnectionConfirmValues(t, raw)
	view := humanCatalogViewValues(t, raw)
	fa, _ := p.post("/human/catalog-language?lang=fa", view, 200)
	requirePanelText(t, fa, `lang="fa" dir="rtl"`)
	if opsValue(t, fa, "prepared") != form.Get("prepared") || opsValue(t, fa, "signature") != form.Get("signature") {
		t.Fatal("locale switch changed review")
	}
	other.post("/human/catalog-language?lang=en", view, 400)
	noJob := func(id string) {
		t.Helper()
		if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected admitted effect", id, err)
		}
	}
	for _, stage := range review.Plan.Stages {
		for _, c := range stage.Commands {
			noJob(c.ID)
		}
	}
	tampered := url.Values{"prepared": {form.Get("prepared") + " "}, "signature": form["signature"], "review_revision": form["review_revision"], "confirm": {"yes"}}
	p.post(base+"/confirm", tampered, 422)
	other.post(base+"/confirm", form, 422)
	unconfirmed := url.Values{"prepared": form["prepared"], "signature": form["signature"], "review_revision": form["review_revision"]}
	p.post(base+"/confirm", unconfirmed, 422)
	var withoutConfirm []controller.AccessGrant
	for _, g := range creationGrants {
		if g.Operation != "creation_confirm" {
			withoutConfirm = append(withoutConfirm, g)
		}
	}
	setGrants(creator, withoutConfirm)
	denied, _ := p.post(base+"/confirm", form, 403)
	excludeConnectionText(t, denied, `name="prepared"`, "human-create-workflow")
	for _, c := range review.Plan.Stages[0].Commands {
		noJob(c.ID)
	}
	// Scope edits alone do not introduce an extra signature/admission
	// restriction. The same current authorized principal may confirm.
	setGrants(creator, creationGrants)
	receipt, _ := p.post(base+"/confirm?lang=en", form, 200)
	requirePanelText(t, receipt, "Connection confirmed and admitted.")
	requirePanelText(t, receipt, "human-create-workflow / 1")
	p.post(base+"/confirm", form, 200)
	p.get(base+"/workflow/human-create-workflow", 403)
	for _, c := range review.Plan.Stages[0].Commands {
		job, err := store.Job(ctx, c.ID)
		must(err)
		if job.State != "queued" {
			t.Fatal("incorrect admitted job")
		}
	}
	for _, c := range review.Plan.Stages[1].Commands {
		noJob(c.ID)
	}
	p.post("/logout", nil, 303)
	// Only synthetic receipt fixtures, no native adapter or data-plane.
	for _, c := range review.Plan.Stages[0].Commands {
		inv, err := store.Inventory(ctx, c.Node)
		must(err)
		polled, err := store.Poll(ctx, c.Node, protocol.PollRequest{Version: protocol.Version, Node: c.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(polled.Commands) != 1 || polled.Commands[0].ID != c.ID {
			t.Fatal("unexpected synthetic stage admission")
		}
		receipt := protocol.NewReceipt(polled.Commands[0], "verified", "synthetic retained effect")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, c.Node, receipt))
	}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); store.RunCreationPlans(worker, nil, "fixture-owner", 3*time.Second) }()
	deadline := time.Now().Add(6 * time.Second)
	for {
		if j, e := store.Job(ctx, review.Plan.Stages[1].Commands[0].ID); e == nil && j.State == "queued" {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("confirmed human workflow did not continue after logout")
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-done
	retained, err := store.ReadCreationPlan(ctx, review.Plan.WorkflowID)
	must(err)
	if retained.History.Revision != 2 || retained.Plan.Revision != 1 {
		t.Fatal("unexpected durable continuation")
	}
	t.Log("HUMAN_CONNECTION_EXACT_CONFIRM_LOGOUT_CONTINUATION_PASS")

	// A settled partial stage can be explicitly reviewed again, without
	// repeating an already successful sibling or changing its fingerprint.
	var good, bad protocol.Command
	for i, c := range review.Plan.Stages[1].Commands {
		inv, err := store.Inventory(ctx, c.Node)
		must(err)
		polled, err := store.Poll(ctx, c.Node, protocol.PollRequest{Version: protocol.Version, Node: c.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(polled.Commands) != 1 || polled.Commands[0].ID != c.ID {
			t.Fatal("unexpected synthetic transfer admission")
		}
		state := "verified"
		if i == 0 {
			good = c
		} else {
			bad, state = c, "rejected"
		}
		r := protocol.NewReceipt(polled.Commands[0], state, "synthetic transfer result")
		if state == "verified" {
			r.Observed = "present"
		}
		must(store.AcceptReceipt(ctx, c.Node, r))
	}
	if good.ID == "" || bad.ID == "" {
		t.Fatal("expected two transfer members")
	}
	retained, err = store.ReadCreationPlan(ctx, review.Plan.WorkflowID)
	must(err)
	if retained.Progress.State != "partial" {
		t.Fatal("expected settled partial stage", retained.Progress)
	}
	readGrants := append([]controller.AccessGrant{}, creationGrants...)
	for _, node := range nodes {
		for _, op := range []string{"connection_detail", "creation_status", "connection_save"} {
			readGrants = append(readGrants, controller.AccessGrant{Operation: op, Node: node, Resource: "*"})
		}
	}
	setGrants(creator, readGrants)
	p = login(creator)
	detail := p.get(base+"/workflow/"+review.Plan.WorkflowID+"?lang=en", 200)
	requirePanelText(t, detail, `action="/human/connections/correction"`)
	requirePanelText(t, detail, "Rename connection")
	rename := url.Values{"kind": {"workflow"}, "id": {review.Plan.WorkflowID}, "writer_generation": {review.Plan.WriterGeneration}, "expected_revision": {"0"}, "name": {"Human renamed connection"}, "confirm": {"yes"}}
	_, location := p.post(base+"/group/save?lang=en", rename, 303)
	if !strings.Contains(location, "/workflow/"+review.Plan.WorkflowID) {
		t.Fatal(location)
	}
	detail = p.get(base+"/workflow/"+review.Plan.WorkflowID+"?lang=en", 200)
	requirePanelText(t, detail, "Human renamed connection")
	t.Log("HUMAN_CONNECTION_RENAME_PASS")
	correction := url.Values{"workflow_id": {review.Plan.WorkflowID}, "plan_revision": {"1"}, "stage_revision": {"2"}, "retry": {bad.ID}}
	requirePanelText(t, detail, "Advanced dependency correction")
	requirePanelText(t, detail, `name="dependency_after"`)
	stage := retained.Plan.Stages[1]
	if len(stage.Dependencies) == 0 {
		t.Fatal("missing retained dependency fixture")
	}
	before := stage.Dependencies[0]
	// Refresh the same exact native resource using a synthetic verified
	// receipt. A correction must select the new retained identity explicitly.
	original, err := store.Job(ctx, before.OperationID)
	must(err)
	refreshID := "human-connection-refresh-dependency"
	must(store.Enqueue(ctx, protocol.Command{ID: refreshID, Node: before.Node, Action: "ensure", Resource: original.Command.Resource}, "fixture-owner"))
	inv, err := store.Inventory(ctx, before.Node)
	must(err)
	refreshed, err := store.Poll(ctx, before.Node, protocol.PollRequest{Version: protocol.Version, Node: before.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
	must(err)
	if len(refreshed.Commands) != 1 || refreshed.Commands[0].ID != refreshID {
		t.Fatal("missing synthetic dependency refresh")
	}
	refreshReceipt := protocol.NewReceipt(refreshed.Commands[0], "verified", "synthetic refreshed dependency")
	refreshReceipt.Observed = "present"
	must(store.AcceptReceipt(ctx, before.Node, refreshReceipt))
	after := before
	after.OperationID, after.Fence = refreshID, refreshed.Commands[0].Fence
	after.Epoch, after.WriterGeneration = refreshed.Commands[0].Epoch, refreshed.Commands[0].WriterGeneration
	detail = p.get(base+"/workflow/"+review.Plan.WorkflowID+"?lang=en", 200)
	requirePanelText(t, detail, refreshID)
	correction.Set("dependency_stage", stage.ID)
	correction.Set("dependency_before", selectionJSON(before))
	correction.Set("dependency_after", selectionJSON(after))
	fieldName := correctionFieldName(bad.ID, "tunnel", 0)
	requirePanelText(t, detail, fieldName)
	correction.Set("correction_view", opsValue(t, detail, "correction_view"))
	correction.Set("correction_signature", opsValue(t, detail, "correction_signature"))
	excludeConnectionText(t, detail, correctionFieldPrefix+good.ID+".")
	correction.Set(fieldName, "invalid-endpoint")
	invalid, _ := p.post(base+"/correction?lang=en", correction, 422)
	requirePanelText(t, invalid, fieldName)
	requirePanelText(t, invalid, "invalid-endpoint")
	requirePanelText(t, invalid, "Correct endpoint settings")
	noJob("correction-" + protocol.Digest([]byte(review.Plan.WorkflowID+"\x002\x00"+bad.ID)))
	correction.Set(fieldName, "10.211.0.1:29941")
	foreign := url.Values{}
	for k, vs := range correction {
		if !strings.HasPrefix(k, correctionFieldPrefix) {
			foreign[k] = vs
		}
	}
	other.post(base+"/correction", foreign, 403)
	other.post(base+"/correction", correction, 422)
	raw, _ = p.post(base+"/correction?lang=en", correction, 200)
	var retry controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, raw, "prepared")), &retry))
	if len(retry.RetainedJobs) != 1 || retry.RetainedJobs[good.ID] != "verified" {
		t.Fatal("review did not distinguish the exact retained member", retry.RetainedJobs)
	}
	requirePanelText(t, raw, panelText("en", "connection_review_retained_verified"))
	if len(retry.Plan.Stages) != 1 || len(retry.Plan.Stages[0].Commands) != 2 {
		t.Fatal("unexpected retry plan")
	}
	if retry.Plan.Stages[0].Dependencies[0] != after {
		t.Fatal("explicit dependency replacement was not retained", retry.Plan.Stages[0].Dependencies)
	}
	var retryID string
	for _, c := range retry.Plan.Stages[0].Commands {
		if c.Node == good.Node {
			if c.Fingerprint() != good.Fingerprint() {
				t.Fatal("successful sibling changed")
			}
		} else {
			if c.ID == bad.ID || c.Resource.Key() != bad.Resource.Key() || c.Resource.Backhaul.Tunnel != "10.211.0.1:29941" {
				t.Fatal("failed member identity not renewed or typed field edit lost")
			}
			want := bad.Resource
			b := *want.Backhaul
			b.Tunnel = "10.211.0.1:29941"
			want.Backhaul = &b
			a, _ := json.Marshal(c.Resource)
			bb, _ := json.Marshal(want)
			if string(a) != string(bb) {
				t.Fatal("unselected native settings changed")
			}
			retryID = c.ID
			noJob(c.ID)
		}
	}
	if retryID == "" {
		t.Fatal("retry member missing")
	}
	p.post(base+"/confirm", humanConnectionConfirmValues(t, raw), 303)
	retained, err = store.ReadCreationPlan(ctx, review.Plan.WorkflowID)
	must(err)
	if retained.Plan.Revision != 2 || retained.History.Revision != 3 {
		t.Fatal("correction did not advance exact revision")
	}
	for id, state := range map[string]string{good.ID: "verified", bad.ID: "rejected", retryID: "queued"} {
		j, err := store.Job(ctx, id)
		must(err)
		if j.State != state {
			t.Fatal("unexpected retained job", id, j.State)
		}
	}
	t.Log("HUMAN_CONNECTION_TYPED_FIELD_CORRECTION_PASS")
	t.Log("HUMAN_CONNECTION_SELECTIVE_CORRECTION_PASS")
	t.Log("HUMAN_CONNECTION_EXACT_DEPENDENCY_CORRECTION_PASS")

	// Independent logical save without list/detail or native creation
	// permission. Both pair participants are checked by the existing store.
	const saveOnly = "operator-connection-save"
	const group = "human-save-only-connection"
	var saveGrants []controller.AccessGrant
	for _, node := range nodes {
		saveGrants = append(saveGrants, controller.AccessGrant{Operation: "connection_save", Node: node, Resource: "connection:" + group})
	}
	setGrants(saveOnly, saveGrants)
	g := login(saveOnly)
	g.get(base+"/new", 200)
	g.get(base, 403)
	g.get(base+"/group/"+group, 403)
	direct := url.Values{"workflow_id": {group}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"direct"}, "transfer": {"none"}, "name": {"Synthetic direct association"}}
	draft, _ := g.post(base+"/preview?lang=en", direct, 200)
	requirePanelText(t, draft, `action="/human/connections/group/save"`)
	input := url.Values{"id": {group}, "writer_generation": {opsValue(t, draft, "writer_generation")}, "expected_revision": {"0"}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "name": {"Synthetic direct association"}, "confirm": {"yes"}}
	saved, _ := g.post(base+"/group/save?lang=en", input, 200)
	requirePanelText(t, saved, group+" / 1")
	g.post(base+"/group/save", input, 200)
	input.Set("expected_revision", "1")
	input.Set("name", "Synthetic retired association")
	input.Set("retired", "yes")
	saved, _ = g.post(base+"/group/save?lang=en", input, 200)
	requirePanelText(t, saved, group+" / 2")
	input.Set("name", "Stale submitted association")
	conflict, _ := g.post(base+"/group/save?lang=en", input, 409)
	requirePanelText(t, conflict, "Stale submitted association")
	fa, _ = g.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, conflict), 409)
	requirePanelText(t, fa, "Stale submitted association")
	requirePanelText(t, fa, `name="expected_revision" value="1"`)
	groupDetail, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: group})
	must(err)
	if groupDetail.Group == nil || groupDetail.Group.Revision != 2 || !groupDetail.Group.Retired || len(groupDetail.Group.Members) != 0 || groupDetail.Group.UpdatedBy != "human:"+saveOnly {
		t.Fatal("logical save readback mismatch")
	}
	input.Set("expected_revision", "2")
	input.Set("node_b", "fixture-node-b")
	g.post(base+"/group/save", input, 403)
	g.get(base+"/group/"+group, 403)
	t.Log("HUMAN_CONNECTION_SAVE_ONLY_RECEIPT_DRAFT_PASS")

	// Exercise the same signed protected review with exact per-resource
	// grants, without granting unrelated inventory, job or detail reads.
	const pairUser = "operator-protected-create"
	const pairID = "lnk_22222222333333334444444455555555"
	pairValues := connectionFixtureForm()
	pairValues.Set("workflow_id", "human-protected-review")
	pairValues.Set("node_a", nodes[0])
	pairValues.Set("node_b", nodes[1])
	pairValues.Set("mode", protocol.STLModeIPsecNATT)
	pairValues.Set("creator_side", "b")
	pairValues.Set("link_id", pairID)
	pairValues.Set("transfer", "none")
	pairValues.Set("prefix_a", "10.217.0.1/30")
	pairValues.Set("prefix_b", "10.217.0.2/30")
	var pairGrants []controller.AccessGrant
	for _, node := range nodes {
		for _, op := range []string{"creation_pair_preview", "creation_confirm"} {
			pairGrants = append(pairGrants, controller.AccessGrant{Operation: op, Node: node, Resource: "stl:" + pairID, Action: "ensure"})
		}
	}
	limited := []controller.AccessGrant{pairGrants[0], pairGrants[1], {Operation: "creation_pair_preview", Node: nodes[1], Resource: "address:unrelated", Action: "ensure"}}
	setGrants(pairUser, limited)
	pairClient := login(pairUser)
	pairClient.post(base+"/preview", pairValues, 403)
	setGrants(pairUser, pairGrants)
	pairPage, _ := pairClient.post(base+"/preview?lang=en", pairValues, 200)
	var pairReview controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, pairPage, "prepared")), &pairReview))
	if len(pairReview.Plan.Stages) != 2 || pairReview.Plan.Actor != "human:"+pairUser || pairReview.Plan.HumanAuthority == nil {
		t.Fatal("incorrect scoped protected review")
	}
	create, receive := pairReview.Plan.Stages[0].Commands[0], pairReview.Plan.Stages[1].Commands[0]
	if create.Node != nodes[1] || receive.Node != nodes[0] || create.Resource.Key() != "stl:"+pairID ||
		receive.ValidateReviewedPairing() != nil || receive.Validate() == nil || receive.QuickPairing.SourceOperation != create.ID {
		t.Fatal("protected review changed selection or future reference")
	}
	noJob(create.ID)
	noJob(receive.ID)
	fa, _ = pairClient.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, pairPage), 200)
	if opsValue(t, fa, "prepared") != opsValue(t, pairPage, "prepared") || opsValue(t, fa, "signature") != opsValue(t, pairPage, "signature") {
		t.Fatal("language switch changed protected review")
	}
	form = humanConnectionConfirmValues(t, fa)
	setGrants(pairUser, []controller.AccessGrant{pairGrants[0], pairGrants[1], pairGrants[2]})
	pairClient.post(base+"/confirm", form, 403)
	noJob(create.ID)
	noJob(receive.ID)
	setGrants(pairUser, pairGrants)
	pairReceipt, _ := pairClient.post(base+"/confirm?lang=en", form, 200)
	requirePanelText(t, pairReceipt, "Connection confirmed and admitted.")
	requirePanelText(t, pairReceipt, "human-protected-review / 1")
	pairClient.post(base+"/confirm", form, 200)
	pairClient.get(base+"/workflow/human-protected-review", 403)
	pairClient.get("/human/resources", 403)
	job, err := store.Job(ctx, create.ID)
	must(err)
	if job.State != "queued" || job.Command.Fingerprint() != create.Fingerprint() {
		t.Fatal("incorrect creator admission")
	}
	noJob(receive.ID)
	t.Log("HUMAN_PROTECTED_PAIRING_EXACT_REVIEW_PASS")

}

// Only private retained fixtures, not a live resource or engine operation.
func testHumanConnectionReuse(t *testing.T, ctx context.Context, store *controller.Store, login func(string) *panelTestClient, setGrants func(string, []controller.AccessGrant)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const base = "/human/connections"
	const group = "human-reuse-selection"
	const transferID = "fixture-reused-transfer"
	const user = "operator-reuse-selection"
	a := humanFixtureSelection(t, ctx, store, "fixture-node-a")
	b := humanFixtureSelection(t, ctx, store, "fixture-node-b")
	groupGrants := []controller.AccessGrant{
		{Operation: "connection_save", Node: a.Node, Resource: a.Resource},
		{Operation: "connection_save", Node: b.Node, Resource: "connection:" + group},
	}
	setGrants(user, groupGrants)
	g := login(user)
	g.get("/human/resources", 403)
	g.get(base, 403)
	v := url.Values{"workflow_id": {group}, "node_a": {a.Node}, "node_b": {b.Node}, "connectivity": {"existing"}, "transfer": {"none"}, "name": {"Exact synthetic reuse"}, "lang": {"en"}}
	raw := g.get(base+"/new?"+v.Encode(), 200)
	if strings.Count(string(raw), `name="reuse"`) != 1 || opsValue(t, raw, "reuse") != selectionJSON(a) {
		t.Fatal("expected exactly the authorized existing reference")
	}
	excludeConnectionText(t, raw, b.OperationID)
	v.Set("reuse", opsValue(t, raw, "reuse"))
	review, _ := g.post(base+"/preview?lang=en", v, 200)
	if opsValue(t, review, "member") != selectionJSON(a) {
		t.Fatal("review lost selected member")
	}
	fa, _ := g.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, review), 200)
	if opsValue(t, fa, "member") != selectionJSON(a) {
		t.Fatal("locale lost exact reference")
	}
	input := url.Values{"id": {group}, "writer_generation": {opsValue(t, review, "writer_generation")}, "expected_revision": {"0"}, "node_a": {a.Node}, "node_b": {b.Node}, "name": {"Exact synthetic reuse"}, "member": {opsValue(t, review, "member")}, "confirm": {"yes"}}
	saved, _ := g.post(base+"/group/save?lang=en", input, 200)
	requirePanelText(t, saved, group+" / 1")
	detail, err := store.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: group})
	must(err)
	if detail.Group == nil || len(detail.Group.Members) != 1 || detail.Group.Members[0] != a || detail.Group.UpdatedBy != "human:"+user {
		t.Fatal("group did not retain exact authorized member")
	}
	input.Set("expected_revision", "1")
	input.Set("member", selectionJSON(b))
	g.post(base+"/group/save", input, 403)
	stale := a
	stale.OperationID = "fixture-superseded-selection"
	input.Set("member", selectionJSON(stale))
	g.post(base+"/group/save", input, 409)
	// General read does not grant use, and losing use does not remove a
	// separate general read grant. Never expose read-only rows as choices.
	readOnly := controller.AccessGrant{Operation: "resources", Node: b.Node, Resource: b.Resource}
	setGrants(user, append(append([]controller.AccessGrant{}, groupGrants...), readOnly))
	raw = g.get(base+"/new?"+v.Encode(), 200)
	if strings.Count(string(raw), `name="reuse"`) != 1 || opsValue(t, raw, "reuse") != selectionJSON(a) {
		t.Fatal("read grant became use grant")
	}
	requirePanelText(t, g.get("/human/resources?node="+b.Node, 200), b.Resource)
	setGrants(user, []controller.AccessGrant{groupGrants[1], readOnly})
	v.Del("reuse")
	raw = g.get(base+"/new?"+v.Encode(), 200)
	requirePanelText(t, raw, "No selectable retained resources for this operation.")
	excludeConnectionText(t, raw, `name="reuse"`, a.OperationID, b.OperationID)

	// Transfer preview is a different authorization context. Dependencies
	// accept actionless or Ensure grants; unrelated action scopes do not.
	var grants []controller.AccessGrant
	for _, op := range []string{"creation_pair_preview", "creation_confirm"} {
		for _, node := range []string{a.Node, b.Node} {
			grants = append(grants, controller.AccessGrant{Operation: op, Node: node, Resource: "backhaul:" + transferID, Action: "ensure"})
		}
		grants = append(grants, controller.AccessGrant{Operation: op, Node: a.Node, Resource: a.Resource})
		grants = append(grants, controller.AccessGrant{Operation: op, Node: b.Node, Resource: b.Resource, Action: "inspect"})
	}
	setGrants(user, grants)
	g.get("/human/resources", 403)
	values := connectionFixtureForm()
	values.Set("workflow_id", "human-existing-transfer")
	values.Set("connectivity", "existing")
	values.Set("server_host", "192.0.2.11")
	values.Set("transfer_id", transferID)
	query := url.Values{"workflow_id": {values.Get("workflow_id")}, "node_a": {a.Node}, "node_b": {b.Node}, "connectivity": {"existing"}, "transfer": {"backhaul:tcp"}, "lang": {"en"}}
	raw = g.get(base+"/new?"+query.Encode(), 200)
	if strings.Count(string(raw), `name="reuse"`) != 1 || opsValue(t, raw, "reuse") != selectionJSON(a) {
		t.Fatal("transfer selection scope mismatch")
	}
	values.Set("reuse", selectionJSON(b))
	g.post(base+"/preview", values, 403)
	values.Set("reuse", selectionJSON(stale))
	conflict, _ := g.post(base+"/preview?lang=en", values, 409)
	requirePanelText(t, conflict, "Previously submitted selection; current record not verified.")
	requirePanelText(t, conflict, stale.OperationID)
	fa, _ = g.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, conflict), 409)
	requirePanelText(t, fa, stale.OperationID)
	values.Set("reuse", selectionJSON(a))
	values.Del("server_host")
	missing, _ := g.post(base+"/preview?lang=en", values, 422)
	requirePanelText(t, missing, panelText("en", "connection_existing_endpoint_missing"))
	requirePanelText(t, missing, panelText("en", "connection_endpoint_help_existing"))
	requirePanelText(t, missing, a.OperationID)
	excludeConnectionText(t, missing, `name="prepared"`)
	fa, _ = g.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, missing), 422)
	requirePanelText(t, fa, panelText("fa", "connection_existing_endpoint_missing"))
	requirePanelText(t, fa, a.OperationID)
	values.Set("server_host", "192.0.2.11")
	raw, _ = g.post(base+"/preview?lang=en", values, 200)
	var prepared controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, raw, "prepared")), &prepared))
	if len(prepared.Plan.Stages) != 1 || len(prepared.Plan.Stages[0].Dependencies) != 1 || prepared.Plan.Stages[0].Dependencies[0] != a {
		t.Fatal("exact authorized dependency was not retained")
	}
	for _, c := range prepared.Plan.Stages[0].Commands {
		if _, err := store.Job(ctx, c.ID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("preview admitted effect")
		}
	}
	fa, _ = g.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, raw), 200)
	if opsValue(t, fa, "prepared") != opsValue(t, raw, "prepared") {
		t.Fatal("locale changed prepared plan")
	}
	receipt, _ := g.post(base+"/confirm?lang=en", humanConnectionConfirmValues(t, fa), 200)
	requirePanelText(t, receipt, "human-existing-transfer / 1")
	for _, c := range prepared.Plan.Stages[0].Commands {
		job, err := store.Job(ctx, c.ID)
		must(err)
		if job.State != "queued" || c.Resource.Key() != "backhaul:"+transferID {
			t.Fatal("wrong admitted effect")
		}
	}
	old, err := store.Job(ctx, a.OperationID)
	must(err)
	if old.State != "verified" {
		t.Fatal("reused resource effect changed")
	}
	t.Log("HUMAN_CONNECTION_OPERATION_SCOPED_REUSE_PASS")
}
