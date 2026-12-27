package main

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func populateHumanServiceCatalog(t *testing.T, ctx context.Context, store *controller.Store) {
	t.Helper()
	var bindings []controller.ServiceBindingSelection
	var writer string
	for _, suffix := range []string{"a", "b"} {
		selection := humanFixtureSelection(t, ctx, store, "fixture-node-"+suffix)
		writer = selection.WriterGeneration
		binding := controller.ServiceBindingSelection{Selection: selection, Endpoints: []string{"entry"}}
		bindings = append(bindings, binding)
		for _, id := range []string{"one", "two"} {
			key := "fixture-service-" + suffix + "-" + id
			_, err := store.SaveService(ctx, controller.ServiceChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: writer}, ID: key, Name: key, Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBindingSelection{binding}, PathRunIDs: []string{}}, "fixture-owner")
			if err != nil {
				t.Fatal("seed service", err)
			}
		}
	}
	_, err := store.SaveService(ctx, controller.ServiceChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: writer}, ID: "fixture-service-cross", Name: "fixture-service-cross", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: 443}}, Bindings: bindings, PathRunIDs: []string{}}, "fixture-owner")
	if err != nil {
		t.Fatal("seed multi-participant service", err)
	}
}

func addHumanServiceGrant(form url.Values, operation, node, resource string) {
	form.Add("grant_operation", operation)
	form.Add("grant_node", node)
	form.Add("grant_resource", resource)
	form.Add("grant_action", "")
}

func appendHumanServiceGrants(form url.Values, account, node string) {
	for _, op := range []string{"services", "service", "service_save"} {
		// Both accounts have the service identities, but only their own
		// participant scope. This exercises the existing dependency checks.
		for _, id := range []string{"fixture-service-a-one", "fixture-service-a-two", "fixture-service-b-one", "fixture-service-b-two", "fixture-service-cross", "fixture-service-new-" + account} {
			addHumanServiceGrant(form, op, "*", "service:"+id)
		}
		addHumanServiceGrant(form, op, node, "address:visible-one")
	}
}

func humanCatalogViewValues(t *testing.T, raw []byte) url.Values {
	t.Helper()
	return url.Values{"view_state": {opsValue(t, raw, "view_state")}, "view_signature": {opsValue(t, raw, "view_signature")}}
}

func testHumanLogicalCatalog(t *testing.T, ctx context.Context, store *controller.Store, a, b *panelTestClient) (string, url.Values) {
	t.Helper()
	denyText := func(raw []byte, unwanted ...string) {
		t.Helper()
		for _, value := range unwanted {
			if bytes.Contains(raw, []byte(value)) {
				t.Fatalf("foreign catalog result %q", value)
			}
		}
	}
	list := a.get("/human/services?lang=en&limit=1", 200)
	requirePanelText(t, list, "fixture-service-a-one")
	requirePanelText(t, list, "example.invalid")
	requirePanelText(t, list, "fixture-node-a")
	requirePanelText(t, list, panelText("en", "service_health_unknown"))
	denyText(list, "fixture-service-a-two", "fixture-service-b-one", "fixture-service-cross")
	match := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(list)
	if len(match) != 2 {
		t.Fatal("missing catalog cursor")
	}
	cursor := html.UnescapeString(string(match[1]))
	list = a.get("/human/services"+cursor, 200)
	requirePanelText(t, list, "fixture-service-a-two")
	denyText(list, "fixture-service-a-one", "fixture-service-b-one", "fixture-service-cross")
	b.get("/human/services"+cursor, 400)
	denyText(a.get("/human/services?q=fixture-service-cross", 200), "fixture-service-cross</bdi>")
	filtered := a.get("/human/services?lang=en&node=fixture-node-a", 200)
	requirePanelText(t, filtered, "fixture-service-a-one")
	requirePanelText(t, filtered, "fixture-service-a-two")
	denyText(filtered, "fixture-service-cross", "fixture-service-b-one")
	detail := a.get("/human/nodes/fixture-node-a?lang=en", 200)
	requirePanelText(t, detail, `data-node-service`)
	requirePanelText(t, detail, "fixture-service-a-one")
	denyText(detail, "fixture-service-cross", "fixture-service-b-one")
	a.get("/human/services/edit?id=fixture-service-b-one", 403)
	a.get("/human/services/edit?id=fixture-service-cross", 403)
	a.get("/connectivity/services", 403)
	const path = "/human/services/edit?id=fixture-service-a-one"
	raw := a.get(path+"&lang=en", 200)
	requirePanelText(t, raw, "Retained record matches")
	f := url.Values{"service_id": {"fixture-service-a-one"}, "service_name": {"Renamed logical fixture"}, "writer_generation": {opsValue(t, raw, "writer_generation")}, "expected_revision": {opsValue(t, raw, "expected_revision")}, "existing": {"yes"}, "endpoint_id": {"entry"}, "endpoint_address": {"example.invalid"}, "endpoint_protocol": {"tcp"}, "endpoint_port": {"443"}, "binding_selection": {opsValue(t, raw, "binding_selection")}, "binding_endpoints": {"entry"}}
	draft, err := url.ParseQuery(f.Encode())
	if err != nil {
		t.Fatal(err)
	}
	draft.Add("endpoint_id", "destination")
	draft.Add("endpoint_address", "127.0.0.1")
	draft.Add("endpoint_protocol", "tcp")
	draft.Add("endpoint_port", "8080")
	draft.Set("draft_action", "preview")
	review, _ := a.post("/human/services/save?lang=en", draft, 200)
	requirePanelText(t, review, `data-preview-dependencies`)
	requirePanelText(t, review, "example.invalid:443")
	reviewFA, _ := a.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, review), 200)
	requirePanelText(t, reviewFA, panelText("fa", "service_dependency_review"))
	requirePanelText(t, reviewFA, "example.invalid:443")
	draft.Set("draft_action", "browse")
	preview, _ := a.post("/human/services/save?lang=en", draft, 200)
	requirePanelText(t, preview, `value="127.0.0.1"`)
	requirePanelText(t, preview, `name="binding_option"`)
	denyText(preview, "fixture-node-b", "address:hidden")
	previewValues := humanCatalogViewValues(t, preview)
	assertHumanCatalogAttemptNoObservation(t, previewValues)
	var previewAttempt humanCatalogAttempt
	if err := json.Unmarshal([]byte(previewValues.Get("view_state")), &previewAttempt); err != nil ||
		!previewAttempt.DraftOnly || previewAttempt.Service == nil || previewAttempt.Failure.Status != 200 {
		t.Fatalf("invalid draft-only attempt: %#v, %v", previewAttempt, err)
	}
	previewFA, _ := a.post("/human/catalog-language?lang=fa", previewValues, 200)
	requirePanelText(t, previewFA, `value="127.0.0.1"`)
	requirePanelText(t, previewFA, `name="binding_selection"`)
	denyText(previewFA, "fixture-node-b", "address:hidden")
	previewEN, _ := a.post("/human/catalog-language?lang=en", humanCatalogViewValues(t, previewFA), 200)
	requirePanelText(t, previewEN, `value="127.0.0.1"`)
	requirePanelText(t, previewEN, `name="binding_selection"`)
	denyText(previewEN, "fixture-node-b", "address:hidden")
	var replacement controller.InspectSelection
	if err := json.Unmarshal([]byte(f.Get("binding_selection")), &replacement); err != nil {
		t.Fatal(err)
	}
	replacement.Source = "returned"
	draft.Set("draft_action", "add_binding")
	draft.Set("binding_option", selectionJSON(replacement))
	replaced, _ := a.post("/human/services/save?lang=en", draft, 200)
	var replacementAttempt humanCatalogAttempt
	if err := json.Unmarshal([]byte(humanCatalogViewValues(t, replaced).Get("view_state")), &replacementAttempt); err != nil ||
		!replacementAttempt.DraftOnly || replacementAttempt.Service == nil || len(replacementAttempt.Service.Bindings) != 1 ||
		replacementAttempt.Service.Bindings[0].Selection != replacement || replacementAttempt.Service.Bindings[0].Endpoints != "entry" {
		t.Fatalf("replacement draft: %#v, %v", replacementAttempt.Service, err)
	}
	before, err := store.ReadService(ctx, "fixture-service-a-one", 0)
	if err != nil || before.CurrentRevision != 1 || before.Record.Name != "fixture-service-a-one" {
		t.Fatal("draft action changed service", before.CurrentRevision, err)
	}
	f.Set("service_ui", "1")
	implicit, _ := a.post("/human/services/save", f, 200)
	requirePanelText(t, implicit, `value="Renamed logical fixture"`)
	unchanged, err := store.ReadService(ctx, "fixture-service-a-one", 0)
	if err != nil || unchanged.CurrentRevision != 1 || unchanged.Record.Name != "fixture-service-a-one" {
		t.Fatal("implicit UI submission saved service", unchanged.CurrentRevision, err)
	}
	draft.Del("draft_action")
	draft.Set("binding_endpoints", "unknown-endpoint")
	draftFailure, _ := a.post("/human/services/save?lang=en", draft, 400)
	requirePanelText(t, draftFailure, `value="127.0.0.1"`)
	requirePanelText(t, draftFailure, `name="binding_selection"`)
	requirePanelText(t, draftFailure, `value="unknown-endpoint"`)
	f.Set("binding_endpoints", "unknown-endpoint")
	f.Set("draft_action", "save")
	bad, _ := a.post("/human/services/save?lang=en", f, 400)
	requirePanelText(t, bad, panelText("en", "service_invalid_binding_endpoint"))
	requirePanelText(t, bad, panelText("en", "catalog_input_help"))
	requirePanelText(t, bad, "unknown-endpoint")
	badFA, _ := a.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, bad), 400)
	requirePanelText(t, badFA, panelText("fa", "service_invalid_binding_endpoint"))
	requirePanelText(t, badFA, panelText("fa", "catalog_input_help"))
	requirePanelText(t, badFA, "unknown-endpoint")
	requirePanelText(t, badFA, `name="expected_revision" value="1"`)
	f.Set("binding_endpoints", "entry")
	a.post("/human/services/save", f, 303)
	a.post("/human/services/save", f, 303)
	requirePanelText(t, a.get(path+"&lang=en", 200), "Renamed logical fixture")
	historic := a.get(path+"&revision=1", 200)
	requirePanelText(t, historic, "fixture-service-a-one")
	denyText(historic, `action="/human/services/save"`)
	f.Set("service_name", "Uncommitted catalog draft")
	failed, _ := a.post("/human/services/save", f, 409)
	requirePanelText(t, failed, "Uncommitted catalog draft")
	requirePanelText(t, failed, "Renamed logical fixture")
	values := humanCatalogViewValues(t, failed)
	localized, _ := a.post("/human/catalog-language?lang=fa", values, 409)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	requirePanelText(t, localized, "Uncommitted catalog draft")
	requirePanelText(t, localized, `name="expected_revision" value="1"`)
	b.post("/human/catalog-language", values, 400)
	current, err := store.ReadService(ctx, "fixture-service-a-one", 0)
	if err != nil || current.CurrentRevision != 2 || current.Record.UpdatedBy != "human:operator-a" || current.Record.Name != "Renamed logical fixture" || len(current.Record.Bindings) != 1 {
		t.Fatal("logical save/retry/conflict readback", err, current.CurrentRevision)
	}
	f.Set("service_id", "fixture-service-cross")
	a.post("/human/services/save", f, 403)
	cross, err := store.ReadService(ctx, "fixture-service-cross", 0)
	if err != nil || cross.CurrentRevision != 1 || len(cross.Record.Bindings) != 2 {
		t.Fatal("foreign service association changed", err)
	}
	// Exercise contextual creation through the same selected retained
	// record as Owner. Only logical metadata is written.
	resources := a.get("/human/resources?lang=en", 200)
	// The in-place picker uses the independent resources grant, filters
	// before pagination and returns only exact selectable references.
	var choices struct {
		Items      []controller.InspectSelection `json:"items"`
		NextCursor string                        `json:"next_cursor"`
	}
	choicePage := a.get("/human/services/binding-options?limit=1", 200)
	if err := json.Unmarshal(choicePage, &choices); err != nil || len(choices.Items) != 1 || choices.Items[0].Node != "fixture-node-a" || choices.Items[0].Resource != "address:visible-one" || choices.NextCursor == "" {
		t.Fatalf("scoped picker page: %s, %v", choicePage, err)
	}
	denyText(choicePage, "fixture-node-b", "address:hidden")
	choiceCursor := url.QueryEscape(choices.NextCursor)
	b.get("/human/services/binding-options?limit=1&cursor="+choiceCursor, 400)
	nextChoices := a.get("/human/services/binding-options?limit=1&cursor="+choiceCursor, 200)
	denyText(nextChoices, "fixture-node-b", "address:hidden")
	if err := json.Unmarshal(nextChoices, &choices); err != nil || len(choices.Items) != 0 {
		t.Fatalf("second scoped picker page: %s, %v", nextChoices, err)
	}
	attach := regexp.MustCompile(`href="(/human/services\?attach=[^"]+)"`).FindSubmatch(resources)
	if len(attach) != 2 {
		t.Fatal("missing scoped service attachment")
	}
	link := html.UnescapeString(string(attach[1]))
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	requirePanelText(t, a.get(link, 200), "address:visible-one")
	create := a.get(serviceEditLink(true, "", parsed.Query().Get("attach")), 200)
	created := url.Values{"service_id": {"fixture-service-new-operator-a"}, "service_name": {"New logical fixture"}, "writer_generation": {opsValue(t, create, "writer_generation")}, "expected_revision": {opsValue(t, create, "expected_revision")}, "binding_selection": {opsValue(t, create, "binding_selection")}, "binding_endpoints": {""}}
	a.post("/human/services/save", created, 303)
	newRecord, err := store.ReadService(ctx, "fixture-service-new-operator-a", 0)
	if err != nil || newRecord.CurrentRevision != 1 || len(newRecord.Record.Bindings) != 1 || newRecord.Record.UpdatedBy != "human:operator-a" {
		t.Fatal("new logical service readback", err)
	}
	jobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
	if err != nil || len(jobs.Items) != 6 {
		t.Fatal("logical catalog mutation queued native jobs", err, len(jobs.Items))
	}
	t.Log("HUMAN_LOGICAL_CATALOG_PASS: exact scoped list/history/save/retry, participant scope, stale draft and language, contextual association, no native job")
	return cursor, values
}

func testHumanSaveOnlyCatalog(t *testing.T, ctx context.Context, store *controller.Store, p *panelTestClient) {
	t.Helper()
	p.get("/human/services", 403)
	p.get("/human/services/binding-options", 403)
	raw := p.get("/human/services/edit?lang=en", 200)
	if bytes.Contains(raw, []byte("data-service-binding-picker")) {
		t.Fatal("save-only session offered resource inventory")
	}
	f := url.Values{"service_id": {"fixture-save-only"}, "service_name": {"Save-only logical record"}, "writer_generation": {opsValue(t, raw, "writer_generation")}, "expected_revision": {"0"}}
	receipt, _ := p.post("/human/services/save", f, 200)
	requirePanelText(t, receipt, "Service revision saved.")
	requirePanelText(t, receipt, "fixture-save-only / 1")
	p.get("/human/services/edit?id=fixture-save-only", 403)
	saved, err := store.ReadService(ctx, "fixture-save-only", 0)
	if err != nil || saved.Record.UpdatedBy != "human:operator-c" || saved.CurrentRevision != 1 {
		t.Fatal("save-only result", err)
	}
	// Exact retries retain the original revision even without a read grant.
	receipt, _ = p.post("/human/services/save", f, 200)
	requirePanelText(t, receipt, "fixture-save-only / "+strconv.FormatInt(saved.CurrentRevision, 10))
	f.Set("service_name", "Changed exact retry")
	p.post("/human/services/save", f, 409)
	saved, err = store.ReadService(ctx, "fixture-save-only", 0)
	if err != nil || saved.CurrentRevision != 1 || saved.Record.Name != "Save-only logical record" {
		t.Fatal("save-only revision changed", err)
	}
	// An existing-record edit can be submitted without independent detail
	// authority. The attempted revision must survive an ensuing conflict.
	f.Set("existing", "yes")
	f.Set("expected_revision", "1")
	f.Set("service_name", "Save-only current service")
	receipt, _ = p.post("/human/services/save?lang=en", f, 200)
	requirePanelText(t, receipt, "fixture-save-only / 2")
	receipt, _ = p.post("/human/services/save", f, 200)
	requirePanelText(t, receipt, "fixture-save-only / 2")
	f.Set("service_name", "Save-only attempted service")
	failed, _ := p.post("/human/services/save?lang=en", f, 409)
	check := func(raw []byte) {
		t.Helper()
		requirePanelText(t, raw, `action="/human/services/save"`)
		requirePanelText(t, raw, `name="existing" value="yes"`)
		requirePanelText(t, raw, `name="expected_revision" value="1"`)
		requirePanelText(t, raw, "Save-only attempted service")
		requirePanelText(t, raw, "value="+strconv.Quote(f.Get("writer_generation")))
		if bytes.Contains(raw, []byte("Save-only current service")) {
			t.Fatal("unauthorized current service observation")
		}
	}
	check(failed)
	requirePanelText(t, failed, "Current record could not be read")
	attempt := humanCatalogViewValues(t, failed)
	assertHumanCatalogAttemptNoObservation(t, attempt)
	localized, _ := p.post("/human/catalog-language?lang=fa", attempt, 409)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	check(localized)
	// Language changes are read-only; an exact stale resubmission must
	// still go through the same native revision checks.
	p.post("/human/services/save", f, 409)
	saved, err = store.ReadService(ctx, "fixture-save-only", 0)
	if err != nil || saved.CurrentRevision != 2 || saved.Record.Name != "Save-only current service" {
		t.Fatal("save-only current service changed during draft recovery", err)
	}
	p.get("/human/services/edit?id=fixture-save-only", 403)
	f.Set("service_id", "fixture-service-b-one")
	f.Set("service_name", "Denied service attempted draft")
	denied, _ := p.post("/human/services/save", f, 403)
	if bytes.Contains(denied, []byte("Denied service attempted draft")) || bytes.Contains(denied, []byte(`name="view_state"`)) {
		t.Fatal("denied service draft retained")
	}
	t.Log("HUMAN_SAVE_ONLY_CATALOG_PASS")
	t.Log("HUMAN_SAVE_ONLY_EXISTING_SERVICE_DRAFT_PASS")
}

func testHumanSaveOnlyMetadata(t *testing.T, ctx context.Context, store *controller.Store, p *panelTestClient, writer string) {
	t.Helper()
	const node = "fixture-node-a"
	const path = "/human/nodes/" + node
	p.get(path, 403)
	f := url.Values{"writer_generation": {writer}, "expected_revision": {"1"}, "group_id": {"save-only-current-group"}, "label_key": {"save-only-label"}, "label_value": {"save-only-current-label"}}
	receipt, _ := p.post(path+"/metadata?lang=en", f, 200)
	requirePanelText(t, receipt, "Node metadata saved.")
	requirePanelText(t, receipt, node+" / 2")
	receipt, _ = p.post(path+"/metadata", f, 200)
	requirePanelText(t, receipt, node+" / 2")
	p.get(path, 403)
	f.Set("group_id", "save-only-attempted-group")
	f.Set("label_value", "save-only-attempted-label")
	failed, _ := p.post(path+"/metadata?lang=en", f, 409)
	check := func(raw []byte) {
		t.Helper()
		requirePanelText(t, raw, `action="/human/nodes/fixture-node-a/metadata"`)
		requirePanelText(t, raw, `name="expected_revision" value="1"`)
		requirePanelText(t, raw, "value="+strconv.Quote(writer))
		requirePanelText(t, raw, "save-only-attempted-group")
		requirePanelText(t, raw, "save-only-attempted-label")
		if bytes.Contains(raw, []byte("save-only-current-group")) || bytes.Contains(raw, []byte("save-only-current-label")) {
			t.Fatal("unauthorized current metadata observation")
		}
	}
	check(failed)
	requirePanelText(t, failed, "Current record could not be read")
	attempt := humanCatalogViewValues(t, failed)
	assertHumanCatalogAttemptNoObservation(t, attempt)
	localized, _ := p.post("/human/catalog-language?lang=fa", attempt, 409)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	check(localized)
	p.post(path+"/metadata", f, 409)
	// A local typed validation error also retains the submitted fields
	// without a current node observation.
	f.Set("expected_revision", "2")
	f.Set("label_key", "duplicate")
	f.Add("label_key", "duplicate")
	f.Add("label_value", "save-only-second-value")
	invalid, _ := p.post(path+"/metadata?lang=en", f, 422)
	requirePanelText(t, invalid, "save-only-second-value")
	requirePanelText(t, invalid, `name="expected_revision" value="2"`)
	requirePanelText(t, invalid, "Current record could not be read")
	p.get(path, 403)
	// Verify the fixture state independently, not via the human session.
	current, err := store.Inventory(ctx, node)
	if err != nil || current.Metadata == nil || current.Metadata.Revision != 2 ||
		current.Metadata.UpdatedBy != "human:operator-c" ||
		current.Metadata.Labels["save-only-label"] != "save-only-current-label" {
		t.Fatal("save-only metadata revision or values changed", err)
	}
	f.Set("label_key", "denied")
	f.Set("label_value", "denied-metadata-attempt")
	denied, _ := p.post("/human/nodes/fixture-node-b/metadata", f, 403)
	if bytes.Contains(denied, []byte("denied-metadata-attempt")) || bytes.Contains(denied, []byte(`name="view_state"`)) {
		t.Fatal("denied metadata draft retained")
	}
	jobs, err := store.ListJobs(ctx, controller.BrowseQuery{Limit: 25})
	if err != nil || len(jobs.Items) != 6 {
		t.Fatal("metadata save queued native jobs", err)
	}
	t.Log("HUMAN_SAVE_ONLY_METADATA_RECEIPT_AND_DRAFT_PASS")
}

func assertHumanCatalogAttemptNoObservation(t *testing.T, values url.Values) {
	t.Helper()
	var raw map[string]json.RawMessage
	if json.Unmarshal([]byte(values.Get("view_state")), &raw) != nil || len(raw) != 6 {
		t.Fatal("unexpected signed catalog view")
	}
	for _, key := range []string{"AccountRevision", "Node", "Metadata", "Service", "Failure", "DraftOnly"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("missing signed catalog field %q", key)
		}
	}
	checkFields := func(value json.RawMessage, fields ...string) {
		t.Helper()
		if string(value) == "null" {
			return
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(value, &object); err != nil || len(object) != len(fields) {
			t.Fatalf("unexpected signed draft fields: %s", value)
		}
		for _, field := range fields {
			if _, ok := object[field]; !ok {
				t.Fatalf("missing signed draft field %q", field)
			}
		}
	}
	checkFields(raw["Metadata"], "Writer", "Revision", "Labels", "Groups")
	checkFields(raw["Service"], "ID", "Name", "Writer", "Revision", "Retired", "Existing", "Endpoints", "Bindings", "Paths", "Options", "OptionNode", "OptionSearch", "OptionNext")
	checkFields(raw["Failure"], "Status", "RequestID", "Stage", "Class", "Outcome", "SelectionMessage")
	// The signature is over the caller's draft, not a retained Store view.
	if bytes.Contains(raw["Service"], []byte("ControllerWriterGeneration")) || bytes.Contains(raw["Service"], []byte("CurrentRevision")) {
		t.Fatal("server observation carried in signed catalog draft")
	}
}

func TestHumanCatalogLanguageStateDraftOnly(t *testing.T) {
	for _, tc := range []struct {
		name    string
		attempt humanCatalogAttempt
		valid   bool
	}{
		{"service draft", humanCatalogAttempt{Service: &serviceDraft{}, DraftOnly: true, Failure: humanCatalogFailure{Status: 200}}, true},
		{"service failure", humanCatalogAttempt{Service: &serviceDraft{}, Failure: humanCatalogFailure{Status: 409}}, true},
		{"metadata failure", humanCatalogAttempt{Metadata: &nodeMetadataDraft{}, Failure: humanCatalogFailure{Status: 422}}, true},
		{"metadata draft", humanCatalogAttempt{Metadata: &nodeMetadataDraft{}, DraftOnly: true, Failure: humanCatalogFailure{Status: 200}}, false},
		{"draft failure", humanCatalogAttempt{Service: &serviceDraft{}, DraftOnly: true, Failure: humanCatalogFailure{Status: 409}}, false},
		{"non-draft success", humanCatalogAttempt{Service: &serviceDraft{}, Failure: humanCatalogFailure{Status: 200}}, false},
		{"both", humanCatalogAttempt{Service: &serviceDraft{}, Metadata: &nodeMetadataDraft{}, DraftOnly: true, Failure: humanCatalogFailure{Status: 200}}, false},
		{"neither", humanCatalogAttempt{DraftOnly: true, Failure: humanCatalogFailure{Status: 200}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.attempt.validLanguageState(); got != tc.valid {
				t.Fatalf("validLanguageState() = %v, want %v", got, tc.valid)
			}
		})
	}
}
