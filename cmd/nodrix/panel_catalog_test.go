package main

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

// These tests run in the existing real PostgreSQL + owner HTTP session
// workspace, not a mocked repository or separate form authority.
func testPanelCatalog(t *testing.T, ctx context.Context, p *panelTestClient, s *controller.Store, page controller.BrowsePage[controller.ResourceInventory]) {
	t.Helper()
	if len(page.Items) != 1 || page.Items[0].CentralDesired == nil {
		t.Fatal("exact fixture record required")
	}
	row := page.Items[0]
	nodeURL := "/nodes/" + row.Node
	raw := p.get(nodeURL+"?lang=en", 200)
	f := url.Values{"expected_revision": {opsValue(t, raw, "expected_revision")}, "writer_generation": {opsValue(t, raw, "writer_generation")}, "group_id": {"edge", "relay"}, "label_key": {"site", "display"}, "label_value": {"North", "<example>"}}
	f.Set("display_name", "North gateway")
	f.Set("display_location", "Oslo")
	_, loc := p.post(nodeURL+"/metadata", f, 303)
	if loc != nodeURL {
		t.Fatal("metadata redirect", loc)
	}
	p.post(nodeURL+"/metadata", f, 303)
	raw = p.get(nodeURL, 200)
	requirePanelText(t, raw, "edge")
	requirePanelText(t, raw, "&lt;example&gt;")
	requirePanelText(t, raw, `name="display_name" dir="auto" value="North gateway"`)
	requirePanelText(t, raw, `name="display_location" dir="auto" value="Oslo"`)
	f.Set("group_id", "obsolete")
	failed, _ := p.post(nodeURL+"/metadata", f, 422)
	requirePanelText(t, failed, `name="group_id" dir="ltr" value="obsolete"`)
	localized := switchFixtureView(t, p, failed, "fa", 422)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	requirePanelText(t, localized, `name="expected_revision" value="0"`)
	n, e := s.Inventory(ctx, row.Node)
	if e != nil || n.Metadata == nil || n.Metadata.Revision != 1 || len(n.Metadata.Groups) != 2 {
		t.Fatal("stale metadata mutated", e, n.Metadata)
	}
	requirePanelText(t, p.get("/nodes?group=edge&lang=en", 200), row.Node)
	empty := p.get("/nodes?group=obsolete", 200)
	requirePanelText(t, empty, "No matching records.")
	if strings.Contains(string(empty), "No nodes in this selection. Add a node or change your filters.") {
		t.Fatal("filtered empty result rendered unfiltered empty prompt")
	}
	requirePanelText(t, empty, `href="/node-onboarding"`)
	// Select an exact native record from Connectivity, then use the same
	// revisioned service API as CLI and MCP through the ordinary form.
	attach := serviceAttachURL(row, row.CentralDesired, "central", page.Epoch, page.WriterGeneration)
	u, e := url.Parse(attach)
	if e != nil {
		t.Fatal(e)
	}
	requirePanelText(t, p.get(attach, 200), row.Resource)
	editURL := serviceEditURL("", u.Query().Get("attach"))
	raw = p.get(editURL, 200)
	requirePanelText(t, raw, row.Resource)
	sf := url.Values{"service_id": {"catalog-fixture"}, "service_name": {"Fixture service"}, "expected_revision": {opsValue(t, raw, "expected_revision")}, "writer_generation": {opsValue(t, raw, "writer_generation")}, "endpoint_id": {"entry"}, "endpoint_address": {"example.test"}, "endpoint_protocol": {"tcp"}, "endpoint_port": {"443"}, "binding_selection": {opsValue(t, raw, "binding_selection")}, "binding_endpoints": {"entry"}}
	// Server-only draft actions retain exact form values without saving.
	draft, err := url.ParseQuery(sf.Encode())
	if err != nil {
		t.Fatal(err)
	}
	draft.Add("endpoint_id", "destination")
	draft.Add("endpoint_address", "127.0.0.1")
	draft.Add("endpoint_protocol", "tcp")
	draft.Add("endpoint_port", "8080")
	draft.Set("draft_action", "preview")
	preview, _ := p.post("/connectivity/services/save?lang=en", draft, 200)
	for _, text := range []string{`value="destination"`, `value="127.0.0.1"`, row.Resource, `name="binding_selection"`, `name="csrf"`} {
		requirePanelText(t, preview, text)
	}
	previewFA := switchFixtureView(t, p, preview, "fa", 200)
	requirePanelText(t, previewFA, `value="127.0.0.1"`)
	requirePanelText(t, previewFA, `name="binding_selection"`)
	draft.Set("draft_action", "browse")
	browse, _ := p.post("/connectivity/services/save?lang=fa", draft, 200)
	requirePanelText(t, browse, `name="binding_option"`)
	requirePanelText(t, browse, `value="127.0.0.1"`)
	draft.Set("draft_action", "remove_binding")
	draft.Set("draft_binding", "0")
	removed, _ := p.post("/connectivity/services/save", draft, 200)
	if strings.Contains(string(removed), `name="binding_selection"`) {
		t.Fatal("server draft did not remove selected binding")
	}
	draft.Del("draft_action")
	draft.Set("binding_endpoints", "missing")
	draftFailure, _ := p.post("/connectivity/services/save?lang=en", draft, 422)
	requirePanelText(t, draftFailure, `value="127.0.0.1"`)
	requirePanelText(t, draftFailure, `name="binding_selection"`)
	requirePanelText(t, draftFailure, `value="missing"`)
	// Ordinary bad binding should identify the affected field, retain the
	// draft across locale switches, and allow correction without re-entry.
	sf.Set("binding_endpoints", "unknown-endpoint")
	invalid, _ := p.post("/connectivity/services/save?lang=en", sf, 422)
	requirePanelText(t, invalid, panelText("en", "service_invalid_binding_endpoint"))
	requirePanelText(t, invalid, panelText("en", "catalog_input_help"))
	requirePanelText(t, invalid, "unknown-endpoint")
	if strings.Contains(string(invalid), panelText("en", "ops_guidance_query")) {
		t.Fatal("write rejection described as failed read")
	}
	invalidFA := switchFixtureView(t, p, invalid, "fa", 422)
	requirePanelText(t, invalidFA, panelText("fa", "service_invalid_binding_endpoint"))
	requirePanelText(t, invalidFA, panelText("fa", "catalog_input_help"))
	requirePanelText(t, invalidFA, "unknown-endpoint")
	requirePanelText(t, invalidFA, `name="expected_revision" value="0"`)
	sf.Set("binding_endpoints", "entry")
	_, loc = p.post("/connectivity/services/save", sf, 303)
	if loc != serviceEditURL("catalog-fixture", "") {
		t.Fatal("service redirect", loc)
	}
	requirePanelText(t, p.get(loc+"&lang=en", 200), "Retained record matches")
	p.post("/connectivity/services/save", sf, 303)
	raw = p.get(loc, 200)
	sf.Set("expected_revision", opsValue(t, raw, "expected_revision"))
	sf.Set("existing", "yes")
	sf.Set("service_name", "New display")
	sf.Set("service_ui", "1")
	implicit, _ := p.post("/connectivity/services/save", sf, 200)
	requirePanelText(t, implicit, `value="New display"`)
	unchanged, e := s.ReadService(ctx, "catalog-fixture", 0)
	if e != nil || unchanged.CurrentRevision != 1 || unchanged.Record.Name != "Fixture service" {
		t.Fatal("implicit UI submission saved service", e, unchanged)
	}
	sf.Set("draft_action", "save")
	// A stale resource also yields service.revision while the service itself
	// is current. The panel must not assume that another editor saved a change.
	original := sf.Get("binding_selection")
	staleSelection, err := parseServiceAttach(original)
	if err != nil || staleSelection == nil {
		t.Fatal("missing test selection", err)
	}
	staleSelection.Epoch = "old-epoch"
	sf.Set("binding_selection", selectionJSON(*staleSelection))
	outdated, _ := p.post("/connectivity/services/save?lang=en", sf, 422)
	requirePanelText(t, outdated, panelText("en", "service_revision_changed"))
	requirePanelText(t, outdated, panelText("en", "service_revision_help"))
	requirePanelText(t, outdated, `name="expected_revision" value="1"`)
	sf.Set("binding_selection", original)
	p.post("/connectivity/services/save", sf, 303)
	sf.Set("service_name", "Stale draft")
	failed, _ = p.post("/connectivity/services/save", sf, 422)
	requirePanelText(t, failed, "Stale draft")
	localized = switchFixtureView(t, p, failed, "fa", 422)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	requirePanelText(t, localized, "Stale draft")
	requirePanelText(t, localized, panelText("fa", "service_revision_help"))
	historical := p.get(loc+"&revision=1&lang=en", 200)
	requirePanelText(t, historical, "Fixture service")
	if strings.Contains(string(historical), `action="/connectivity/services/save"`) {
		t.Fatal("historical revision editable")
	}
	got, e := s.ReadService(ctx, "catalog-fixture", 0)
	if e != nil || got.CurrentRevision != 2 || got.Record.Name != "New display" || len(got.Record.Endpoints) != 1 || got.Record.Endpoints[0].ID != "entry" {
		t.Fatal("service mutation", e, got)
	}
	list := p.get("/connectivity/services?q=New+display", 200)
	for _, value := range []string{"catalog-fixture", "example.test", "443", row.Node, row.Resource, panelText("en", "service_health_unknown")} {
		requirePanelText(t, list, value)
	}
	t.Log("PANEL_CATALOG_PASS native PostgreSQL and owner Web groups, stable endpoint associations, exact retry, revision conflict and EN/FA draft retention")
}

func TestNodeDisplayMetadata(t *testing.T) {
	f := url.Values{"expected_revision": {"3"}, "display_name": {"North"}, "display_location": {"Oslo"}, "label_key": {"site"}, "label_value": {"A"}, "group_id": {"edge"}}
	d, err := readNodeMetadataForm(f)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseNodeMetadataDraft(d, "node-1")
	if err != nil || c.Node != "node-1" || c.Labels["name"] != "North" || c.Labels["location"] != "Oslo" || c.Labels["site"] != "A" || len(c.Groups) != 1 {
		t.Fatal(c, err)
	}
	f.Set("label_key", "name")
	d, _ = readNodeMetadataForm(f)
	if _, err = parseNodeMetadataDraft(d, "node-1"); err == nil {
		t.Fatal("duplicate display name silently overwrote a label")
	}
	f.Set("display_name", "")
	f.Set("label_key", "site")
	d, _ = readNodeMetadataForm(f)
	c, err = parseNodeMetadataDraft(d, "node-1")
	if _, ok := c.Labels["name"]; ok || err != nil || len(c.Labels) != 2 {
		t.Fatal(c, err)
	}
}

func TestNodeEditorPreservesLabels(t *testing.T) {
	d := nodeMetadataDraft{Revision: "2", Labels: []metadataLabelRow{{"name", "First\nSecond"}, {"location", ""}, {"owner", "team"}}}
	e := d.Editor()
	if e.DisplayName != "" || e.Location != "" || len(e.Extra) != 3 {
		t.Fatal(e)
	}
	f := url.Values{"expected_revision": {"2"}}
	for _, l := range e.Extra {
		f.Add("label_key", l.Key)
		f.Add("label_value", l.Value)
	}
	draft, err := readNodeMetadataForm(f)
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseNodeMetadataDraft(draft, "n")
	if err != nil || len(c.Labels) != 3 || c.Labels["name"] != "First\nSecond" || c.Labels["owner"] != "team" || c.Labels["location"] != "" {
		t.Fatal(c, err)
	}
}
