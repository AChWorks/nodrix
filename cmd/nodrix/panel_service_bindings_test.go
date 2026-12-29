package main

import (
	"bytes"
	"context"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
)

func TestServiceDraftActionsPreserveExactFields(t *testing.T) {
	sel := controller.InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "op-a", Fence: 3, Epoch: "epoch", WriterGeneration: "writer"}
	form := url.Values{"service_id": {"svc"}, "service_name": {"Service"}, "writer_generation": {"writer"}, "expected_revision": {"0"},
		"endpoint_id": {"client", "destination"}, "endpoint_role": {"client", "destination"}, "endpoint_address": {"public.example", "127.0.0.1"},
		"endpoint_protocol": {"tcp", "tcp"}, "endpoint_port": {"443", "8080"},
		"binding_selection": {selectionJSON(sel)}, "binding_endpoints": {"client destination"}, "path_run_id": {"path-a"}}
	d, err := readServiceForm(form)
	if err != nil {
		t.Fatal(err)
	}
	p := &panel{}
	form.Set("draft_action", "add_endpoint")
	if failure, err := p.serviceDraftAction(context.Background(), panelSession{}, d, form); err != nil || failure != nil || len(d.Endpoints) != 3 {
		t.Fatalf("add draft endpoint: %v %v", failure, err)
	}
	form.Set("draft_action", "remove_endpoint")
	form.Set("draft_endpoint", "2")
	if failure, err := p.serviceDraftAction(context.Background(), panelSession{}, d, form); err != nil || failure != nil || len(d.Endpoints) != 2 {
		t.Fatalf("remove draft endpoint: %v %v", failure, err)
	}
	if d.Bindings[0].Selection != sel || d.Bindings[0].Endpoints != "client destination" || d.Endpoints[1].Address != "127.0.0.1" || d.Paths[0] != "path-a" {
		t.Fatalf("draft changed: %#v", d)
	}
	change, err := parseServiceDraft(d)
	if err != nil || change.Endpoints[0].Role != "client" || change.Endpoints[1].Role != "destination" {
		t.Fatalf("roles changed across draft actions: %v %v", change.Endpoints, err)
	}
	form.Set("draft_action", "remove_binding")
	form.Set("draft_binding", "0")
	if failure, err := p.serviceDraftAction(context.Background(), panelSession{}, d, form); err != nil || failure != nil || len(d.Bindings) != 0 {
		t.Fatalf("remove draft binding: %v %v", failure, err)
	}
	form.Set("draft_action", "add_binding")
	form.Set("binding_option", selectionJSON(sel))
	if failure, err := p.serviceDraftAction(context.Background(), panelSession{}, d, form); err != nil || failure != nil || len(d.Bindings) != 1 || d.Bindings[0].Selection != sel {
		t.Fatalf("restore draft binding: %v %v", failure, err)
	}
}

func TestServiceBindingReplacementDraftAndOptions(t *testing.T) {
	central := controller.InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "op-a", Fence: 3, Epoch: "epoch", WriterGeneration: "writer"}
	returned := central
	returned.Source, returned.OperationID = "returned", "op-b"
	newFence := central
	newFence.Fence++
	other := central
	other.Resource = "frp:other"
	form := url.Values{
		"service_id": {"svc"}, "service_name": {"Service"}, "writer_generation": {"writer"}, "expected_revision": {"1"},
		"binding_selection": {selectionJSON(central)}, "binding_endpoints": {"entry destination"},
		"draft_action": {"add_binding"},
	}
	d, err := readServiceForm(form)
	if err != nil {
		t.Fatal(err)
	}
	d.Options = []controller.InspectSelection{central, returned, newFence, other}
	options := d.BindingOptions()
	if !options[0].Selected || options[0].Replace || options[1].Selected || !options[1].Replace ||
		options[2].Selected || !options[2].Replace || options[3].Selected || options[3].Replace {
		t.Fatalf("option states: %#v", options)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "service_edit")
		v.Ops.ServiceDraft = d
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
			t.Fatal(err)
		}
		raw := out.String()
		exact := `value="` + html.EscapeString(selectionJSON(central)) + `" disabled>`
		replacement := `value="` + html.EscapeString(selectionJSON(returned)) + `" >`
		for _, want := range []string{exact, replacement, panelText(lang, "service_binding_selected"), panelText(lang, "service_binding_replace"), panelText(lang, "service_binding_add_replace")} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s: option missing %q", lang, want)
			}
		}
	}
	p := &panel{}
	for _, selection := range []controller.InspectSelection{central, returned, returned, newFence} {
		form.Set("binding_option", selectionJSON(selection))
		if failure, err := p.serviceDraftAction(context.Background(), panelSession{}, d, form); err != nil || failure != nil {
			t.Fatalf("draft action: %v %v", failure, err)
		}
		change, err := parseServiceDraft(d)
		if err != nil || len(change.Bindings) != 1 || change.Bindings[0].Selection != selection ||
			strings.Join(change.Bindings[0].Endpoints, " ") != "entry destination" || change.ExpectedRevision != 1 {
			t.Fatalf("replacement lost draft: %#v, %v", change, err)
		}
	}
}

func TestServiceBindingDraftKeepsIndependentEndpoints(t *testing.T) {
	selection := controller.InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "op-a", Fence: 3, Epoch: "epoch", WriterGeneration: "writer"}
	form := url.Values{
		"service_id": {"svc"}, "service_name": {"Service"}, "writer_generation": {"writer"}, "expected_revision": {"0"},
		"endpoint_id": {"client", "ingress", "destination"}, "endpoint_address": {"public.example", "10.0.0.1", "127.0.0.1"},
		"endpoint_protocol": {"tcp", "tcp", "tcp"}, "endpoint_port": {"443", "8443", "8080"},
		"binding_selection": {selectionJSON(selection)}, "binding_endpoints": {"client ingress"},
	}
	draft, err := readServiceForm(form)
	if err != nil {
		t.Fatal(err)
	}
	change, err := parseServiceDraft(draft)
	if err != nil || len(change.Endpoints) != 3 || change.Endpoints[2].Address != "127.0.0.1" ||
		len(change.Bindings) != 1 || change.Bindings[0].Selection != selection ||
		strings.Join(change.Bindings[0].Endpoints, " ") != "client ingress" {
		t.Fatalf("draft lost endpoint or exact binding: %#v, %v", change, err)
	}
	form.Set("binding_endpoints", "")
	draft, err = readServiceForm(form)
	if err != nil {
		t.Fatal(err)
	}
	change, err = parseServiceDraft(draft)
	if err != nil || change.Bindings[0].Endpoints == nil || len(change.Bindings[0].Endpoints) != 0 {
		t.Fatalf("service-wide binding: %#v, %v", change.Bindings, err)
	}
}

func TestServiceDependencyReviewSSR(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "service_edit")
		v.Ops.ServiceDraft = &serviceDraft{
			Writer: "writer", Revision: "0",
			Endpoints: []serviceEndpointRow{{"entry", "public.example", "tcp", "443", "client"}, {"ingress", "10.0.0.1", "tcp", "8443", "ingress"}, {"destination", "127.0.0.1", "tcp", "8080", "destination"}},
			Bindings: []serviceBindingRow{
				{Selection: controller.InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "op-a"}, Endpoints: "entry ingress missing"},
				{Selection: controller.InspectSelection{Node: "node-b", Resource: "frp:two", Source: "returned", OperationID: "op-b"}},
			},
		}
		var out bytes.Buffer
		if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
			t.Fatal(err)
		}
		raw := out.String()
		start := strings.Index(raw, `data-preview-dependencies`)
		end := strings.Index(raw, `data-preview-paths`)
		if start < 0 || end <= start {
			t.Fatalf("%s: missing dependency review", lang)
		}
		review := raw[start:end]
		for _, want := range []string{`role="list" aria-labelledby="service-dependency-heading"`, `class="service-dependency-group" role="listitem"`, `class="service-dependency-links" role="list"`, `class="service-dependency-node" role="listitem"`} {
			if !strings.Contains(review, want) {
				t.Fatalf("%s: diagram missing %q", lang, want)
			}
		}
		if strings.Count(review, `class="service-dependency-group" role="listitem"`) != 2 || strings.Count(review, `class="service-dependency-node" role="listitem"`) != 4 {
			t.Fatalf("%s: incorrect dependency group or association count", lang)
		}
		for _, want := range []string{"node-a", "frp:one", "public.example:443", "10.0.0.1:8443", "missing", panelText(lang, "service_dependency_missing"), "node-b", "frp:two", panelText(lang, "service_dependency_all")} {
			if !strings.Contains(review, want) {
				t.Fatalf("%s: dependency review missing %q: %s", lang, want, review)
			}
		}
		if strings.Contains(review, "127.0.0.1") {
			t.Fatalf("%s: unassociated destination presented as binding", lang)
		}
		v.Ops.ServiceDraft = &serviceDraft{Writer: "writer", Revision: "0"}
		out.Reset()
		if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
			t.Fatal(err)
		}
		raw = out.String()
		start, end = strings.Index(raw, `data-preview-dependencies`), strings.Index(raw, `data-preview-paths`)
		if start < 0 || end <= start || strings.Contains(raw[start:end], "service-dependency-group") || !strings.Contains(raw[start:end], panelText(lang, "unknown")) {
			t.Fatalf("%s: empty dependency diagram is not empty", lang)
		}
	}
}

func TestServiceBindingOptionsIncludeBothRetainedSources(t *testing.T) {
	page := controller.BrowsePage[controller.ResourceInventory]{
		Epoch: "epoch", WriterGeneration: "writer",
		Items: []controller.ResourceInventory{{
			Node: "node-a", Resource: "frp:one", Fence: 9,
			CentralDesired: &controller.ResourceSnapshot{OperationID: "old", Fence: 4, Present: false},
			ReturnedState:  &controller.ResourceSnapshot{OperationID: "returned", Fence: 9, Present: true},
		}, {Node: "node-b", Resource: "frp:pending"}},
	}
	options := serviceSelectableBindings(page)
	if len(options) != 2 || options[0].Source != "central" || options[0].OperationID != "old" ||
		options[0].Fence != 9 || options[1].Source != "returned" || options[1].OperationID != "returned" ||
		options[1].Epoch != "epoch" || options[1].WriterGeneration != "writer" {
		t.Fatalf("retained source options: %#v", options)
	}
}

func TestServicePathLinkRequiresIndependentFullScope(t *testing.T) {
	var path controller.ServicePathEvidence
	if err := json.Unmarshal([]byte(`{"run_id":"run-a","plan_id":"plan-a","revision":2,"dependencies":[{"node":"node-a","resource":"*"},{"node":"node-b","resource":"*"}]}`), &path); err != nil {
		t.Fatal(err)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, count := range []int{0, 1, 2} {
			grants := []controller.AccessGrant{
				{Operation: "path_run", Node: "node-a", Resource: "*"},
				{Operation: "path_run", Node: "node-b", Resource: "*"},
			}
			v := panelPresentationFixture(lang, "service_edit")
			v.Human = true
			v.HumanView = &panelHumanView{Selected: &controller.HumanAccount{Grants: grants[:count]}}
			v.Ops.Service = &controller.ServiceView{Record: controller.ServiceRecord{ID: "svc", ServiceDocument: controller.ServiceDocument{Paths: []controller.ServicePathEvidence{path}}}}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), `href="/human/monitoring?view=paths&amp;id=run-a"`) != (count == 2) {
				t.Fatalf("%s: wrong path link with %d grants: %s", lang, count, out.String())
			}
			if !strings.Contains(out.String(), "run-a") {
				t.Fatalf("%s: missing retained reference", lang)
			}
		}
	}
}

func TestServicePickerRequiresResourceNavigation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, allowed := range []bool{false, true} {
			v := panelPresentationFixture(lang, "service_edit")
			v.Human = true
			v.HumanView = &panelHumanView{CanResources: allowed}
			v.Ops.ServiceDraft = &serviceDraft{Writer: "writer", Revision: "0"}
			var out bytes.Buffer
			if err := tpl.ExecuteTemplate(&out, "service_edit", v); err != nil {
				t.Fatal(err)
			}
			raw := out.String()
			if strings.Contains(raw, "data-service-binding-picker") != allowed {
				t.Fatalf("%s: resource grant %v: %s", lang, allowed, raw)
			}
			for _, value := range []string{panelText(lang, "service_endpoint_roles_help"), panelText(lang, "service_binding_scope"), `name="csrf"`} {
				if !strings.Contains(raw, value) {
					t.Fatalf("%s: missing %q", lang, value)
				}
			}
			defaultAction := `value="preview"`
			if allowed {
				defaultAction = `value="browse"`
			}
			if !strings.Contains(raw, `name="service_ui" value="1"`) ||
				!strings.Contains(raw, `name="draft_action" `+defaultAction+` formnovalidate hidden`) ||
				!strings.Contains(raw, `name="draft_action" value="save"`) {
				t.Fatalf("%s: missing explicit save or safe implicit action", lang)
			}
		}
	}
}

func TestServiceEndpointRoleRows(t *testing.T) {
	draft := &serviceDraft{Revision: "0", Endpoints: []serviceEndpointRow{{}, {Role: "destination"}}}
	change, err := parseServiceDraft(draft)
	if err != nil || len(change.Endpoints) != 1 || change.Endpoints[0].Role != "destination" || change.Endpoints[0].ID != "" {
		t.Fatalf("pass partial rows to validation and skip only empty ones: %+v, %v", change.Endpoints, err)
	}

	form := url.Values{"endpoint_id": {"destination"}, "endpoint_address": {"::1"}, "endpoint_protocol": {"tcp"}, "endpoint_port": {"443"}}
	d, err := readServiceForm(form)
	if err != nil || d.Endpoints[0].Role != "" {
		t.Fatal("inferred a role from a legacy ID")
	}
	form["endpoint_role"] = []string{"origin", "client"}
	if _, err = readServiceForm(form); err == nil {
		t.Fatal("accepted mismatched rows")
	}
	for _, host := range []string{"::1", "[::1]"} {
		if serviceSocket(host, uint16(443)) != "[::1]:443" || serviceSocket(host, "") != host {
			t.Fatalf("ambiguous address %s", host)
		}
	}
}

func TestServiceRevisionGuidance(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		v := panelPresentationFixture(lang, "service_edit")
		v.FailureClass = "conflict"
		v.FailureStage = "panel.service.save/service.revision"
		if viewFailureGuidance(v) != panelText(lang, "service_revision_help") || serviceValidationKey(v.FailureStage, v.FailureClass) != "service_revision_changed" {
			t.Fatal("revision conflict needs service guidance")
		}
		v.FailureStage = "panel.service.save/service.writer"
		v.FailureClass = "denied"
		if viewFailureGuidance(v) != panelText(lang, "ops_guidance_authority") || serviceValidationKey(v.FailureStage, v.FailureClass) != "" {
			t.Fatal("writer denial mislabeled as a revision conflict")
		}
	}
}
