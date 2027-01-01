package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"golang.org/x/net/html"
)

// Read the actual edit form, not the surrounding page or inert repeat-row
// template. Collect successful controls in the selected form.
func nativeConfigurationFormValues(t *testing.T, page []byte, action string) url.Values {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(string(page)))
	if err != nil {
		t.Fatal(err)
	}
	attr := func(n *html.Node, key string) (string, bool) {
		for _, a := range n.Attr {
			if a.Key == key {
				return a.Val, true
			}
		}
		return "", false
	}
	var form *html.Node
	var find func(*html.Node)
	find = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "template" {
			return
		}
		if n.Type == html.ElementNode && n.Data == "form" {
			if value, _ := attr(n, "action"); value == action {
				if form != nil {
					t.Fatal("duplicate native configuration forms")
				}
				form = n
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			find(child)
		}
	}
	find(doc)
	if form == nil {
		t.Fatal("missing native configuration form", action)
	}
	values := make(url.Values)
	var collect func(*html.Node)
	collect = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "template" {
				return
			}
			if _, disabled := attr(n, "disabled"); disabled {
				return
			}
			switch n.Data {
			case "input":
				name, named := attr(n, "name")
				kind, _ := attr(n, "type")
				if !named || name == "" || kind == "submit" || kind == "button" || kind == "reset" {
					return
				}
				if kind == "checkbox" || kind == "radio" {
					if _, checked := attr(n, "checked"); !checked {
						return
					}
				} else if kind != "" && kind != "text" && kind != "hidden" && kind != "number" && kind != "password" {
					t.Fatalf("unsupported native editor input type %q", kind)
				}
				value, present := attr(n, "value")
				if !present && (kind == "checkbox" || kind == "radio") {
					value = "on"
				}
				values.Add(name, value)
				return
			case "select":
				name, named := attr(n, "name")
				if !named || name == "" {
					return
				}
				if _, multiple := attr(n, "multiple"); multiple {
					t.Fatal("unsupported multiple select in native editor")
				}
				var first, selected *html.Node
				for option := n.FirstChild; option != nil; option = option.NextSibling {
					if option.Type != html.ElementNode || option.Data != "option" {
						continue
					}
					if _, disabled := attr(option, "disabled"); disabled {
						continue
					}
					if first == nil {
						first = option
					}
					if _, isSelected := attr(option, "selected"); isSelected {
						selected = option
					}
				}
				if selected == nil {
					selected = first
				}
				if selected == nil {
					t.Fatalf("empty native editor select %q", name)
				}
				value, present := attr(selected, "value")
				if !present {
					t.Fatalf("native editor option without value in %q", name)
				}
				values.Add(name, value)
				return
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(form)
	return values
}

func TestNativeConfigurationFormValues(t *testing.T) {
	page := `<form action="/other"><input name="entry" value="wrong"></form>` +
		`<form action="/edit"><input name="entry" value="a&amp;b"><input name="entry" value="second">` +
		`<template><input name="entry" value="inert"></template>` +
		`<input type="checkbox" name="unchecked" value="yes"><input type="checkbox" name="checked" value="yes" checked>` +
		`<select name="option"><option value="">default</option><option value="false" selected>false</option></select>` +
		`<select name="default"><option value="">default</option><option value="true">true</option></select></form>`
	got := nativeConfigurationFormValues(t, []byte(page), "/edit")
	want := url.Values{"entry": {"a&b", "second"}, "checked": {"yes"}, "option": {"false"}, "default": {""}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("successful controls = %v, want %v", got, want)
	}
}

// Exercise actual signed language POSTs against the retained inspection for
// both engines and roles. The native receipts remain synthetic.
func testNativeConfigurationLanguageScope(t *testing.T, ctx context.Context, store *controller.Store, inspection protocol.Command, receipt protocol.Receipt) {
	t.Helper()
	cfg := panelTestConfig(t, t.TempDir())
	owner := openPanelTestClient(t, ctx, cfg, &backupManager{store: store}, "")
	owner.login()
	account, err := store.SaveHumanAccount(ctx, controller.HumanAccountChange{
		HumanAccount: controller.HumanAccount{
			ID: "scope-" + inspection.Node, Revision: diagnostic.NewRequestID(), Enabled: true,
			Grants: []controller.AccessGrant{
				{Operation: "job", Node: inspection.Node, Resource: inspection.Resource.Key()},
				{Operation: "operation_preview", Node: inspection.Node, Resource: inspection.Resource.Key(), Action: protocol.NativeConfigurationAction},
			},
		},
		PasswordHash: cfg.PasswordHash,
	}, "fixture-owner")
	if err != nil {
		t.Fatal(err)
	}
	human := panelClientAt(t, owner.server)
	human.post("/login", url.Values{"owner": {account.ID}, "password": {panelTestPassword}}, 303)
	human.csrf = opsValue(t, human.get("/human/settings?lang=en", 200), "csrf")

	j := controller.Job{State: "verified", Command: inspection, Receipt: &receipt}
	o := &panelOperations{}
	fillConfigurationForm(o, j)
	if o.NativeEdit == nil {
		t.Fatal("missing inspected editor")
	}
	initial := configurationLanguageValues(o)
	var active, inactive, corrected string
	if b := inspection.Resource.Backhaul; b != nil {
		active, corrected = "tunnel", "127.0.0.1:19002"
		if b.Role == "client" {
			inactive = "accept_udp"
		} else if b.Native == nil {
			inactive = "bh_server_pprof"
		} else {
			inactive = "bh_client_retry_interval"
		}
	} else if inspection.Resource.FRP.Server != nil {
		active, inactive, corrected = "frp_port_start", "frp_server", "19004"
	} else {
		active, inactive, corrected = "frp_proxy_port", "frp_control", "19007"
	}
	for _, role := range []struct {
		name, path, languagePath string
		client                   *panelTestClient
	}{
		{"owner", "/operations/" + inspection.ID + "/configuration-preview", "/view-language", owner},
		{"human", "/human/jobs/" + inspection.ID + "/configuration-preview", "/human/catalog-language", human},
	} {
		for _, first := range []string{"en", "fa"} {
			second := "fa"
			if first == "fa" {
				second = "en"
			}
			input := make(url.Values)
			for key, values := range initial {
				input[key] = append([]string(nil), values...)
			}
			id := role.name + "-" + first + "-scope"
			input.Set("id", id)
			input.Set(active, "invalid-value")
			input.Set(inactive, "inactive-must-not-survive")
			input.Set("frp_key", "submitted-secret-must-not-survive")
			body, _ := role.client.post(role.path+"?lang="+first, input, 422)
			for _, lang := range []string{second, first} {
				state := humanCatalogViewValues(t, body)
				var draft configurationLanguageDraft
				if err := json.Unmarshal([]byte(state.Get("view_state")), &draft); err != nil {
					t.Fatal(err)
				}
				if draft.Values.Get(active) != "invalid-value" {
					t.Fatalf("%s lost invalid active field %s: %v", role.name, active, draft.Values)
				}
				if _, ok := draft.Values[inactive]; ok {
					t.Fatalf("%s signed inactive field %s", role.name, inactive)
				}
				for _, forbidden := range []string{"submitted-secret-must-not-survive", "fixture-token", "fixture-admin"} {
					if strings.Contains(state.Get("view_state"), forbidden) {
						t.Fatalf("%s signed protected value", role.name)
					}
				}
				body, _ = role.client.post(role.languagePath+"?lang="+lang, state, 422)
				requirePanelText(t, body, `<html lang="`+lang+`"`)
				requirePanelText(t, body, "invalid-value")
				excludeConnectionText(t, body, "inactive-must-not-survive", "submitted-secret-must-not-survive", `name="prepared"`)
			}
			form := nativeConfigurationFormValues(t, body, role.path)
			form.Set(active, corrected)
			review, _ := role.client.post(role.path, form, 200)
			var command protocol.Command
			if err := json.Unmarshal([]byte(opsValue(t, review, "prepared")), &command); err != nil {
				t.Fatal(err)
			}
			if command.ID != id || command.ConfigurationApplication == nil ||
				command.ConfigurationApplication.Selection.NativeRevision != receipt.NativeInstanceRevision ||
				command.ConfigurationApplication.Selection.NativeIdentity != receipt.NativeInstanceIdentity {
				t.Fatal("corrected preview lost selected inspection")
			}
			target := command.ConfigurationApplication.Target
			switch active {
			case "tunnel":
				if target.Backhaul == nil || target.Backhaul.Tunnel != corrected {
					t.Fatal("corrected Backhaul value lost")
				}
			case "frp_port_start":
				if target.FRP == nil || target.FRP.Server == nil || len(target.FRP.Server.AllowPorts) != 1 || target.FRP.Server.AllowPorts[0].Start != 19004 {
					t.Fatal("corrected FRP server range lost")
				}
			case "frp_proxy_port":
				if target.FRP == nil || target.FRP.Client == nil || len(target.FRP.Client.Proxies) != 1 || target.FRP.Client.Proxies[0].RemotePort != 19007 {
					t.Fatal("corrected FRP client proxy lost")
				}
			}
			if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("draft or preview admitted a job", err)
			}
		}
	}
}

// Called inside the native-server PostgreSQL fixture before the selected
// configuration changes. The returned check runs after its verified edit.
func testNativeConfigurationDrafts(t *testing.T, ctx context.Context, store *controller.Store, inspection protocol.Command, receipt protocol.Receipt) func() {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := panelTestConfig(t, t.TempDir())
	owner := openPanelTestClient(t, ctx, cfg, &backupManager{store: store}, "")
	owner.login()
	jobGrant := controller.AccessGrant{Operation: "job", Node: inspection.Node, Resource: inspection.Resource.Key()}
	previewGrant := controller.AccessGrant{Operation: "operation_preview", Node: inspection.Node, Resource: inspection.Resource.Key(), Action: protocol.NativeConfigurationAction}
	save := func(revision string, grants []controller.AccessGrant) controller.HumanAccount {
		t.Helper()
		change := controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: "native-draft-operator", Revision: diagnostic.NewRequestID(), Enabled: true, Grants: grants}, ExpectedRevision: revision}
		if revision == "" {
			change.PasswordHash = cfg.PasswordHash
		}
		account, err := store.SaveHumanAccount(ctx, change, "fixture-owner")
		must(err)
		return account
	}
	account := save("", []controller.AccessGrant{jobGrant, previewGrant})
	human := panelClientAt(t, owner.server)
	human.post("/login", url.Values{"owner": {account.ID}, "password": {panelTestPassword}}, 303)
	human.csrf = opsValue(t, human.get("/human/settings?lang=en", 200), "csrf")
	ownerURL := "/operations/" + inspection.ID + "/configuration-preview"
	humanURL := "/human/jobs/" + inspection.ID + "/configuration-preview"
	form := func(id string) url.Values {
		return url.Values{
			"id": {id}, "tunnel": {"not-an-address"},
			"entry":    {"127.0.0.1:19003", "127.0.0.1:19006"},
			"end_port": {"19005", ""}, "backend": {"20000", "127.0.0.1:29876"},
			"bh_server_pprof": {"false"}, "frp_key": {"submitted-secret-must-not-render"},
		}
	}
	check := func(client *panelTestClient, path, languagePath, id, first, second string) {
		t.Helper()
		before, err := store.ListJobs(ctx, controller.BrowseQuery{Node: inspection.Node, Limit: 100})
		must(err)
		partial := form(id)
		partial.Set("tunnel", "127.0.0.1:19002")
		partial["entry"][1] = ""
		rejected, _ := client.post(path+"?lang="+first, partial, 422)
		requirePanelText(t, rejected, missingBackhaulEntry(2).message(first))
		rejected, _ = client.post(languagePath+"?lang="+second, humanCatalogViewValues(t, rejected), 422)
		requirePanelText(t, rejected, missingBackhaulEntry(2).message(second))
		retained := nativeConfigurationFormValues(t, rejected, path)
		for _, key := range []string{"entry", "end_port", "backend", "tunnel"} {
			if !reflect.DeepEqual(retained[key], partial[key]) {
				t.Fatalf("invalid row lost %s: %v", key, retained[key])
			}
		}
		retained["entry"][1] = "127.0.0.1:19006"
		client.post(path+"?lang="+first, retained, 200)
		body, _ := client.post(path+"?lang="+first, form(id), 422)
		for _, lang := range []string{second, first} {
			state := humanCatalogViewValues(t, body)
			for _, forbidden := range []string{"submitted-secret-must-not-render", "fixture-token", "Receipt", "Resource"} {
				if strings.Contains(state.Get("view_state"), forbidden) {
					t.Fatalf("unsafe native language state contains %q", forbidden)
				}
			}
			body, _ = client.post(languagePath+"?lang="+lang, state, 422)
			requirePanelText(t, body, `<html lang="`+lang+`"`)
			requirePanelText(t, body, `name="tunnel" value="not-an-address"`)
			requirePanelText(t, body, `aria-invalid="true" aria-describedby="native-tunnel-error"`)
			requirePanelText(t, body, panelText(lang, "edit_tunnel_server"))
			requirePanelText(t, body, "<h1>"+panelText(lang, "configuration_apply")+"</h1>")
			requirePanelText(t, body, "<title>NODRIX · "+panelText(lang, "configuration_apply")+"</title>")
			requirePanelText(t, body, panelText(lang, "configuration_inspected"))
			requirePanelText(t, body, `name="backend" value="127.0.0.1:29876"`)
			requirePanelText(t, body, inspection.ID+"/configuration-preview")
			excludeConnectionText(t, body, "submitted-secret-must-not-render", `name="prepared"`)
		}
		corrected := nativeConfigurationFormValues(t, body, path)
		for key, want := range map[string][]string{
			"id": {id}, "tunnel": {"not-an-address"},
			"entry":    {"127.0.0.1:19003", "127.0.0.1:19006"},
			"end_port": {"19005", ""}, "backend": {"20000", "127.0.0.1:29876"},
			"bh_server_pprof": {"false"},
		} {
			if !reflect.DeepEqual(corrected[key], want) {
				t.Fatalf("native editor %s = %q, want %q", key, corrected[key], want)
			}
		}
		if _, err := readNativeConfigurationTarget(inspection.Resource, corrected); err == nil {
			t.Fatal("invalid tunnel unexpectedly accepted")
		}
		corrected.Set("tunnel", "127.0.0.1:19002")
		target, err := readNativeConfigurationTarget(inspection.Resource, corrected)
		must(err)
		expected := *inspection.Resource.Backhaul
		native := *expected.Native
		native.Mappings = append([]protocol.BackhaulMapping(nil), native.Mappings...)
		native.Mappings[1].Backend = "127.0.0.1:29876"
		expected.Tunnel, expected.Native = "127.0.0.1:19002", &native
		if !reflect.DeepEqual(target.Backhaul, &expected) {
			t.Fatal("corrected form changed more than tunnel and submitted mapping")
		}
		review, _ := client.post(path+"?lang="+first, corrected, 200)
		var command protocol.Command
		must(json.Unmarshal([]byte(opsValue(t, review, "prepared")), &command))
		if command.ID != id || command.ConfigurationApplication == nil ||
			command.ConfigurationApplication.Selection.NativeRevision != receipt.NativeInstanceRevision ||
			command.ConfigurationApplication.Selection.NativeIdentity != receipt.NativeInstanceIdentity ||
			command.ConfigurationApplication.Target.Backhaul == nil ||
			!reflect.DeepEqual(command.ConfigurationApplication.Target, target) ||
			len(command.ConfigurationApplication.Target.Backhaul.Native.Mappings) != 2 ||
			command.ConfigurationApplication.Target.Backhaul.Native.Mappings[1].Backend != "127.0.0.1:29876" {
			t.Fatal("corrected review lost draft or selected inspection")
		}
		// Switch a successful, signed review, then submit its actual Back to
		// edit form. Both languages and roles must retain the exact target.
		prepared, signature := opsValue(t, review, "prepared"), opsValue(t, review, "signature")
		review, _ = client.post(languagePath+"?lang="+second, humanCatalogViewValues(t, review), 200)
		requirePanelText(t, review, `<html lang="`+second+`"`)
		requirePanelText(t, review, panelText(second, "configuration_after"))
		back := nativeConfigurationFormValues(t, review, path)
		if back.Get("edit_draft") != "yes" || back.Get("prepared") != prepared || back.Get("signature") != signature {
			t.Fatal("language switch changed the signed back-to-edit review")
		}
		editor, _ := client.post(path+"?lang="+second, back, 200)
		requirePanelText(t, editor, `<bdi dir="ltr">`+inspection.Resource.Backhaul.Tunnel+`</bdi>`)
		excludeConnectionText(t, editor, "native-tunnel-error")
		for _, lang := range []string{first, second} {
			state := humanCatalogViewValues(t, editor)
			for _, forbidden := range []string{"submitted-secret-must-not-render", "fixture-token", "Receipt", "Resource"} {
				if strings.Contains(state.Get("view_state"), forbidden) {
					t.Fatalf("unsafe reopened language state contains %q", forbidden)
				}
			}
			editor, _ = client.post(languagePath+"?lang="+lang, state, 200)
			requirePanelText(t, editor, `<html lang="`+lang+`"`)
			requirePanelText(t, editor, inspection.ID+"/configuration-preview")
			reopened := nativeConfigurationFormValues(t, editor, path)
			for key, want := range map[string][]string{
				"id": {id}, "tunnel": {"127.0.0.1:19002"},
				"entry":    {"127.0.0.1:19003", "127.0.0.1:19006"},
				"end_port": {"19005", ""}, "backend": {"20000", "127.0.0.1:29876"},
				"bh_server_pprof": {"false"},
			} {
				if !reflect.DeepEqual(reopened[key], want) {
					t.Fatalf("reopened editor %s = %q, want %q", key, reopened[key], want)
				}
			}
			reopenedTarget, err := readNativeConfigurationTarget(inspection.Resource, reopened)
			must(err)
			if !reflect.DeepEqual(reopenedTarget, target) {
				t.Fatal("back to edit changed the reviewed target")
			}
		}
		if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("draft, review, language switch or back to edit admitted a job", err)
		}
		after, err := store.ListJobs(ctx, controller.BrowseQuery{Node: inspection.Node, Limit: 100})
		must(err)
		if !reflect.DeepEqual(before.Items, after.Items) || before.NextCursor != after.NextCursor {
			t.Fatal("draft, review, language switch or back to edit changed the queue")
		}
	}
	for _, role := range []struct {
		name, path, languagePath string
		client                   *panelTestClient
	}{
		{"owner", ownerURL, "/view-language", owner},
		{"human", humanURL, "/human/catalog-language", human},
	} {
		check(role.client, role.path, role.languagePath, role.name+"-en-draft", "en", "fa")
		check(role.client, role.path, role.languagePath, role.name+"-fa-draft", "fa", "en")
	}
	for _, tc := range []struct {
		client *panelTestClient
		path   string
		id     string
	}{
		{owner, ownerURL, "owner-invalid-row"},
		{human, humanURL, "human-invalid-row"},
	} {
		input := form(tc.id)
		input.Set("tunnel", "127.0.0.1:19002")
		input["end_port"][0] = "invalid-port"
		body, _ := tc.client.post(tc.path, input, 422)
		requirePanelText(t, body, `name="end_port" value="invalid-port"`)
		requirePanelText(t, body, `name="backend" value="127.0.0.1:29876"`)
		excludeConnectionText(t, body, "submitted-secret-must-not-render", `name="prepared"`)
		if _, err := store.Job(ctx, tc.id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("invalid row admitted a job", err)
		}
	}
	// A typed but unchanged target is rejected by preview rather than the
	// field decoder; it must return to the same editor too.
	for _, tc := range []struct {
		client *panelTestClient
		path   string
		id     string
	}{
		{owner, ownerURL, "owner-unchanged-draft"},
		{human, humanURL, "human-unchanged-draft"},
	} {
		input := form(tc.id)
		input.Set("tunnel", "127.0.0.1:19001")
		input["backend"][1] = ""
		input.Set("bh_server_pprof", "false")
		body, _ := tc.client.post(tc.path, input, 422)
		requirePanelText(t, body, `name="tunnel" value="127.0.0.1:19001"`)
		requirePanelText(t, body, `name="entry" value="127.0.0.1:19006"`)
		excludeConnectionText(t, body, "submitted-secret-must-not-render", `name="prepared"`)
		if _, err := store.Job(ctx, tc.id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unchanged preview admitted a job", err)
		}
	}
	ownerBeforeStale, _ := owner.post(ownerURL+"?lang=en", form("owner-language-stale"), 422)
	humanBeforeStale, _ := human.post(humanURL+"?lang=fa", form("human-language-stale"), 422)
	ownerState := humanCatalogViewValues(t, ownerBeforeStale)
	humanState := humanCatalogViewValues(t, humanBeforeStale)
	reopenedState := func(client *panelTestClient, path, id string) url.Values {
		input := form(id)
		input.Set("tunnel", "127.0.0.1:19002")
		review, _ := client.post(path+"?lang=en", input, 200)
		editor, _ := client.post(path+"?lang=en", nativeConfigurationFormValues(t, review, path), 200)
		return humanCatalogViewValues(t, editor)
	}
	ownerReopened := reopenedState(owner, ownerURL, "owner-reopened-stale")
	humanReopened := reopenedState(human, humanURL, "human-reopened-stale")
	for _, role := range []struct {
		client *panelTestClient
		path   string
		state  url.Values
	}{
		{owner, "/view-language", ownerState}, {human, "/human/catalog-language", humanState},
		{owner, "/view-language", ownerReopened}, {human, "/human/catalog-language", humanReopened},
	} {
		role.client.request("POST", role.path, "application/x-www-form-urlencoded", strings.NewReader(role.state.Encode()), 403)
		role.client.post(role.path, url.Values{"view_state": {role.state.Get("view_state") + "x"}, "view_signature": {role.state.Get("view_signature")}}, 400)
	}
	otherOwner := panelClientAt(t, owner.server)
	otherOwner.login()
	otherOwner.post("/view-language?lang=fa", ownerState, 400)
	otherOwner.post("/view-language?lang=fa", ownerReopened, 400)
	otherHuman := panelClientAt(t, owner.server)
	otherHuman.post("/login", url.Values{"owner": {account.ID}, "password": {panelTestPassword}}, 303)
	otherHuman.csrf = opsValue(t, otherHuman.get("/human/settings?lang=en", 200), "csrf")
	otherHuman.post("/human/catalog-language?lang=en", humanState, 400)
	otherHuman.post("/human/catalog-language?lang=en", humanReopened, 400)
	account = save(account.Revision, []controller.AccessGrant{jobGrant})
	denied, _ := human.post("/human/catalog-language?lang=en", humanState, 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="view_state"`, `name="prepared"`)
	denied, _ = human.post("/human/catalog-language?lang=en", humanReopened, 403)
	excludeConnectionText(t, denied, "127.0.0.1:29876", `name="view_state"`, `name="prepared"`)
	denied, _ = human.post(humanURL, form("preview-revoked-draft"), 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
	account = save(account.Revision, []controller.AccessGrant{previewGrant})
	denied, _ = human.post("/human/catalog-language?lang=en", humanState, 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="view_state"`, `name="prepared"`)
	denied, _ = human.post("/human/catalog-language?lang=en", humanReopened, 403)
	excludeConnectionText(t, denied, "127.0.0.1:29876", `name="view_state"`, `name="prepared"`)
	denied, _ = human.post(humanURL, form("job-revoked-draft"), 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
	save(account.Revision, []controller.AccessGrant{jobGrant, previewGrant})
	return func() {
		t.Helper()
		stale, _ := owner.post("/view-language?lang=fa", ownerState, 422)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", "native-configuration-edit", `name="prepared"`)
		stale, _ = human.post("/human/catalog-language?lang=en", humanState, 409)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", "native-configuration-edit", `name="view_state"`, `name="prepared"`)
		stale, _ = owner.post("/view-language?lang=fa", ownerReopened, 422)
		excludeConnectionText(t, stale, "127.0.0.1:29876", "native-configuration-edit", `name="prepared"`)
		stale, _ = human.post("/human/catalog-language?lang=en", humanReopened, 409)
		excludeConnectionText(t, stale, "127.0.0.1:29876", "native-configuration-edit", `name="view_state"`, `name="prepared"`)
		stale, _ = owner.post(ownerURL, form("owner-stale-draft"), 422)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
		stale, _ = human.post(humanURL, form("human-stale-draft"), 409)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
		for _, id := range []string{"owner-reopened-stale", "human-reopened-stale", "preview-revoked-draft", "job-revoked-draft", "owner-stale-draft", "human-stale-draft"} {
			if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("denied or stale draft admitted a job", id, err)
			}
		}
	}
}
