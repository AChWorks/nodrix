package main

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/url"
	"regexp"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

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
	ownerURL := "/operations/" + inspection.ID + "/configuration-preview?lang=en"
	humanURL := "/human/jobs/" + inspection.ID + "/configuration-preview?lang=fa"
	form := func(id string) url.Values {
		return url.Values{
			"id": {id}, "tunnel": {"not-an-address"},
			"entry":    {"127.0.0.1:19003", "127.0.0.1:19006"},
			"end_port": {"19005", ""}, "backend": {"20000", "127.0.0.1:29876"},
			"frp_key": {"submitted-secret-must-not-render"},
		}
	}
	fields := regexp.MustCompile(`name="(tunnel|entry|end_port|backend)" value="([^"]*)"`)
	check := func(client *panelTestClient, path, id string) {
		t.Helper()
		body, _ := client.post(path, form(id), 422)
		requirePanelText(t, body, `name="tunnel" value="not-an-address"`)
		requirePanelText(t, body, `name="backend" value="127.0.0.1:29876"`)
		requirePanelText(t, body, inspection.ID+"/configuration-preview")
		excludeConnectionText(t, body, "submitted-secret-must-not-render", `name="prepared"`)
		corrected := url.Values{"id": {id}}
		for _, m := range fields.FindAllSubmatch(body, -1) {
			corrected.Add(string(m[1]), html.UnescapeString(string(m[2])))
		}
		corrected.Set("tunnel", "127.0.0.1:19002")
		review, _ := client.post(path, corrected, 200)
		var command protocol.Command
		must(json.Unmarshal([]byte(opsValue(t, review, "prepared")), &command))
		if command.ID != id || command.ConfigurationApplication == nil ||
			command.ConfigurationApplication.Selection.NativeRevision != receipt.NativeInstanceRevision ||
			command.ConfigurationApplication.Selection.NativeIdentity != receipt.NativeInstanceIdentity ||
			command.ConfigurationApplication.Target.Backhaul == nil ||
			len(command.ConfigurationApplication.Target.Backhaul.Native.Mappings) != 2 ||
			command.ConfigurationApplication.Target.Backhaul.Native.Mappings[1].Backend != "127.0.0.1:29876" {
			t.Fatal("corrected review lost draft or selected inspection")
		}
		if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("draft or review admitted a job", err)
		}
	}
	check(owner, ownerURL, "owner-invalid-draft")
	check(human, humanURL, "human-invalid-draft")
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
	account = save(account.Revision, []controller.AccessGrant{jobGrant})
	denied, _ := human.post(humanURL, form("preview-revoked-draft"), 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
	account = save(account.Revision, []controller.AccessGrant{previewGrant})
	denied, _ = human.post(humanURL, form("job-revoked-draft"), 403)
	excludeConnectionText(t, denied, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
	save(account.Revision, []controller.AccessGrant{jobGrant, previewGrant})
	return func() {
		t.Helper()
		stale, _ := owner.post(ownerURL, form("owner-stale-draft"), 422)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
		stale, _ = human.post(humanURL, form("human-stale-draft"), 409)
		excludeConnectionText(t, stale, "not-an-address", "127.0.0.1:29876", `name="prepared"`)
		for _, id := range []string{"preview-revoked-draft", "job-revoked-draft", "owner-stale-draft", "human-stale-draft"} {
			if _, err := store.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("denied or stale draft admitted a job", id, err)
			}
		}
	}
}
