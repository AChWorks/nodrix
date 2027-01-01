package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestReleaseUpdateReview(t *testing.T) {
	digest := protocol.Digest([]byte("candidate"))
	f := url.Values{"os": {"linux"}, "arch": {"amd64"}, "release": {"v2"}, "source": {"accepted-local"}, "bytes": {"9"}, "sha256": {strings.ToUpper(digest)}}
	sel, err := reviewReleaseUpdate("node", f)
	if err != nil || sel.Artifact.SHA256 != digest || sel.Artifact.Bytes != 9 || sel.Source != "accepted-local" || sel.Release != "v2" || sel.OS != "linux" || sel.Arch != "amd64" || sel.Node != "node" {
		t.Fatal(sel, err)
	}
	raw, err := json.Marshal(sel)
	if err != nil {
		t.Fatal(err)
	}
	s := panelSession{ViewKey: "fixture"}
	sig := releaseUpdateSignature(s, string(raw))
	for range 2 {
		saved, e := reviewedReleaseUpdate(s, "node", string(raw), sig)
		if e != nil || saved != sel {
			t.Fatal("exact retry changed selection", e)
		}
	}
	for _, c := range []struct{ key, node, raw, sig string }{
		{"other", "node", string(raw), sig}, {"fixture", "other", string(raw), sig},
		{"fixture", "node", strings.Replace(string(raw), "v2", "v3", 1), sig},
		{"fixture", "node", string(raw), managementPathChangeSignature(s, string(raw))},
		{"", "node", string(raw), releaseUpdateSignature(panelSession{}, string(raw))},
	} {
		if _, err := reviewedReleaseUpdate(panelSession{ViewKey: c.key}, c.node, c.raw, c.sig); err == nil {
			t.Error("invalid review accepted")
		}
	}
	for k, v := range map[string]string{"os": "", "arch": "", "release": "  ", "source": "https://untrusted.invalid/file", "bytes": "0", "sha256": "bad"} {
		old := f.Get(k)
		f.Set(k, v)
		if _, err := reviewReleaseUpdate("node", f); err == nil {
			t.Error("invalid selection accepted", k)
		}
		f.Set(k, old)
	}
}

// Real owner HTTP and PostgreSQL queue. Synthetic Agent reports keep this
// fixture independent of the installed native deployment procedure.
func TestPanelReleaseUpdatePostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_UPDATES_PANEL_DSN")
	if dsn == "" {
		t.Skip("requires isolated empty PostgreSQL fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_updates_panel" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select private Unix socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	var tables int
	err = db.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	db.Close(ctx)
	must(err)
	if tables != 0 {
		t.Fatal("fixture must be empty")
	}
	const node, epoch = "agent-a", "update-epoch"
	s, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer s.Close()
	cert, secret := protocol.Digest([]byte(node)), "fixture-only-enrollment-secret-long"
	must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	n, err := s.Inventory(ctx, node)
	must(err)
	gen := n.ControllerWriterGeneration
	_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: gen, Secret: secret})
	must(err)
	identity := protocol.AgentRuntimeIdentity{OS: "linux", Arch: "amd64", Artifact: artifact.Identity{Bytes: 5, SHA256: protocol.Digest([]byte("prior"))}, PID: 10, BootID: "boot", StartTicks: "1"}
	poll := func() *protocol.AgentUpdateRequest {
		x, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: gen, ConfiguredAdapters: []string{}, AgentUpdate: true, Runtime: &protocol.AgentRuntimeReport{Identity: identity}})
		must(e)
		return x.AgentUpdate
	}
	if poll() != nil {
		t.Fatal("unexpected pending update")
	}
	panelConfig := panelTestConfig(t, t.TempDir())
	s.SetUpdateOwner(panelConfig.Owner)
	owner := openPanelTestClient(t, ctx, panelConfig, &backupManager{store: s, requestTimeout: 5 * time.Second}, "")
	const base = "/settings/updates"
	const detail = base + "?node=" + node
	owner.get(base, 303)
	owner.login()
	owner.request("POST", base, "application/x-www-form-urlencoded", strings.NewReader("node=agent-a&action=apply"), 403)
	build := controllerBuild()
	if build == nil || !strings.Contains(string(owner.get(base, 200)), build.Artifact.SHA256) || !strings.Contains(string(owner.get(detail, 200)), identity.Artifact.SHA256) {
		t.Fatal("missing observed executable identity")
	}
	target := protocol.Digest([]byte("candidate"))
	review, _ := owner.post(base, url.Values{"action": {"review"}, "node": {node}, "release": {"v2"}, "source": {"local"}, "sha256": {target}, "bytes": {"9"}, "os": {"linux"}, "arch": {"amd64"}}, 200)
	fa := switchFixtureView(t, owner, review, "fa", 200)
	selection, sig := opsValue(t, fa, "selection"), opsValue(t, fa, "signature")
	if selection != opsValue(t, review, "selection") || sig != opsValue(t, review, "signature") {
		t.Fatal("language changed reviewed identity")
	}
	apply := url.Values{"action": {"apply"}, "node": {node}, "selection": {selection}, "signature": {sig + "x"}}
	owner.post(base, apply, 422)
	if poll() != nil {
		t.Fatal("review or altered submission had effects")
	}
	apply.Set("signature", sig)
	_, status := owner.post(base, apply, 303)
	_, retry := owner.post(base, apply, 303)
	pending, err := s.LatestReleaseUpdate(ctx, node)
	must(err)
	if status != retry || pending == nil || !strings.Contains(status, pending.Request.ID) || pending.Request.Actor != "panel-owner:fixture-owner" || pending.Request.Artifact.SHA256 != target || pending.State != "queued" {
		t.Fatal("queue identity or replay")
	}
	req := poll()
	if req == nil || req.ID != pending.Request.ID {
		t.Fatal("reviewed selection not dispatched")
	}
	identity.PID++
	identity.Artifact = req.Artifact
	report := protocol.AgentUpdateReport{Operation: req.ID, Fingerprint: req.Fingerprint(), Phase: protocol.UpdateActivated, Activated: &identity}
	exchange := protocol.AgentUpdateExchange{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: gen, Report: &report}
	_, err = s.ExchangeAgentUpdate(ctx, node, exchange)
	must(err)
	if !strings.Contains(string(owner.get(status, 200)), `data-update-state="activated_waiting_reconnect"`) {
		t.Fatal("premature success without reconnect")
	}
	exchange.Runtime = &identity
	_, err = s.ExchangeAgentUpdate(ctx, node, exchange)
	must(err)
	if poll() != nil {
		t.Fatal("duplicate effect on retry")
	}
	for _, path := range []string{status, detail} {
		page := string(owner.get(path, 200))
		if !strings.Contains(page, `data-update-state="verified"`) || !strings.Contains(page, pending.NativeOperation) {
			t.Fatal("missing exact verified activation")
		}
	}
}

func TestPanelUpdatePresentation(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	n := protocol.NodeInventory{Node: "fixture-node", Enrolled: true}
	sel := protocol.AgentUpdateSelection{ID: "update-1", Node: n.Node, Release: "v1<script>", Source: "local", OS: "linux", Arch: "arm64", Artifact: artifact.Identity{Bytes: 5, SHA256: protocol.Digest([]byte("build"))}}
	for _, lang := range []string{"en", "fa"} {
		d := &panelUpdates{Controller: controllerBuild()}
		ops := &panelOperations{Updates: d, Nodes: []protocol.NodeInventory{n}, ReadComplete: true, Next: "?cursor=next"}
		page := panelPage{Page: "settings_updates", CSRF: "fixture", Ops: ops, Lang: lang}
		check := func(want ...string) string {
			t.Helper()
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "panel.html", page); err != nil {
				t.Fatal(err)
			}
			s := b.String()
			if strings.Contains(s, "v1<script>") {
				t.Fatal("unescaped release")
			}
			for _, v := range want {
				if !strings.Contains(s, v) {
					t.Errorf("%s missing %q", lang, v)
				}
			}
			return s
		}
		check("deployment-local", "update-prepare", "deployment-worker", "/settings/updates?cursor=next", panelText(lang, "update_controller_steps"))
		ops.Node = &n
		if strings.Contains(check(panelText(lang, "update_inactive")), `value="review"`) {
			t.Fatal("inactive node allowed review")
		}
		d.CanEdit = true
		check(`value="review"`, ".remote-update.json", panelText(lang, "update_values"))
		d.Review = &sel
		check("v1&lt;script&gt;", sel.Artifact.SHA256, panelText(lang, "update_impact"), `value="apply"`)
		d.Review = nil
		d.Operation = &controller.AgentUpdateStatus{Request: protocol.AgentUpdateRequest{AgentUpdateSelection: sel}, State: "rejected", Report: &protocol.AgentUpdateReport{Failure: "unavailable"}}
		check(panelText(lang, "management_status_rejected"), "unavailable", panelText(lang, "update_reject"))
		for _, state := range []string{"rolled_back", "rollback_waiting_reconnect"} {
			d.Operation.State = state
			key := "management_status_" + state
			if panelText(lang, key) == key {
				t.Fatal("missing status", key)
			}
			for _, reason := range []string{"preparation_failed", "release_selection", "recovery_unconfirmed"} {
				d.Operation.Report.Failure = reason
				if guidedLabel(lang, reason) == reason {
					t.Fatal("missing reason", reason)
				}
				check(panelText(lang, key), guidedLabel(lang, reason), reason)
			}
		}
	}
}
