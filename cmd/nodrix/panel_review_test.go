package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestPanelGenerationAdmissionAndUncertainPublication(t *testing.T) {
	root := t.TempDir()
	mat := recoveryRuntimeMaterial(t, root, "generation-fixture", "synthetic-private-connection")
	path := installRecoveryRuntimeMaterial(t, root, mat)
	loaded, e := loadControllerRuntime(path)
	if e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	m := newBackupManager(&controllerRuntime{loadedController: loaded}, path)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	workerStopped := make(chan struct{})
	releaseWorker := make(chan struct{})
	var starts atomic.Int32
	m.startWorkers = func(ctx context.Context, _ *controller.Store, g backupGeneration) backupWorkers {
		n := starts.Add(1)
		stop, stopFn := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			<-stop.Done()
			if n == 1 {
				close(workerStopped)
				select {
				case <-releaseWorker:
				case <-ctx.Done():
				}
			}
		}()
		return backupWorkers{stopFn, done}
	}
	done := make(chan struct{})
	go func() { defer close(done); m.run(ctx) }()
	defer func() { cancel(); <-done }()
	<-m.ready
	old, _ := m.snapshot()
	_, release, e := m.admit(ctx, old.revision)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if release != nil {
			release()
		}
	}()
	applyDone := make(chan error, 1)
	edit := func(fields map[string]json.RawMessage) error {
		return updatePolicyRow(fields, "backup_schedules", "", func(row map[string]json.RawMessage) error {
			setPolicy(row, "catalog", root)
			setPolicy(row, "interval", "24h")
			setPolicy(row, "paused", true)
			return nil
		})
	}
	go func() { applyDone <- m.apply(ctx, old.revision, edit) }()
	select {
	case <-workerStopped:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	current, applying, uncertain := m.generationState()
	if !applying || uncertain || current.revision != old.revision {
		t.Fatal("wrong draining generation")
	}
	// A stale browser form cannot admit a new operation during draining.
	admitted := make(chan error, 1)
	go func() {
		_, finish, e := m.admit(ctx, old.revision)
		if finish != nil {
			finish()
		}
		admitted <- e
	}()
	close(releaseWorker)
	select {
	case <-applyDone:
		t.Fatal("published before manual work finished")
	case <-admitted:
		t.Fatal("admitted stale work before generation finished")
	case <-time.After(30 * time.Millisecond):
	}
	raw, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(raw, old.material.Config) {
		t.Fatal("config changed before drain")
	}
	release()
	release = nil
	if e = <-applyDone; e != nil {
		t.Fatal(diagnostic.Describe(e))
	}
	if e = <-admitted; e == nil {
		t.Fatal("stale revision admitted")
	}
	next, applying, uncertain := m.generationState()
	if applying || uncertain || next.revision == old.revision || starts.Load() != 2 {
		t.Fatal("new worker generation not uniquely started")
	}
	_, finish, e := m.admit(ctx, next.revision)
	if e != nil {
		t.Fatal(e)
	}
	finish()
	// Inject a failure after actual replacement, not a fabricated pre-write
	// rejection. The new disk bytes and previous loaded generation diverge.
	m.publish = func(path string, a, b []byte) error {
		if e := replacePanelSettings(path, a, b); e != nil {
			return e
		}
		return errors.New("fixture post-replacement sync failure")
	}
	if e = m.apply(ctx, next.revision, edit); e == nil {
		t.Fatal("uncertain publication accepted")
	}
	raw, e = os.ReadFile(path)
	if e != nil || bytes.Equal(raw, next.material.Config) {
		t.Fatal("fixture did not replace")
	}
	current, applying, uncertain = m.generationState()
	if !applying || !uncertain || current.revision != next.revision || starts.Load() != 2 {
		t.Fatal("uncertain generation incorrectly restarted")
	}
	if _, finish, e = m.admit(ctx, next.revision); e == nil || finish != nil {
		t.Fatal("stale manual generation admitted")
	}
	c := panelTestConfig(t, root)
	p := openPanelTestClient(t, ctx, c, m, "")
	p.login()
	p.get("/backups", 200)
	p.post("/backups/create", url.Values{"revision": {next.revision}, "scope": {"full_database"}}, 422)
	p.post("/backups/"+strings.Repeat("a", 32)+"/deliver", url.Values{"revision": {next.revision}, "confirm": {"yes"}}, 422)
	if e = m.apply(ctx, next.revision, edit); e == nil {
		t.Fatal("uncertain config blindly reapplied")
	}
}

func TestPanelLocalArtifactInput(t *testing.T) {
	root := t.TempDir()
	c := panelTestConfig(t, root)
	p := openPanelTestClient(t, context.Background(), c, nil, "")
	p.login()
	archive := writeReconciliationFixture(t, root, recoveryRuntimeMaterial(t, root, "reconciliation-fixture", "synthetic-private-connection"))
	// Legitimately group-writable archive (unlike executable config).
	if e := os.Chmod(archive, 0660); e != nil {
		t.Fatal(e)
	}
	if f, e := openConfig(archive); e == nil {
		f.Close()
		t.Fatal("fixture did not reproduce configuration permission rejection")
	}
	original, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	_, loc := p.post("/restore/import", url.Values{"kind": {"ordinary"}, "paths": {archive}}, 303)
	stored, e := os.ReadFile(filepath.Join(c.State, "restore-"+strings.TrimPrefix(loc, "/restore/"), "archive.zip"))
	if e != nil || !bytes.Equal(original, stored) {
		t.Fatal("local import changed bytes")
	}
	info, e := os.Stat(archive)
	if e != nil || info.Mode().Perm() != 0660 {
		t.Fatal("source permissions changed")
	}
	p.post("/restore/import", url.Values{"kind": {"ordinary"}, "paths": {root}}, 422)
	invalid := filepath.Join(root, "invalid.zip")
	if e = os.WriteFile(invalid, []byte("not a zip"), 0640); e != nil {
		t.Fatal(e)
	}
	p.post("/restore/import", url.Values{"kind": {"ordinary"}, "paths": {invalid}}, 422)
	if os.Geteuid() != 0 {
		if e = os.Chmod(archive, 0000); e != nil {
			t.Fatal(e)
		}
		defer os.Chmod(archive, 0660)
		p.post("/restore/import", url.Values{"kind": {"ordinary"}, "paths": {archive}}, 422)
	}
	// Optional alternate-account fixture, supplied by a separately authorized
	// test harness. Existing source ownership and mode must remain unchanged.
	if external := os.Getenv("NODRIX_PANEL_FOREIGN_ARCHIVE"); external != "" {
		before, e := os.Stat(external)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile(external)
		if e != nil {
			t.Fatal(e)
		}
		if f, e := openConfig(external); e == nil {
			f.Close()
			t.Fatal("foreign fixture did not reproduce rejection")
		}
		_, loc = p.post("/restore/import", url.Values{"kind": {"ordinary"}, "paths": {external}}, 303)
		stored, e = os.ReadFile(filepath.Join(c.State, "restore-"+strings.TrimPrefix(loc, "/restore/"), "archive.zip"))
		after, statErr := os.Stat(external)
		if e != nil || statErr != nil || !bytes.Equal(stored, raw) || !os.SameFile(before, after) || before.Mode() != after.Mode() {
			t.Fatal("foreign source identity or permissions changed")
		}
		t.Log("FOREIGN_ACCOUNT_ZIP_IMPORT_PASS")
	}
}

func panelReviewFixture(lang, page string) panelPage {
	source := recovery.Manifest{Version: 4, DatabaseScope: "full_database", Snapshot: recovery.Snapshot{Epoch: "source-fixture-epoch", Database: "source_fixture_db", SchemaVersion: 2, PostgreSQLVersion: 170012, StartedAt: time.Unix(1760000000, 0), Dependencies: &recovery.DependencyInventory{Connection: recovery.DatabaseConnection{Network: "unix", Endpoint: "/fixture/socket", Login: "source_login", EffectiveRole: "source_role", SourceSSLPolicy: "disable"}, Catalog: &recovery.DatabaseCatalog{DatabaseProperties: recovery.DatabaseProperties{Encoding: "UTF8"}, ReferencedRoles: []string{"missing_role"}, Tablespaces: []string{"missing_space"}, Extensions: []recovery.ExtensionReference{{Name: "fixture_ext", Version: "1.2", Schema: "source_schema"}}}}}}
	report := recoveryReconciliation{Source: source, SourceCatalogState: "observed", ReferenceState: "declared_unverified", Target: &controller.RestoreTarget{Database: "target_fixture_db", DatabaseOID: 99, PostgreSQLVersion: 170012, Roles: []controller.RestoreRole{{Name: "missing_role", Present: false}}, Tablespaces: []controller.RestoreTablespace{{Name: "missing_space", Present: false}}, Extensions: []controller.RestoreExtension{{Name: "fixture_ext", SourceVersion: "1.2", ExactVersionAvailable: false, InstalledVersion: ptrPanel("2.0"), InstalledSchema: ptrPanel("different_schema")}}}, Properties: []controller.RestoreProperty{{Name: "encoding", Source: "UTF8", Target: "LATIN1", State: "different"}}, Native: &controller.RestoreNativeObservation{State: "failed", Stage: "recovery.preview.native", Class: "database_authorization", SQLState: "42501"}, ClusterComparison: recovery.ClusterComparison{State: "different", SourceState: "observed", TargetState: "partial", Entries: []recovery.ClusterComparisonEntry{{Kind: "role", Name: "missing_role", State: "missing"}}}}
	report.catalogFindings()
	report.finding("native_database_client", "failed", "Resolve the native-client executable, authentication, trust or transport failure at the reported native stage.", nil)
	report.finding("database_cluster_observation", "unresolved", "Observe the independently selected cluster roles, memberships and tablespaces.", nil)
	id := strings.Repeat("a", 32)
	v := panelPage{Lang: lang, Dir: "ltr", Page: page, CSRF: "fixture", Owner: "fixture-owner", LanguageEN: "?lang=en", LanguageFA: "?lang=fa", Report: &report, Plan: &operatorRecoveryPlan{Report: report, Generation: "writer-fixture"}, PlanID: id, Import: &panelImport{ID: id, Manifest: source}, TargetConfig: "/fixture/destination.json", Writer: &controller.RecoveryWriterStatus{State: "prepared", Nodes: []controller.RecoveryNodeStatus{{Node: "pending-node", State: "enrollment_pending"}, {Node: "admitted-node", State: "admitted_no_contact"}, {Node: "revoked-node", State: "revoked"}}}}
	if lang == "fa" {
		v.Dir = "rtl"
	}
	if page == "backup" {
		v.Backup = &controller.BackupEntry{ID: id, State: controller.BackupFailed, ArtifactState: controller.BackupArtifactMissing, Completion: &controller.BackupCompletion{State: controller.BackupFailed, Failure: &controller.BackupFailure{Stage: "recovery.native_dump", Class: "native_exit"}}}
		one, two, thread := int64(123), int64(456), int64(7)
		d1 := controller.TelegramDestinationEvidence{Server: "http://fixture.invalid", ChatID: "12345", BotID: &one}
		d2 := controller.TelegramDestinationEvidence{Server: "http://fixture.invalid", ChatID: "12345", BotID: &two, MessageThreadID: &thread}
		v.Destinations = []panelDestinationView{{ID: "destination-generation-a", Evidence: d1}, {ID: "destination-generation-b", Evidence: d2}}
		v.Deliveries = []controller.BackupDeliveryEntry{{ID: id, State: controller.DeliveryOutcomeUnknown, Intent: &controller.BackupDeliveryIntent{Destination: d2}, Selection: &controller.BackupDeliverySelection{ID: "destination-generation-b", Destination: d2}}}
	}
	return v
}
func ptrPanel(s string) *string { return &s }

func TestPanelPopulatedRecoveryAndFailures(t *testing.T) {
	tpl, e := newPanelTemplate()
	if e != nil {
		t.Fatal(e)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"plan", "backup"} {
			v := panelReviewFixture(lang, page)
			var b bytes.Buffer
			if e = tpl.ExecuteTemplate(&b, "panel.html", v); e != nil {
				t.Fatal(e)
			}
			raw := b.Bytes()
			if page == "plan" {
				for _, value := range []string{"source_fixture_db", "target_fixture_db", "missing_role", "missing_space", "fixture_ext", "source_schema", "different_schema", "LATIN1", "42501", "pending-node", "admitted-node", "revoked-node", panelText(lang, "enrollment_pending"), panelText(lang, "admitted_no_contact"), panelText(lang, "revoked"), panelFindingAction(lang, v.Report.Findings[0].Action)} {
					requirePanelText(t, raw, value)
				}
			} else {
				for _, value := range []string{"recovery.native_dump", "native_exit", "destination-generation-a", "destination-generation-b", "12345", "456", panelText(lang, "bot_id"), panelText(lang, "outcome_unknown"), panelText(lang, "execution_failure")} {
					requirePanelText(t, raw, value)
				}
			}
		}
	}
	// Ensure future changes to the canonical native guidance cannot silently
	// remove Persian coverage.
	f, e := parser.ParseFile(token.NewFileSet(), "controller_reconciliation.go", nil, 0)
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "finding" || len(call.Args) != 4 {
			return true
		}
		literal, ok := call.Args[2].(*ast.BasicLit)
		if !ok {
			t.Error("native action lacks stable translation text")
			return true
		}
		s, e := strconv.Unquote(literal.Value)
		if e != nil {
			t.Error(e)
			return true
		}
		if panelFindingFA[s] == "" {
			t.Errorf("missing Persian native action: %s", s)
		}
		count++
		return true
	})
	if count == 0 {
		t.Fatal("no native actions checked")
	}
}
