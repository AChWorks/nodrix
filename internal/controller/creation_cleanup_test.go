package controller

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestNativeCreationCleanupArbitration(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CREATION_CLEANUP_DSN")
	if dsn == "" {
		t.Skip("requires a new private PostgreSQL fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || !strings.HasPrefix(cfg.Database, "nodrix_stage_b_test_") || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select disposable private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, e := Open(ctx, dsn, "epoch-a")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var existing int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&existing))
	if existing != 0 {
		t.Fatal("fixture not empty")
	}
	for _, node := range []string{"node-a", "node-b"} {
		cert := protocol.Digest([]byte(node + "-cert"))
		secret := node + "-fixture-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, e = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, Secret: secret})
		must(e)
	}
	actor := "local-uid:0"
	authority := creationCleanupAuthority{owner: func(uid uint32) bool { return uid == 0 }}
	features := protocol.ResourceFeatures()
	poll := func(node string, f []string) []protocol.Command {
		t.Helper()
		r, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp", "probe"}, ProbeControl: true, ResourceFeatures: f})
		must(e)
		return r.Commands
	}
	receipt := func(c protocol.Command, state, observed string, proof bool) {
		t.Helper()
		r := protocol.NewReceipt(c, state, "synthetic independently verified fixture")
		r.Observed = observed
		if c.Resource.Engine == "probe" && state == "verified" {
			r.ProbeRevision = c.Fingerprint()
		}
		if proof {
			r.CreationNativeIdentity = protocol.Digest([]byte(c.ID + "-native"))
			r.CreationNativeRevision = protocol.Digest([]byte(c.ID + "-revision"))
		}
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	commands := map[string]protocol.Command{}
	var endpoints []PairEndpoint
	for i, key := range []string{"clean", "removed", "shared", "unknown-result", "no-proof", "probe-shared", "rejected"} {
		node := "node-a"
		if key == "rejected" {
			node = "node-b"
		}
		endpoints = append(endpoints, PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "frp", Instance: key, FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", 24001+i)}}}})
	}
	p, e := (PairCreationDraft{WorkflowID: "failed-pair", Pair: CreationPair{"node-a", "node-b"}, Transfer: endpoints}).submission()
	must(e)
	review, e := s.previewOwnerCreation(ctx, p, actor)
	must(e)
	_, e = s.confirmHumanCreation(ctx, review, actor, creationLocalOwnerOrigin, creationOwnerAuthorizer(actor, authority.owner))
	must(e)
	for _, node := range []string{"node-a", "node-b"} {
		for _, c := range poll(node, features) {
			key := c.Resource.Instance
			commands[key] = c
			if key == "rejected" {
				receipt(c, "rejected", "", false)
			} else {
				receipt(c, "verified", "present", key != "no-proof")
			}
		}
	}
	if len(commands) != len(endpoints) {
		t.Fatal("initial plan was not fully dispatched")
	}
	view, e := s.ReadCreationPlan(ctx, p.WorkflowID)
	must(e)
	if view.Progress.State != "partial" {
		t.Fatal(view.Progress)
	}
	assertWorkflowProjectionParity(t, ctx, s, "node-a", "frp:removed")
	checkInventoryWorkflow := func(want bool) {
		t.Helper()
		page, err := s.ReadMonitoringInstances(ctx, BrowseQuery{Node: "node-a", Search: "frp:removed"})
		must(err)
		if len(page.Items) != 1 {
			t.Fatalf("expected one inventory row: %+v", page.Items)
		}
		found := false
		for _, c := range page.Items[0].Connections {
			found = found || c.Kind == connectionWorkflow && c.ID == p.WorkflowID
		}
		if found != want {
			t.Fatalf("inventory workflow association=%v, want %v: %+v", found, want, page.Items[0].Connections)
		}
	}
	checkInventoryWorkflow(true)
	prepare := func(id, action string, c protocol.Command) protocol.Command {
		t.Helper()
		q, e := s.PreviewOperation(ctx, protocol.Command{ID: id, Node: c.Node, Action: action, Resource: c.Resource}, actor)
		must(e)
		return q
	}
	removed := prepare("ordinary-remove", "remove", commands["removed"])
	must(s.SubmitPrepared(ctx, removed, actor))
	got := poll(removed.Node, features)
	if len(got) != 1 || got[0].ID != removed.ID {
		t.Fatal("ordinary removal not dispatched", got)
	}
	receipt(removed, "verified", "absent", false)
	view, e = s.ReadCreationPlan(ctx, p.WorkflowID)
	must(e)
	if view.Progress.State != "failed" || view.Progress.Failure == nil {
		t.Fatal("terminal failure not derived", view.Progress)
	}
	assertWorkflowProjectionParity(t, ctx, s, "node-a", "frp:removed")
	checkInventoryWorkflow(false)
	selection := func(c protocol.Command) InspectSelection {
		return InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	group := func(id string, c protocol.Command) error {
		_, e := s.SaveConnection(ctx, ConnectionChange{ID: id, ConnectionDocument: ConnectionDocument{Name: id, Members: []InspectSelection{selection(c)}}}, actor)
		return e
	}
	// A legitimate new relationship admitted before dispatch wins.
	must(group("preserve-shared", commands["shared"]))
	// A monitoring resource explicitly referencing this member is also
	// independent use, even without a connection or service association.
	target := commands["probe-shared"]
	raw, err := json.Marshal(target.Resource)
	must(err)
	probe := protocol.Resource{Engine: "probe", Instance: "keep-monitoring", Probe: &protocol.ProbeDefinition{
		Interval: "60s", Spec: protocol.NativeProbeSpec{ID: "keep-monitoring", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 24006,
			Dependency: &protocol.ProbeDependency{Node: target.Node, Epoch: target.Epoch, Resource: target.Resource.Key(), Fence: target.Fence, SpecSHA256: protocol.Digest(raw)}}}}
	monitor, err := s.PreviewOperation(ctx, protocol.Command{ID: "monitor-keep", Node: "node-b", Action: "ensure", Resource: probe}, actor)
	must(err)
	must(s.SubmitPrepared(ctx, monitor, actor))
	got = poll("node-b", features)
	if len(got) != 1 || got[0].ID != monitor.ID {
		t.Fatal("monitor not dispatched", got)
	}
	receipt(monitor, "verified", "present", false)
	staleEnsure := prepare("stale-ensure", "ensure", commands["clean"])
	s.creationCleanupAuthority.Store(&authority)
	oldFeatures := slices.DeleteFunc(slices.Clone(features), func(f string) bool { return f == protocol.ResourceFeatureCreationCleanup })
	if got = poll("node-a", oldFeatures); len(got) != 0 {
		t.Fatal("old agent received automatic cleanup", got)
	}
	got = poll("node-a", features)
	cleanup := map[string]protocol.Command{}
	for _, c := range got {
		if c.CreationCleanup == nil {
			t.Fatal("unguarded automatic removal")
		}
		cleanup[c.Resource.Instance] = c
	}
	if len(cleanup) != 2 || cleanup["clean"].ID == "" || cleanup["unknown-result"].ID == "" {
		t.Fatalf("cleanup selection=%+v", cleanup)
	}
	// Exact replay must return the existing two jobs, not create another.
	again := poll("node-a", features)
	if len(again) != 2 || again[0].Fingerprint() != got[0].Fingerprint() || again[1].Fingerprint() != got[1].Fingerprint() {
		t.Fatal("dispatch replay changed")
	}
	conflict := func(e error) {
		t.Helper()
		if !errors.Is(e, errCleanupInFlight) || !IsCreationCleanupConflictDiagnostic(diagnostic.Describe(e).Cause) {
			t.Fatal("missing exact actionable conflict", e)
		}
	}
	conflict(group("in-flight-use", commands["clean"]))
	_, e = s.PreviewOperation(ctx, protocol.Command{ID: "new-use", Node: "node-a", Action: "ensure", Resource: commands["clean"].Resource}, actor)
	conflict(e)
	conflict(s.SubmitPrepared(ctx, staleEnsure, actor))
	// Shared and unproven resources are preserved. Independent use remains available.
	must(group("independent-use", commands["no-proof"]))
	inspect := prepare("inspect-in-flight", "inspect", commands["clean"])
	must(s.SubmitPrepared(ctx, inspect, actor))
	receipt(cleanup["clean"], "verified", "absent", false)
	view, e = s.ReadCreationPlan(ctx, p.WorkflowID)
	must(e)
	if view.Progress.Failure == nil || view.Progress.Failure.OperationID != commands["removed"].ID || view.Progress.Failure.RemovalOperationID != removed.ID {
		t.Fatal("compensation rewrote original failure anchor", view.Progress)
	}

	receipt(cleanup["unknown-result"], "uncertain", "", false)
	conflict(group("unknown-use", commands["unknown-result"]))
	rec := prepare("reconcile-unknown", "reconcile", commands["unknown-result"])
	must(s.SubmitPrepared(ctx, rec, actor))
	got = poll("node-a", features)
	if len(got) != 2 {
		t.Fatal("read/reconcile path not available", got)
	}
	for _, c := range got {
		if c.ID == rec.ID {
			// Simulate exact Agent readback resolving the prior uncertain job.
			receipt(cleanup["unknown-result"], "rejected", "present", false)
			receipt(c, "verified", "present", false)
		} else if c.ID == inspect.ID {
			receipt(c, "verified", "absent", false)
		} else {
			t.Fatal("unexpected job", c)
		}
	}
	must(group("resolved-use", commands["unknown-result"]))
	recreate := prepare("recreate", "ensure", commands["clean"])
	must(s.SubmitPrepared(ctx, recreate, actor))
	got = poll("node-a", features)
	if len(got) != 1 || got[0].ID != recreate.ID {
		t.Fatal("fresh use after verified removal unavailable", got)
	}
	receipt(recreate, "verified", "present", true)

	later := prepare("later-ordinary-remove", "remove", recreate)
	must(s.SubmitPrepared(ctx, later, actor))
	got = poll("node-a", features)
	if len(got) != 1 || got[0].ID != later.ID {
		t.Fatal("later ordinary removal not admitted")
	}
	receipt(later, "verified", "absent", false)
	view, e = s.ReadCreationPlan(ctx, p.WorkflowID)
	must(e)
	if view.Progress.State != "failed" || view.Progress.Failure == nil || view.Progress.Failure.OperationID != commands["removed"].ID || view.Progress.Failure.RemovalOperationID != removed.ID {
		t.Fatal("later ordinary removal rewrote the terminal failure anchor")
	}
	t.Log("R1_TERMINAL_CAUSE_STABILITY_PASS")
	var version int
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version))
	if version != ControllerSchemaCurrent {
		t.Fatal("incorrect durable reader marker", version)
	}
	s.Close()
	s, e = Open(ctx, dsn, "epoch-a")
	must(e)
	view, e = s.ReadCreationPlan(ctx, p.WorkflowID)
	must(e)
	if view.Progress.State != "failed" {
		t.Fatal("restart changed failure state")
	}
	s.creationCleanupAuthority.Store(&authority)
	if got = poll("node-a", features); len(got) != 0 {
		t.Fatal("automatic removal repeated after restart", got)
	}
	t.Log("R1_CREATION_CLEANUP_PG_SHARED_USE_DISPATCH_REPLAY_RECONCILE_PASS")
	// Optional ordinary product backup/restore acceptance, using the exact
	// settled terminal history just qualified above. Only the isolated compact
	// destination also qualifies preparation of a replacement writer.
	full, compact := os.Getenv("NODRIX_TEST_CLEANUP_FULL_RESTORE_DSN"), os.Getenv("NODRIX_TEST_CLEANUP_COMPACT_RESTORE_DSN")
	if full != "" || compact != "" {
		type snapshot struct {
			Plan     CreationPlanView
			Jobs     map[string]Job
			Evidence map[string]recovery.ManagementEvidence
		}
		read := func(store *Store) snapshot {
			t.Helper()
			plan, err := store.ReadCreationPlan(ctx, p.WorkflowID)
			must(err)
			result := snapshot{Plan: plan, Jobs: map[string]Job{}, Evidence: map[string]recovery.ManagementEvidence{}}
			for _, c := range cleanup {
				j, err := store.Job(ctx, c.ID)
				must(err)
				if j.Receipt == nil || j.Receipt.ValidateFor(j.Command, "remote") != nil || j.Command.CreationCleanup == nil {
					t.Fatal("invalid saved guarded receipt", c.ID)
				}
				result.Jobs[c.ID] = j
			}
			for _, id := range []string{recreate.ID, removed.ID, rec.ID, monitor.ID, later.ID} {
				j, err := store.Job(ctx, id)
				must(err)
				result.Jobs[id] = j
			}
			tx, err := store.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
			must(err)
			defer tx.Rollback(ctx)
			for _, node := range []string{"node-a", "node-b"} {
				evidence, err := readControllerManagement(ctx, tx, node, "epoch-a")
				must(err)
				result.Evidence[node] = evidence
			}
			must(tx.Commit(ctx))
			return result
		}
		before := read(s)
		material := catalogFixtureMaterial(t, "epoch-a")
		for _, tc := range []struct {
			name, dsn string
			scope     recovery.BackupHistoryScope
		}{
			{"full", full, recovery.FullDatabase}, {"compact", compact, recovery.WithoutTelemetryHistory},
		} {
			t.Run("restore-"+tc.name, func(t *testing.T) {
				b, err := pgx.ParseConfig(tc.dsn)
				must(err)
				if b.Database != "nodrix_stage_b_test_cleanup_"+tc.name || b.Database == cfg.Database || b.Host != cfg.Host || b.Port != cfg.Port || b.User != cfg.User || b.Password != "" {
					t.Fatal("select distinct private cleanup restore target")
				}
				dir := t.TempDir()
				archive := filepath.Join(dir, "recovery.zip")
				m, err := s.CreateRecoveryBundle(ctx, archive, material, BackupOptions{HistoryScope: tc.scope})
				must(err)
				if m.Snapshot.SchemaVersion != version || m.DatabaseScope != string(tc.scope) {
					t.Fatal("lost schema or scope")
				}
				preview, err := PreviewRecoveryTarget(ctx, archive, b)
				must(err)
				recordPath := filepath.Join(dir, "restore-record")
				restored, err := RestoreRecoveryDatabaseRecorded(ctx, archive, RestoreDatabaseInput{Expected: preview, Target: b, ScratchParent: dir}, recordPath)
				must(err)
				if restored.State != RestoreIdentityVerified || restored.RestoredSchemaVersion != version || restored.RestoredEpoch != "epoch-a" {
					t.Fatal("restore identity", restored)
				}
				store, err := Open(ctx, tc.dsn, "epoch-a")
				must(err)
				defer store.Close()
				if !reflect.DeepEqual(read(store), before) {
					t.Fatal("restored terminal plan, guarded jobs, or management evidence differs")
				}
				if !reflect.DeepEqual(read(s), before) {
					t.Fatal("backup changed source history")
				}
				t.Log("R1_CREATION_CLEANUP_PRODUCT_RESTORE_PASS", tc.name)
				if tc.name == "compact" {
					// The selected replacement writer retains the actual schema
					// and history. Do not enroll an Agent or execute restored Jobs.
					store.Close()
					next := catalogFixtureMaterial(t, "epoch-a")
					block, _ := pem.Decode(next.Certificate)
					if block == nil {
						t.Fatal("missing fixture certificate")
					}
					leaf, err := x509.ParseCertificate(block.Bytes)
					must(err)
					record, err := ReadRestoreOperation(recordPath)
					must(err)
					in := WriterTransitionInput{Expected: record, SourceCertificatePEM: material.Certificate, SelectedCertificate: leaf}
					transition, err := PrepareRestoredWriter(ctx, recordPath, b, in)
					must(err)
					generation := protocol.WriterKey(leaf)
					if transition.State != "prepared" || transition.Generation != generation {
						t.Fatal("replacement writer not prepared")
					}
					replay, err := PrepareRestoredWriter(ctx, recordPath, b, in)
					must(err)
					if replay.State != "already_prepared" {
						t.Fatal("writer preparation replay changed")
					}
					bound, err := OpenWithWriterKey(ctx, tc.dsn, "epoch-a", generation)
					must(err)
					defer bound.Close()
					var schemaVersion int
					must(bound.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&schemaVersion))
					if schemaVersion != ControllerSchemaRecovered {
						t.Fatal("bound cleanup schema not retained", schemaVersion)
					}
					boundPlan, err := bound.ReadCreationPlan(ctx, p.WorkflowID)
					must(err)
					if !reflect.DeepEqual(boundPlan.Plan, before.Plan.Plan) || !reflect.DeepEqual(boundPlan.Progress, before.Plan.Progress) {
						t.Fatal("replacement writer changed retained terminal selection")
					}
					for id, want := range before.Jobs {
						job, err := bound.Job(ctx, id)
						must(err)
						if !reflect.DeepEqual(job, want) {
							t.Fatal("replacement writer changed exact saved job", id)
						}
					}
					if _, err = bound.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", WriterGeneration: generation, ResourceFeatures: features}); !errors.Is(err, ErrDenied) {
						t.Fatal("restored agent admitted without selected handover", err)
					}
					if !reflect.DeepEqual(read(s), before) {
						t.Fatal("replacement preparation changed source")
					}
					t.Log("R1_CREATION_CLEANUP_RESTORED_WRITER_SCHEMA_PASS")
				}

			})
		}
	}
}
