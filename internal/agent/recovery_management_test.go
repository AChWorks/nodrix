package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func TestStageOfflineManagement(t *testing.T) {
	ctx := context.Background()
	for _, version := range []int{1, 2} {
		t.Run(map[int]string{1: "legacy", 2: "current"}[version], func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "source.db")
			a := &fakeEngine{state: map[string]bool{}}
			j := open(t, path, a)
			v, pending := recoveryResources()
			execute(t, j, cmd("same", "ensure", v, 0), "remote", "verified")
			localID := "local-take"
			if version == 2 {
				localID = "same"
			}
			execute(t, j, cmd(localID, "takeover", v, 0), "local", "verified")
			a.fail = true
			execute(t, j, cmd("interrupted", "ensure", pending, 0), "remote", "uncertain")
			if _, err := j.db.ExecContext(ctx, "UPDATE operations SET state='pending',receipt=NULL WHERE id='remote:interrupted'"); err != nil {
				j.Close()
				t.Fatal(err)
			}
			if version == 1 {
				if _, err := j.db.ExecContext(ctx, "UPDATE operations SET id=substr(id,instr(id,':')+1); UPDATE resources SET pending='interrupted' WHERE pending IS NOT NULL; PRAGMA user_version=1"); err != nil {
					j.Close()
					t.Fatal(err)
				}
			}
			j.Close()
			before := fileDigest(t, path)
			archive := filepath.Join(root, "archive")
			m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
			if err != nil {
				t.Fatal(err)
			}
			stage := filepath.Join(root, "stage")
			observation, err := StageOfflineManagement(ctx, archive, stage, m)
			if err != nil || observation.Evidence == nil || !reflect.DeepEqual(observation.Manifest, m) {
				t.Fatal("native observation unavailable", observation.FailureStage, observation.FailureClass, err)
			}
			evidence := observation.Evidence
			if len(evidence.Resources) != 2 || len(evidence.Operations) != 3 {
				t.Fatal("incomplete evidence", evidence)
			}
			if evidence.Resources[0].Fence != 1 || !evidence.Resources[0].LocalAuthority ||
				evidence.Resources[0].Local == nil || !evidence.Resources[0].Local.Managed ||
				evidence.Resources[1].Local.Pending == nil || *evidence.Resources[1].Local.Pending != (recovery.OperationIdentity{Source: "remote", ID: "interrupted"}) {
				t.Fatal("lost authority or pending reference", evidence.Resources)
			}
			if evidence.Operations[0].Identity != (recovery.OperationIdentity{Source: "local", ID: localID}) ||
				evidence.Operations[1].Identity != (recovery.OperationIdentity{Source: "remote", ID: "interrupted"}) ||
				evidence.Operations[1].State != "pending" || evidence.Operations[1].ReceiptSHA256 != "" ||
				evidence.Operations[2].Identity != (recovery.OperationIdentity{Source: "remote", ID: "same"}) {
				t.Fatal("lost source-qualified identity", evidence.Operations)
			}
			if fileDigest(t, path) != before || fileDigest(t, filepath.Join(stage, recovery.AgentJournalMember)) != m.Components[0].SHA256 ||
				fileDigest(t, filepath.Join(archive, recovery.AgentJournalMember)) != m.Components[0].SHA256 {
				t.Fatal("observation changed native evidence")
			}
		})
	}
}

func TestStageOfflineManagementHistoricalFailurePreservesStage(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "source.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	v, _ := recoveryResources()
	execute(t, j, cmd("historical", "ensure", v, 0), "remote", "verified")
	// Native-integrity-valid but malformed historical evidence. Ordinary
	// offline backup/staging deliberately preserves the original bytes.
	if _, err := j.db.ExecContext(ctx, "UPDATE operations SET receipt=CAST('fixture-private-invalid-receipt' AS BLOB)"); err != nil {
		j.Close()
		t.Fatal(err)
	}
	j.Close()
	before := fileDigest(t, path)
	archive, stage := filepath.Join(root, "archive"), filepath.Join(root, "stage")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil {
		t.Fatal("historical evidence must remain recoverable", err)
	}
	obs, err := StageOfflineManagement(ctx, archive, stage, m)
	if err != nil || obs.Evidence != nil || obs.FailureStage == "" || obs.FailureClass == "" {
		t.Fatal("failed historical observation not distinguished from staging", obs.FailureStage, obs.FailureClass, err)
	}
	if fileDigest(t, path) != before || fileDigest(t, filepath.Join(stage, recovery.AgentJournalMember)) != m.Components[0].SHA256 {
		t.Fatal("invalid history lost or mutated")
	}
	raw, err := json.Marshal(obs)
	if err != nil || strings.Contains(string(raw), "fixture-private-invalid-receipt") {
		t.Fatal("historical payload leaked")
	}
	// A stale accepted digest may never return usable evidence or publish.
	changed := m
	changed.Components = append([]recovery.AgentStateComponent(nil), m.Components...)
	changed.Components[0].SHA256 = protocol.Digest([]byte("wrong"))
	bad := filepath.Join(root, "bad")
	if obs, err := StageOfflineManagement(ctx, archive, bad, changed); err == nil || obs.Evidence != nil {
		t.Fatal("unverified artifact yielded management evidence")
	}
	requireAbsent(t, bad)
}

func managementFixtureDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_DIR")
	if dir == "" {
		t.Skip("requires disposable two-phase native recovery fixture")
	}
	if !filepath.IsAbs(dir) || filepath.Base(dir) != "management" {
		t.Fatal("explicit fixture artifact directory required")
	}
	return dir
}

func writeManagementFixture(t *testing.T, dir, name string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func readManagementFixture(t *testing.T, dir, name string, value any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatal(err)
	}
}

func managementFixtureConfig(t *testing.T, key, database string) *pgx.ConnConfig {
	t.Helper()
	cfg, err := pgx.ParseConfig(os.Getenv(key))
	if err != nil || cfg.Database != database || (!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") {
		t.Fatal("requires exact private recovery fixture database")
	}
	return cfg
}

// Phase one owns only a disposable native Controller and Agent fixtures.
// Capture the older Controller image, then advance actual local and central
// receipts/fences. The Python fixture stops and removes the entire source
// PostgreSQL cluster before phase two; no source credentials are needed.
func TestRestoredManagementCapture(t *testing.T) {
	dir := managementFixtureDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cfg := managementFixtureConfig(t, "NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN", "nodrix_stage_b_test_recovery_source")
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("fixture source unavailable", diagnostic.Describe(err))
	}
	defer conn.Close(ctx)
	var tables int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables); err != nil || tables != 0 {
		t.Fatal("source fixture must be empty", diagnostic.Describe(err))
	}
	s, err := controller.Open(ctx, cfg.ConnString(), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, node := range []string{"node-a", "node-b", "node-unreachable", "node-revoked"} {
		secret := strings.Repeat("fixture-"+node, 4)
		cert := protocol.Digest([]byte(node))
		if err := s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: "epoch-a", Secret: secret}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Revoke(ctx, "node-revoked"); err != nil {
		t.Fatal(err)
	}
	a := &fakeEngine{state: map[string]bool{}}
	path := filepath.Join(dir, "node-a.db")
	j := open(t, path, a)
	defer func() {
		if j != nil {
			j.Close()
		}
	}()
	v, v2 := recoveryResources()
	enqueue := func(c protocol.Command) {
		t.Helper()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
	}
	poll := func() {
		t.Helper()
		if _, err := s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", ConfiguredAdapters: []string{"stl"}}); err != nil {
			t.Fatal(err)
		}
	}
	deliver := func() {
		t.Helper()
		out, err := j.Outbox(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range out {
			if ev.Source == "remote" {
				err = s.AcceptReceipt(ctx, "node-a", ev.Receipt)
			} else {
				err = s.AcceptLocal(ctx, "node-a", protocol.LocalEvidence{Command: ev.Command, Receipt: ev.Receipt})
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := j.MarkSent(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	initial := cmd("same-id", "ensure", v, 0)
	enqueue(initial)
	poll()
	execute(t, j, initial, "remote", "verified")
	deliver()
	execute(t, j, cmd("same-id", "takeover", v, 0), "local", "verified")
	execute(t, j, cmd("return", "release", v, 1), "local", "verified")
	deliver()
	lost := cmd("lost-receipt", "inspect", v, 2)
	queued := cmd("not-seen-by-agent", "ensure", v2, 0)
	enqueue(lost)
	enqueue(queued)
	poll()
	// Fixture-only TLS material, generated in memory, never printed.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "disposable recovery fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	material := recoveryFixtureMaterial(t, dir, "epoch-a", cfg.ConnString(), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der)
	options := controller.BackupOptions{Native: controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}}
	start := time.Now()
	m, err := s.CreateRecoveryBundle(ctx, filepath.Join(dir, "old-controller.zip"), material, options)
	if err != nil {
		t.Fatal("native backup", err)
	}
	writeManagementFixture(t, dir, "controller-accepted.json", m)
	// These receipts are actually persisted and ACKed *after* the old
	// Controller snapshot, not fabricated comparison rows.
	execute(t, j, lost, "remote", "verified")
	execute(t, j, cmd("newer-take", "takeover", v, 2), "local", "verified")
	execute(t, j, cmd("local-pending-take", "takeover", v2, 0), "local", "verified")
	a.fail = true
	execute(t, j, cmd("local-pending", "ensure", v2, 1), "local", "uncertain")
	deliver()
	j.Close()
	j = nil
	for _, node := range []string{"node-a", "node-b", "node-orphan", "node-unreachable"} {
		p := filepath.Join(dir, node+".db")
		epoch := "epoch-a"
		if node == "node-unreachable" {
			epoch = "older-epoch"
		}
		if node != "node-a" {
			empty, err := Open(ctx, p, node, epoch, nil)
			if err != nil {
				t.Fatal(err)
			}
			empty.Close()
		}
		m, err := BackupOfflineState(ctx, p, node, epoch, filepath.Join(dir, node+"-archive"))
		if err != nil {
			t.Fatal(err)
		}
		writeManagementFixture(t, dir, node+"-accepted.json", m)
	}
	t.Logf("RESTORED_MANAGEMENT_CAPTURE_PASS elapsed_ms=%d", time.Since(start).Milliseconds())
}

func TestRestoredManagementObserve(t *testing.T) {
	dir := managementFixtureDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// The harness removes the actual source cluster before this test.
	if _, err := os.Lstat(filepath.Join(filepath.Dir(dir), "source")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("source PostgreSQL fixture must be absent")
	}
	if os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_SOURCE_DSN") != "" {
		t.Fatal("source credentials must not be supplied to offline phase")
	}
	cfg := managementFixtureConfig(t, "NODRIX_TEST_RECOVERY_MANAGEMENT_TARGET_DSN", "nodrix_stage_b_test_recovery_restore")
	archive := filepath.Join(dir, "old-controller.zip")
	var accepted recovery.Manifest
	readManagementFixture(t, dir, "controller-accepted.json", &accepted)
	preview, err := controller.PreviewRecoveryTarget(ctx, archive, cfg)
	if err != nil || preview.Target == nil || preview.Target.NonSystemRelations != 0 || !reflect.DeepEqual(accepted, preview.Source) {
		t.Fatal("independent accepted restore preview", err)
	}
	native := controller.NativeDumpProfile{}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"); service != "" {
		native.Service, native.ServiceFile = "fixture-target-native", service
	}
	record := filepath.Join(dir, "restore-operation")
	start := time.Now()
	result, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, controller.RestoreDatabaseInput{Expected: preview, Target: cfg, ScratchParent: dir, Native: native}, record)
	if err != nil || result.State != controller.RestoreIdentityVerified {
		t.Fatal("source-unavailable native restore", result.State, err)
	}
	t.Logf("RESTORED_MANAGEMENT_NATIVE_RESTORE_PASS elapsed_ms=%d", time.Since(start).Milliseconds())
	var selected []recovery.AgentManagementObservation
	for _, node := range []string{"node-a", "node-b", "node-orphan"} {
		var m recovery.AgentStateManifest
		readManagementFixture(t, dir, node+"-accepted.json", &m)
		obs, err := StageOfflineManagement(ctx, filepath.Join(dir, node+"-archive"), filepath.Join(dir, node+"-stage"), m)
		if err != nil || obs.Evidence == nil {
			t.Fatal("verified Agent evidence", node, obs.FailureStage, obs.FailureClass, err)
		}
		selected = append(selected, obs)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("target unavailable", diagnostic.Describe(err))
	}
	defer conn.Close(ctx)
	before := databaseContent(t, ctx, conn)
	operationBefore, err := controller.ReadRestoreOperation(record)
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	report, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || report.Identity.State != controller.RestoreIdentityMatches || !reflect.DeepEqual(report.Operation, operationBefore) {
		t.Fatal("offline comparison unavailable", report.Identity.State, err)
	}
	nodes := map[string]controller.RestoredNodeManagement{}
	for _, n := range report.Nodes {
		nodes[n.Node] = n
	}
	a := nodes["node-a"]
	if len(nodes) != 5 || !a.Registered || !a.Enrolled || a.Revoked || a.Comparison == nil ||
		nodes["node-b"].Comparison == nil || nodes["node-b"].State != "compared_saved_evidence" ||
		nodes["node-orphan"].Registered || nodes["node-orphan"].Comparison == nil ||
		nodes["node-unreachable"].State != "agent_evidence_not_selected" || nodes["node-unreachable"].Comparison != nil ||
		!nodes["node-revoked"].Revoked || nodes["node-revoked"].Comparison != nil {
		t.Fatal("node observation boundaries", nodes)
	}
	if a.Comparison.MatchingTerminalReceipts != 3 || len(a.Comparison.Authority) != 2 || len(a.Comparison.Operations) != 5 {
		t.Fatal("unexpected comparison", a.Comparison)
	}
	v, v2 := recoveryResources()
	r := a.Comparison.Authority[0]
	if r.Resource != v.Key() || r.State != "different_authority" || r.Controller.Fence != 2 || r.Controller.LocalAuthority ||
		r.Agent.Fence != 3 || !r.Agent.LocalAuthority || !r.Agent.Local.Managed ||
		r.Controller.Desired == nil || r.Controller.Returned == nil || r.Controller.Desired.Fence != 0 || r.Controller.Returned.Fence != 2 {
		t.Fatal("stale central authority/history not distinguished", r)
	}
	p := a.Comparison.Authority[1]
	if p.Resource != v2.Key() || p.Agent.Local.Pending == nil || p.Agent.Local.Pending.ID != "local-pending" || p.Agent.Fence != 1 || p.Controller.Fence != 0 {
		t.Fatal("lost unresolved local effect", p)
	}
	states := map[string]recovery.OperationDifference{}
	for _, op := range a.Comparison.Operations {
		states[op.Identity.Source+":"+op.Identity.ID] = op
	}
	lost := states["remote:lost-receipt"]
	if lost.State != "agent_receipt_only" || lost.Controller.State != "dispatched" || lost.Agent.Sent == nil || !*lost.Agent.Sent ||
		states["remote:not-seen-by-agent"].State != "controller_only" ||
		states["local:newer-take"].State != "agent_only" || states["local:local-pending"].State != "agent_only" ||
		states["local:local-pending-take"].State != "agent_only" {
		t.Fatal("missing or ambiguous receipt evidence", states)
	}
	if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
		t.Fatal("comparison changed restored native database")
	}
	for _, obs := range selected {
		for _, c := range obs.Manifest.Components {
			for _, suffix := range []string{"-archive", "-stage"} {
				if fileDigest(t, filepath.Join(dir, obs.Manifest.Node+suffix, c.Name)) != c.SHA256 {
					t.Fatal("comparison changed saved Agent bytes")
				}
			}
		}
	}
	operationAfter, err := controller.ReadRestoreOperation(record)
	if err != nil || !reflect.DeepEqual(operationBefore, operationAfter) {
		t.Fatal("comparison changed restore execution record", err)
	}
	// Selecting multiple snapshots for a node does not silently pick
	// one; unselected nodes remain unknown and the valid other selection
	// is not discarded. A different saved epoch must not be compared.
	duplicate := append(append([]recovery.AgentManagementObservation(nil), selected...), selected[0])
	r2, err := controller.ObserveRestoredManagement(ctx, record, cfg, duplicate)
	if err != nil || r2.Nodes[0].State != "multiple_agent_snapshots" || r2.Nodes[0].Comparison != nil || r2.Nodes[1].Comparison == nil {
		t.Fatal("multiple snapshot disposition", err)
	}
	var differentManifest recovery.AgentStateManifest
	readManagementFixture(t, dir, "node-unreachable-accepted.json", &differentManifest)
	different, err := StageOfflineManagement(ctx, filepath.Join(dir, "node-unreachable-archive"), filepath.Join(dir, "node-unreachable-stage"), differentManifest)
	if err != nil || different.Evidence == nil {
		t.Fatal("different-epoch artifact must remain usable independently", err)
	}
	otherEpoch := append(append([]recovery.AgentManagementObservation(nil), selected...), different)
	r2, err = controller.ObserveRestoredManagement(ctx, record, cfg, otherEpoch)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range r2.Nodes {
		if n.Node == "node-unreachable" && (n.State != "different_epoch" || n.Comparison != nil) {
			t.Fatal("foreign epoch compared")
		}
	}
	otherTarget := cfg.Copy()
	otherTarget.Database = "nodrix_stage_b_test_recovery_preview"
	mismatch, err := controller.ObserveRestoredManagement(ctx, record, otherTarget, selected)
	if err != nil || mismatch.Identity.State != controller.RestoreTargetDifferent || len(mismatch.Nodes) != 0 {
		t.Fatal("comparison escaped recorded destination", mismatch.Identity.State, err)
	}
	// Isolate a corrupted saved Controller row on this disposable target
	// after the positive read. Independent valid evidence survives.
	if _, err := conn.Exec(ctx, "UPDATE jobs SET fingerprint='fixture-invalid' WHERE id='same-id'"); err != nil {
		t.Fatal(err)
	}
	corruptBefore := databaseContent(t, ctx, conn)
	r3, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || r3.Nodes[0].State != "controller_evidence_unavailable" || r3.Nodes[0].Comparison != nil ||
		r3.Nodes[1].Comparison == nil || !reflect.DeepEqual(corruptBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("independent selected evidence lost or rewritten", err)
	}
	t.Logf("RESTORED_MANAGEMENT_OBSERVATION_PASS nodes=%d differences=%d elapsed_ms=%d source_absent=true no_writer_activation=true", len(nodes), len(a.Comparison.Operations), time.Since(start).Milliseconds())
}
