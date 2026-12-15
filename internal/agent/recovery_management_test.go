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
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/alexedwards/argon2id"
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
	sp := openSpool(t, path, 1<<20)
	if _, _, err := sp.Append(ctx, fixtureObservation()); err != nil {
		sp.Close()
		t.Fatal(err)
	}
	sp.Close()
	before := fileDigest(t, path)
	archive, stage := filepath.Join(root, "archive"), filepath.Join(root, "stage")
	m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if err != nil {
		t.Fatal("historical evidence must remain recoverable", err)
	}
	obs, err := StageOfflineManagement(ctx, archive, stage, m)
	if err != nil || obs.Evidence != nil || obs.FailureStage == "" || obs.FailureClass == "" ||
		obs.Telemetry == nil || obs.Telemetry.Evidence == nil || obs.Telemetry.Evidence.Next.Sequence != 1 {
		t.Fatal("failed historical observation not isolated from staging and telemetry", obs.FailureStage, obs.FailureClass, err)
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
	if obs, err := StageOfflineManagement(ctx, archive, bad, changed); err == nil || obs.Evidence != nil || obs.Telemetry != nil {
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
	life := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	registry := engine.Registry{"stl": a, "backhaul": life}
	var certFixture certificateFixture
	var tuneFixture writerTuningFixture
	if writerTuningMode() {
		tuneFixture = writerTuningAdapter(t, dir, a, false)
		registry["stl"] = tuneFixture
	}
	if writerCertificateMode() {
		certFixture = writerCertificateAdapter(t, dir, true)
		registry["frp"] = certFixture
	}
	j, err := Open(ctx, path, "node-a", "epoch-a", registry)
	if err != nil {
		t.Fatal(err)
	}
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
		if _, err := s.Poll(ctx, "node-a", protocol.PollRequest{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", ConfiguredAdapters: j.adapterRegistry().Configured(), ResourceFeatures: protocol.ResourceFeatures()}); err != nil {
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
	// In the existing writer-only recovery fixture, exercise both real
	// source-schema cases: a full snapshot already containing the new
	// lifecycle records and a compact snapshot preceding their creation.
	// Native effects here are deliberately synthetic.
	writer := os.Getenv("NODRIX_TEST_RECOVERY_WRITER") == "1"
	postSnapshotLifecycle := os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_COMPACT") == "1"
	instance, nativeBackhaul := writerLifecycleResource()
	submitNative := func(c protocol.Command) (protocol.Command, protocol.Receipt) {
		t.Helper()
		enqueue(c)
		poll()
		got, err := s.Job(ctx, c.ID)
		if err != nil || got.State != "dispatched" {
			t.Fatal("native fixture dispatch", got, err)
		}
		r := execute(t, j, got.Command, "remote", "verified")
		deliver()
		return got.Command, r
	}
	if writerCertificateMode() {
		if !writer || !nativeBackhaul {
			t.Fatal("certificate scenario requires the writer and native Backhaul fixture")
		}
		// Even the compact snapshot contains the original FRP resource,
		// before the certificate/lifecycle history advances its intent.
		submitNative(cmd("writer-cert-ensure", "ensure", writerCertificateSpec(), 0))
		if !postSnapshotLifecycle {
			captureWriterCertificateHistory(t, j, dir, certFixture, submitNative)
		}
	}
	if writerPlainMode() {
		if !writer || !nativeBackhaul {
			t.Fatal("plain scenario requires the writer and native Backhaul fixture")
		}
		if !postSnapshotLifecycle {
			captureWriterPlainHistory(t, dir, submitNative)
		}
	}
	if writerTuningMode() && !postSnapshotLifecycle {
		captureWriterTuningHistory(t, dir, tuneFixture, submitNative)
	}
	stopInstance := func() {
		c := cmd("writer-lifecycle-read", "inspect", instance, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		enqueue(c)
		poll()
		r := execute(t, j, c, "remote", "verified")
		deliver()
		stop, e := protocol.InstanceActionFromInspection(c, r, "writer-lifecycle-stop", "stop")
		if e != nil {
			t.Fatal(e)
		}
		enqueue(stop)
		poll()
		stopped := execute(t, j, stop, "remote", "verified")
		if stopped.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal(stopped)
		}
		deliver()
	}
	createInstance := func() {
		create := cmd("writer-lifecycle-create", "ensure", instance, 0)
		enqueue(create)
		poll()
		execute(t, j, create, "remote", "verified")
		deliver()
	}
	if writer && (!nativeBackhaul || !postSnapshotLifecycle) {
		createInstance()
		if !postSnapshotLifecycle {
			stopInstance()
		}
	}
	// Saved telemetry evidence is independent of the management journal.
	// Node A has an exact pending publication already accepted at the
	// snapshot; node B has a fully ACKed publication.
	sample := fixtureObservation()
	rawSample, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	spoolA := openSpool(t, path, int64(len(rawSample)))
	defer func() {
		if spoolA != nil {
			spoolA.Close()
		}
	}()
	spoolB, err := OpenTelemetrySpool(ctx, filepath.Join(dir, "node-b.db"), "node-b", "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if spoolB != nil {
			spoolB.Close()
		}
	}()
	publish := func(sp *TelemetrySpool, node string, ack bool) protocol.TelemetryPublication {
		t.Helper()
		observation := sample
		observation.Node = node
		if _, _, err := sp.Append(ctx, observation); err != nil {
			t.Fatal(err)
		}
		p, fresh, send, err := sp.prepareDelivery(ctx, protocol.TelemetryPosition{})
		if err != nil || !fresh || !send || p.Sequence == 0 {
			t.Fatal("durable telemetry preparation", err)
		}
		position, err := s.AcceptTelemetry(ctx, node, p)
		if err != nil || position != p.TelemetryPosition {
			t.Fatal("native telemetry acceptance", err)
		}
		if ack {
			if err := sp.completeDelivery(ctx, position); err != nil {
				t.Fatal(err)
			}
		}
		return p
	}
	pending := publish(spoolA, "node-a", false)
	publish(spoolB, "node-b", true)
	// An independently retired stream must not be merged into the
	// selected local spool's incarnation.
	retired := pending
	retired.Stream = "fixture-retired-stream"
	if _, err := s.AcceptTelemetry(ctx, "node-a", retired); err != nil {
		t.Fatal("retired stream evidence", err)
	}
	// Fixture-only TLS material, generated in memory, never printed.
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "disposable recovery fixture"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	material := recoveryFixtureMaterial(t, dir, "epoch-a", cfg.ConnString(), tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der)
	options := controller.BackupOptions{Native: controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}}
	if os.Getenv("NODRIX_TEST_RECOVERY_MANAGEMENT_COMPACT") == "1" {
		options.HistoryScope = recovery.WithoutTelemetryHistory
	}
	// Exercise a real later unbound Controller schema through the ordinary
	// account operation in the operator TLS fixture, not a fabricated marker.
	advancedOperator := os.Getenv("NODRIX_TEST_RECOVERY_OPERATOR_ADVANCED") == "1"
	if advancedOperator {
		hash, err := argon2id.CreateHash("disposable-recovery-fixture", argon2id.DefaultParams)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.SaveHumanAccount(ctx, controller.HumanAccountChange{
			HumanAccount: controller.HumanAccount{ID: "recovery-fixture-operator", Revision: diagnostic.NewRequestID(), Grants: []controller.AccessGrant{}, Enabled: true},
			PasswordHash: hash,
		}, "fixture")
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
	}
	start := time.Now()
	m, err := s.CreateRecoveryBundle(ctx, filepath.Join(dir, "old-controller.zip"), material, options)
	if err != nil {
		t.Fatal("native backup", err)
	}
	writeManagementFixture(t, dir, "controller-accepted.json", m)
	if advancedOperator && m.Snapshot.SchemaVersion != 15 {
		t.Fatalf("advanced operator source schema %d want 15", m.Snapshot.SchemaVersion)
	}
	if writer {
		want := 3
		if nativeBackhaul {
			want = 5
		}
		if writerCertificateMode() {
			want = 7
		}
		if writerPlainMode() {
			want = 9
		}
		if writerTuningMode() {
			want = 11
		}
		if writerProtectedMode() {
			want = 13
		}
		if postSnapshotLifecycle {
			want = 1
		}
		if m.Snapshot.SchemaVersion != want {
			t.Fatalf("source lifecycle snapshot schema %d want %d", m.Snapshot.SchemaVersion, want)
		}
		if postSnapshotLifecycle {
			if nativeBackhaul {
				createInstance()
			}
			stopInstance()
			if writerCertificateMode() {
				captureWriterCertificateHistory(t, j, dir, certFixture, submitNative)
			}
			if writerPlainMode() {
				captureWriterPlainHistory(t, dir, submitNative)
			}
			if writerTuningMode() {
				captureWriterTuningHistory(t, dir, tuneFixture, submitNative)
			}
		}
	}

	// New queue allocation evicts the accepted pending head while its
	// independent delivery bytes remain durable. Node B receives and
	// completes another ACK after the old Controller snapshot.
	sample.ObservedAt = sample.ObservedAt.Add(time.Second)
	if _, lost, err := spoolA.Append(ctx, sample); err != nil || !lost {
		t.Fatal("pending head eviction", err)
	}
	publish(spoolB, "node-b", true)
	spoolA.Close()
	spoolA = nil
	spoolB.Close()
	spoolB = nil
	// These receipts are actually persisted and ACKed *after* the old
	// Controller snapshot, not fabricated comparison rows.
	execute(t, j, lost, "remote", "verified")
	execute(t, j, cmd("newer-take", "takeover", v, 2), "local", "verified")
	execute(t, j, cmd("local-pending-take", "takeover", v2, 0), "local", "verified")
	// A real post-snapshot takeover of an unowned resource leaves
	// terminal authority evidence but no managed claim. Use this to
	// exercise a missing current resource row in the writer fixture.
	if os.Getenv("NODRIX_TEST_RECOVERY_WRITER") == "1" {
		execute(t, j, cmd("migration-unclaimed-take", "takeover", writerUnclaimedResource(), 0), "local", "verified")
	}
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
	if os.Getenv("NODRIX_TEST_RECOVERY_WRITER") == "1" {
		testRestoredWriterHandover(t, ctx, dir, archive, record, cfg)
		return
	}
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
	// Full socket restore has the exact raw retained head; compact TLS
	// restore has only the independently saved accepted-head proof.
	tel := a.Telemetry
	wantPending := "matching_retained_digest"
	if accepted.DatabaseScope == string(recovery.WithoutTelemetryHistory) {
		wantPending = "matching_saved_head_proof"
	}
	if tel == nil || tel.State != "compared_saved_evidence" || tel.Agent == nil || tel.Agent.Evidence == nil ||
		len(tel.ControllerStreams) != 2 || tel.Pending == nil || tel.Pending.State != wantPending ||
		tel.Next == nil || tel.Next.State != "above_accepted_frontier" ||
		tel.Agent.Evidence.Pending == nil || tel.Agent.Evidence.Pending.QueueState != "not_retained" ||
		tel.Agent.Evidence.Pending.Position.Sequence != 1 || tel.Agent.Evidence.Next.Sequence != 2 ||
		tel.Agent.Evidence.Next.LastSequence != 2 || tel.Agent.Evidence.Next.Dropped != 1 ||
		tel.Agent.Evidence.QueuedCount != 1 {
		t.Fatal("saved pending and FIFO frontier not distinguished", tel)
	}
	var selectedStream *recovery.SavedTelemetryStream
	for i := range tel.ControllerStreams {
		v := &tel.ControllerStreams[i]
		if v.Stream == tel.Agent.Evidence.Next.Stream {
			selectedStream = v
		}
	}
	if selectedStream == nil || selectedStream.AcceptedSequence != 1 || selectedStream.LastSequence != 1 || selectedStream.Dropped != 0 {
		t.Fatal("restored stream counters altered or merged", selectedStream)
	}
	b := nodes["node-b"].Telemetry
	if b == nil || b.Next == nil || b.Next.State != "status_not_regressed" || b.Pending != nil ||
		b.Agent.Evidence.Next.Sequence != 0 || b.Agent.Evidence.Next.LastSequence != 2 ||
		b.Agent.Evidence.QueuedCount != 0 || len(b.ControllerStreams) != 1 ||
		b.ControllerStreams[0].AcceptedSequence != 1 {
		t.Fatal("post-snapshot ACK position lost", b)
	}
	if nodes["node-orphan"].Telemetry == nil || nodes["node-orphan"].Telemetry.State != "spool_absent" ||
		nodes["node-unreachable"].Telemetry != nil || nodes["node-revoked"].Telemetry != nil {
		t.Fatal("missing or unselected spool semantics")
	}
	if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
		t.Fatal("comparison changed restored native database")
	}
	t.Log("RESTORED_TELEMETRY_FRONTIER_PASS", accepted.DatabaseScope, wantPending)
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
		r3.Nodes[1].Comparison == nil || r3.Nodes[0].Telemetry == nil || r3.Nodes[0].Telemetry.Pending == nil ||
		r3.Nodes[0].Telemetry.Pending.State != wantPending ||
		!reflect.DeepEqual(corruptBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("independent selected evidence lost or rewritten", err)
	}
	// Optional F1 from PR #52: use a fixture-only view to produce a
	// genuine PostgreSQL statement error, not an application decode
	// error. No function, runtime mutation or production schema change.
	if _, err := conn.Exec(ctx, `ALTER TABLE public.jobs RENAME TO fixture_saved_jobs;
CREATE VIEW public.jobs AS SELECT seq,id,node,resource,command,
CASE WHEN node='node-a' THEN (1/(length(node)-length('node-a')))::text ELSE fingerprint END AS fingerprint,
state,receipt,created_at,finished_at FROM public.fixture_saved_jobs`); err != nil {
		t.Fatal("private statement error fixture", diagnostic.Describe(err))
	}
	sqlBefore := databaseContent(t, ctx, conn)
	r4, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || r4.Nodes[0].State != "controller_evidence_unavailable" || r4.Nodes[0].Comparison != nil ||
		r4.Nodes[0].FailureSQLState != "22012" || r4.Nodes[0].Telemetry == nil || r4.Nodes[0].Telemetry.Pending == nil ||
		r4.Nodes[0].Telemetry.Pending.State != wantPending || r4.Nodes[1].Comparison == nil ||
		!reflect.DeepEqual(sqlBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("genuine SQL-error savepoint isolation", err)
	}
	t.Log("RESTORED_MANAGEMENT_SQL_SAVEPOINT_PASS sqlstate=22012")
	// The recorded proof/digest may be inconsistent even when native
	// integrity is intact. Exercise both actual raw and compact paths,
	// followed by absence of all exact proof for the accepted head.
	badDigest := protocol.Digest([]byte("fixture-contradictory-payload"))
	want := "inconsistent_retained_digest"
	if accepted.DatabaseScope == string(recovery.WithoutTelemetryHistory) {
		want = "different_saved_head_proof"
		_, err = conn.Exec(ctx, "UPDATE public.telemetry_streams SET retained_head_sha256=$1 WHERE node='node-a' AND stream=$2", badDigest, selectedStream.Stream)
	} else {
		_, err = conn.Exec(ctx, "UPDATE public.telemetry_observations SET payload_sha256=$1 WHERE node='node-a' AND stream=$2", badDigest, selectedStream.Stream)
	}
	if err != nil {
		t.Fatal("fixture digest change", diagnostic.Describe(err))
	}
	changedBefore := databaseContent(t, ctx, conn)
	changed, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || changed.Nodes[0].Telemetry == nil || changed.Nodes[0].Telemetry.Pending == nil ||
		changed.Nodes[0].Telemetry.Pending.State != want || changed.Nodes[1].Comparison == nil ||
		!reflect.DeepEqual(changedBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("contradictory saved telemetry evidence", err)
	}
	// Test-only representation of an ordinary pruned head, preserving
	// the durable frontier. Existing prune behavior is already qualified.
	if _, err := conn.Exec(ctx, "DELETE FROM public.telemetry_observations WHERE node='node-a' AND stream=$1", selectedStream.Stream); err != nil {
		t.Fatal("fixture raw removal", diagnostic.Describe(err))
	}
	if _, err := conn.Exec(ctx, "UPDATE public.telemetry_streams SET retained_head_sha256=NULL,retained_head_sequence=NULL WHERE node='node-a' AND stream=$1", selectedStream.Stream); err != nil {
		t.Fatal("fixture proof removal", diagnostic.Describe(err))
	}
	prunedBefore := databaseContent(t, ctx, conn)
	pruned, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || pruned.Nodes[0].Telemetry == nil || pruned.Nodes[0].Telemetry.Pending == nil ||
		pruned.Nodes[0].Telemetry.Pending.State != "no_retained_proof" || pruned.Nodes[1].Comparison == nil ||
		!reflect.DeepEqual(prunedBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("absent accepted head evidence", err)
	}
	t.Log("RESTORED_TELEMETRY_CONFLICT_AND_ABSENCE_PASS", accepted.DatabaseScope)
	// The inverse failure direction must also preserve independent
	// management evidence: a genuine SQL error only in B's stream view.
	if _, err := conn.Exec(ctx, `ALTER TABLE public.telemetry_streams RENAME TO fixture_saved_telemetry_streams;
CREATE VIEW public.telemetry_streams AS SELECT node,epoch,stream,last_sequence,dropped,
CASE WHEN node='node-b' THEN (1/(length(node)-length('node-b')))::bigint ELSE accepted_sequence END AS accepted_sequence,
pruned_count,retained_head_sequence,retained_head_sha256 FROM public.fixture_saved_telemetry_streams`); err != nil {
		t.Fatal("private telemetry statement error fixture", diagnostic.Describe(err))
	}
	telBefore := databaseContent(t, ctx, conn)
	r5, err := controller.ObserveRestoredManagement(ctx, record, cfg, selected)
	if err != nil || r5.Nodes[1].Comparison == nil || r5.Nodes[1].Telemetry == nil ||
		r5.Nodes[1].Telemetry.State != "controller_evidence_unavailable" || r5.Nodes[1].Telemetry.FailureSQLState != "22012" ||
		r5.Nodes[1].Telemetry.Next != nil || r5.Nodes[0].Telemetry == nil || r5.Nodes[0].Telemetry.Pending == nil ||
		r5.Nodes[0].Telemetry.Pending.State != "no_retained_proof" || r5.Nodes[2].Comparison == nil ||
		!reflect.DeepEqual(telBefore, databaseContent(t, ctx, conn)) {
		t.Fatal("genuine telemetry SQL-error savepoint isolation", err)
	}
	t.Log("RESTORED_TELEMETRY_SQL_SAVEPOINT_PASS sqlstate=22012")
	t.Logf("RESTORED_MANAGEMENT_OBSERVATION_PASS nodes=%d differences=%d elapsed_ms=%d source_absent=true no_writer_activation=true", len(nodes), len(a.Comparison.Operations), time.Since(start).Milliseconds())
}
