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
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

func writerFixtureCert(t *testing.T, serial int64, use x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "isolated handover fixture"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, cert
}

// Both native recovery scenarios use the same typed resource and the
// existing writer fixture. The advanced variant covers the v4 codec,
// optional diagnostics, and the V13 -> bound Controller V6 transition.
func writerLifecycleResource() (protocol.Resource, bool) {
	instance := repairSpec()
	instance.Instance = "writer-lifecycle"
	native := os.Getenv("NODRIX_TEST_RECOVERY_WRITER_BACKHAUL") == "1"
	if native {
		instance.Backhaul.Transport = protocol.BackhaulWSSMux
		pool, web, sniffer, skip := 3, uint16(19002), true, true
		instance.Backhaul.Native = &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{
			ConnectionPool: &pool, WebPort: &web, Sniffer: &sniffer, SkipOptz: &skip,
		}}
	}
	return instance, native
}

// The harness removed the actual source cluster before this phase. Both
// native databases, real mutual TLS and the real synchronization client
// are exercised. The link adapter alone is a deterministic test fixture.
func testRestoredWriterHandover(t *testing.T, ctx context.Context, dir, archive, record string, cfg *pgx.ConnConfig) {
	t.Helper()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal("target connection", err)
	}
	defer conn.Close(ctx)
	original, err := controller.ReadRestoreOperation(record)
	if err != nil {
		t.Fatal(err)
	}
	_, material, err := recovery.InspectMaterial(ctx, archive)
	if err != nil {
		t.Fatal(err)
	}
	oldPair, err := tls.X509KeyPair(material.Certificate, material.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, err := x509.ParseCertificate(oldPair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	nextPair, nextCert := writerFixtureCert(t, 2, x509.ExtKeyUsageServerAuth)
	generation := protocol.WriterKey(nextCert)
	before := databaseContent(t, ctx, conn)
	in := controller.WriterTransitionInput{Expected: original, SourceCertificatePEM: material.Certificate, SelectedCertificate: oldCert}
	if _, err := controller.PrepareRestoredWriter(ctx, record, cfg, in); err == nil {
		t.Fatal("old writer key accepted for successor")
	}
	in.SelectedCertificate = nextCert
	altered := in
	altered.SourceCertificatePEM = append(append([]byte(nil), material.Certificate...), byte('x'))
	if _, err := controller.PrepareRestoredWriter(ctx, record, cfg, altered); err == nil {
		t.Fatal("changed source certificate accepted")
	}
	if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
		t.Fatal("invalid selection changed target")
	}
	transition, err := controller.PrepareRestoredWriter(ctx, record, cfg, in)
	if err != nil || transition.State != "prepared" || transition.Generation != generation || transition.Epoch != "epoch-a" {
		t.Fatal("prepare restored writer", transition, err)
	}
	prepared := databaseContent(t, ctx, conn)
	for table, value := range before {
		if table != "controller_identity" && table != "writer_transitions" && prepared[table] != value {
			t.Fatal("preparation rewrote", table)
		}
	}
	if repeat, err := controller.PrepareRestoredWriter(ctx, record, cfg, in); err != nil || repeat.State != "already_prepared" ||
		!reflect.DeepEqual(prepared, databaseContent(t, ctx, conn)) {
		t.Fatal("transition retry mutated target", repeat, err)
	}
	after, err := controller.ReadRestoreOperation(record)
	if err != nil || !reflect.DeepEqual(original, after) {
		t.Fatal("restore record changed", err)
	}
	if legacy, err := controller.Open(ctx, cfg.ConnString(), "epoch-a"); err == nil {
		legacy.Close()
		t.Fatal("unbound runtime opened migrated database")
	}
	if retired, err := controller.OpenWithWriterKey(ctx, cfg.ConnString(), "epoch-a", protocol.WriterKey(oldCert)); err == nil {
		retired.Close()
		t.Fatal("old writer opened migrated database")
	}
	s, err := controller.OpenWithWriterKey(ctx, cfg.ConnString(), "epoch-a", generation)
	if err != nil {
		t.Fatal("new writer open", err)
	}
	defer s.Close()
	poll := func(node, gen string) (protocol.PollResult, error) {
		return s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: "epoch-a", WriterGeneration: gen, ConfiguredAdapters: []string{"stl"}})
	}
	for _, node := range []string{"node-a", "node-b", "node-unreachable", "node-revoked"} {
		if _, err := s.Authenticate(ctx, protocol.Digest([]byte(node))); err == nil {
			t.Fatal("old identity admitted", node)
		}
		if _, err := poll(node, generation); err == nil {
			t.Fatal("unselected node polled", node)
		}
		inv, err := s.Inventory(ctx, node)
		if err != nil || inv.LastSeen != nil || inv.ControllerWriterGeneration != generation {
			t.Fatal("stale contact reported as current", node, err)
		}
	}
	clientA, certA := writerFixtureCert(t, 3, x509.ExtKeyUsageClientAuth)
	clientB, certB := writerFixtureCert(t, 4, x509.ExtKeyUsageClientAuth)
	clientOrphan, certOrphan := writerFixtureCert(t, 5, x509.ExtKeyUsageClientAuth)
	makeHandover := func(node string) recovery.WriterHandover {
		t.Helper()
		path := filepath.Join(dir, node+".db")
		dest := filepath.Join(dir, node+"-bound")
		binding, m, err := BindAndBackupWriterGeneration(ctx, path, node, "epoch-a", dest, "", generation)
		if err != nil || binding.Generation != generation {
			t.Fatal("bind selected journal", node, err)
		}
		h, err := StageWriterHandover(ctx, dest, filepath.Join(dir, node+"-handover"), m)
		if err != nil {
			t.Fatal("stage exact handover", node, err)
		}
		return h
	}
	path := filepath.Join(dir, "node-a.db")
	spoolDigest := fileDigest(t, path+".telemetry")
	h := makeHandover("node-a")
	if fileDigest(t, path+".telemetry") != spoolDigest {
		t.Fatal("handover changed native spool")
	}
	instance, nativeBackhaul := writerLifecycleResource()
	wantJournal, wantBound := journalInstanceLifecycleBound, 4
	if nativeBackhaul {
		wantJournal, wantBound = journalNativeBackhaulBound, 6
	}
	if writerCertificateMode() {
		wantJournal, wantBound = journalCertificateApplicationBound, 8
	}
	if writerPlainMode() {
		wantJournal, wantBound = journalSTLPlainBound, 10
	}
	if writerTuningMode() {
		wantJournal, wantBound = journalSTLTuningBound, 12
	}
	if writerProtectedMode() {
		wantJournal, wantBound = journalSTLProtectedBound, 14
	}
	if h.Manifest.Components[0].SchemaVersion != wantJournal {
		t.Fatal("selected lifecycle journal did not retain bound schema", h.Manifest.Components[0].SchemaVersion, wantJournal)
	}
	var boundVersion int
	if err := conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&boundVersion); err != nil {
		t.Fatal(err)
	}
	wantBefore := wantBound
	if original.Intent.Source.Snapshot.SchemaVersion == 1 {
		wantBefore = 2
	}
	if boundVersion != wantBefore {
		t.Fatalf("restored writer schema=%d want=%d", boundVersion, wantBefore)
	}
	selection := controller.WriterHandoverSelection{CertificateSHA256: protocol.Digest(certA.Raw)}
	v, v2 := recoveryResources()
	testContradictoryWriterJournal(t, ctx, dir, conn, s, h, selection)
	// Real contradictory fence on the disposable restored target: the
	// earlier history imports must roll back with the failed admission.
	if _, err := conn.Exec(ctx, "UPDATE resource_authority SET fence=99 WHERE node='node-a' AND resource=$1", v.Key()); err != nil {
		t.Fatal(err)
	}
	conflict := databaseContent(t, ctx, conn)
	if _, err := s.AdmitWriterHandover(ctx, h, selection); err == nil {
		t.Fatal("regressing saved fence admitted")
	}
	if !reflect.DeepEqual(conflict, databaseContent(t, ctx, conn)) {
		t.Fatal("failed admission partially committed")
	}
	if _, err := s.Authenticate(ctx, selection.CertificateSHA256); err == nil {
		t.Fatal("failed admission enabled node")
	}
	if _, err := conn.Exec(ctx, "UPDATE resource_authority SET fence=2 WHERE node='node-a' AND resource=$1", v.Key()); err != nil {
		t.Fatal(err)
	}
	preImport := databaseContent(t, ctx, conn)
	admitted, err := s.AdmitWriterHandover(ctx, h, selection)
	if err != nil || admitted.State != "admitted" || !admitted.Enrolled || admitted.RetiredUnresolvedJobs != 1 {
		t.Fatal("admission", admitted, err)
	}
	postImport := databaseContent(t, ctx, conn)
	if err := conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&boundVersion); err != nil || boundVersion != wantBound {
		t.Fatal("lifecycle history did not activate bound Controller schema", boundVersion, wantBound, err)
	}

	for _, table := range []string{"desired", "returned_state", "telemetry_streams", "telemetry_observations"} {
		if preImport[table] != postImport[table] {
			t.Fatal("handover rewrote historical table", table)
		}
	}
	if repeat, err := s.AdmitWriterHandover(ctx, h, selection); err != nil || repeat.State != "already_admitted" ||
		!reflect.DeepEqual(postImport, databaseContent(t, ctx, conn)) {
		t.Fatal("admission not idempotent", repeat, err)
	}
	if job, err := s.Job(ctx, "lost-receipt"); err != nil || job.State != "verified" || job.Receipt == nil {
		t.Fatal("lost sent receipt not recovered", err)
	}
	if got, err := poll("node-a", generation); err != nil || len(got.Commands) != 0 {
		t.Fatal("retired dispatch reissued", err)
	}
	if _, err := poll("node-a", ""); err == nil {
		t.Fatal("legacy poll accepted after handover")
	}
	if _, err := poll("node-b", generation); err == nil {
		t.Fatal("node A admission enabled node B")
	}
	var fence int64
	var local bool
	if err := conn.QueryRow(ctx, "SELECT fence,local_authority FROM resource_authority WHERE node='node-a' AND resource=$1", v.Key()).Scan(&fence, &local); err != nil || fence != 3 || !local {
		t.Fatal("saved authority not reconciled", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(oldCert)
	roots.AddCert(nextCert)
	clients := x509.NewCertPool()
	for _, cert := range []*x509.Certificate{certA, certB, certOrphan} {
		clients.AddCert(cert)
	}
	var oldRequests atomic.Int64
	startServer := func(pair tls.Certificate, handler http.Handler) *httptest.Server {
		t.Helper()
		server := httptest.NewUnstartedServer(handler)
		server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	oldServer := startServer(oldPair, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oldRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	newServer := startServer(nextPair, s.Remote(5*time.Second))
	syncConfig := func(url string, pair tls.Certificate) SyncConfig {
		return SyncConfig{URL: url, RequestTimeout: 5 * time.Second, PollInterval: time.Second, EffectTimeout: 5 * time.Second, Parallelism: 2,
			TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{pair}}}
	}
	// The old certificate is still valid under ordinary TLS trust. A
	// separate probe proves this, then the bound Agent rejects its key
	// before any HTTP request is sent to that fixture endpoint.
	transport := &http.Transport{TLSClientConfig: syncConfig(oldServer.URL, clientA).TLS}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oldServer.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal("old endpoint ordinary TLS fixture", err)
	}
	resp.Body.Close()
	if oldRequests.Load() != 1 {
		t.Fatal("old endpoint probe unavailable")
	}
	a := &fakeEngine{state: map[string]bool{v.Key(): true, v2.Key(): true}}
	if writerPlainMode() {
		a.state[writerPlainResource().Key()] = true
	}
	life := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	// Reconstruct the synthetic native fixture's stopped observation.
	// It is not a claim that backup restores a real native process.
	stoppedJob, e := s.Job(ctx, "writer-lifecycle-stop")
	if e != nil || stoppedJob.State != "verified" || stoppedJob.Receipt == nil || stoppedJob.Receipt.DesiredLifecycle != protocol.InstanceStopped ||
		!reflect.DeepEqual(stoppedJob.Command.Resource, instance) || stoppedJob.Command.Version != stoppedJob.Command.WireVersion() {
		t.Fatal("exact paused history lost", e)
	}
	r := stoppedJob.Receipt
	life.states[instance.Key()] = engine.InstanceObservation{State: protocol.InstanceStopped, Owned: true, Identity: r.NativeInstanceIdentity, Revision: r.NativeInstanceRevision}
	registry := engine.Registry{"stl": a, "backhaul": life}
	var certFixture certificateFixture
	var tuneFixture writerTuningFixture
	if writerTuningMode() {
		tuneFixture = writerTuningAdapter(t, dir, a, true)
		registry["stl"] = tuneFixture
	}
	if writerCertificateMode() {
		certFixture = writerCertificateAdapter(t, dir, false)
		registry["frp"] = certFixture
	}
	j, err := Open(ctx, path, "node-a", "epoch-a", registry)
	if err != nil {
		t.Fatal(err)
	}
	if status, e := j.Status(ctx, instance.Key()); e != nil || status["desired_lifecycle"] != protocol.InstanceStopped || status["managed"] != true {
		t.Fatal("restored journal lost intentional stop", status, e)
	}

	defer j.Close()
	retiredSync, err := NewSyncer(j, syncConfig(oldServer.URL, clientA))
	if err != nil {
		t.Fatal(err)
	}
	defer retiredSync.client.CloseIdleConnections()
	if err := retiredSync.session(ctx); err == nil || oldRequests.Load() != 1 {
		t.Fatal("retired TLS writer reached HTTP")
	}
	if _, err := j.Execute(ctx, cmd("retired-mutation", "remove", v, 3), "remote", nil); err == nil {
		t.Fatal("retired command admitted")
	}
	syncer, err := NewSyncer(j, syncConfig(newServer.URL, clientA))
	if err != nil {
		t.Fatal(err)
	}
	defer syncer.client.CloseIdleConnections()
	if err := syncer.cycle(ctx); err != nil || a.count != 0 {
		t.Fatal("initial sync replayed history", err)
	}
	if writerCertificateMode() {
		testRestoredWriterCertificate(t, ctx, dir, s, j, syncer, certFixture, original.Intent.Source.Snapshot.SchemaVersion == 1)
	}
	if writerPlainMode() {
		testRestoredWriterPlain(t, ctx, dir, s, j, syncer, a, original.Intent.Source.Snapshot.SchemaVersion == 1)
	}
	if writerTuningMode() {
		testRestoredWriterTuning(t, ctx, dir, s, j, syncer, tuneFixture, original.Intent.Source.Snapshot.SchemaVersion == 1)
	}
	spool := openSpool(t, path, 1<<20)
	defer spool.Close()
	syncer.telemetryAllowed.Store(true)
	first, err := syncer.publishTelemetry(ctx, spool, protocol.TelemetryPosition{})
	if err != nil || first.Sequence != 1 {
		t.Fatal("pending telemetry proof not ACKed", first, err)
	}
	second, err := syncer.publishTelemetry(ctx, spool, first)
	if err != nil || second.Sequence != 2 || first.Stream != second.Stream {
		t.Fatal("continued FIFO", second, err)
	}
	var acceptedSequence int64
	if err := conn.QueryRow(ctx, "SELECT accepted_sequence FROM telemetry_streams WHERE node='node-a' AND stream=$1", second.Stream).Scan(&acceptedSequence); err != nil || acceptedSequence != 2 {
		t.Fatal("restored frontier not advanced", err)
	}
	execute(t, j, cmd("migration-readback", "reconcile", v2, 1), "local", "verified")
	release := cmd("migration-release", "release", v2, 1)
	released := execute(t, j, release, "local", "verified")
	testWriterLocalEvidenceGeneration(t, ctx, conn, s, syncer, release, released, generation)
	if err := syncer.cycle(ctx); err != nil || a.count != 0 {
		t.Fatal("readback or local return replayed effect", err)
	}
	var stored protocol.Receipt
	var storedFence int64
	if err := conn.QueryRow(ctx, `SELECT l.receipt,r.fence FROM local_evidence l JOIN returned_state r
ON r.node=l.node AND r.operation_id=l.id WHERE l.node=$1 AND l.id=$2`, release.Node, release.ID).Scan(&stored, &storedFence); err != nil || stored != released || storedFence != released.CurrentFence {
		t.Fatal("ordinary local release evidence not accepted", err)
	}
	t.Log("RESTORED_WRITER_LOCAL_SOURCE_PASS valid_local_accepted=true nonempty_local_generation_rejected=true")
	fresh := cmd("new-writer-effect", "ensure", link("33333333333333333333333333333333", "10.0.2.1/30", "10.0.2.2/30"), 0)
	if err := s.Enqueue(ctx, fresh, fresh.Actor); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := syncer.cycle(ctx); err != nil {
			t.Fatal("new writer cycle", err)
		}
	}
	if job, err := s.Job(ctx, fresh.ID); err != nil || job.State != "verified" || job.Command.WriterGeneration != generation || a.count != 1 {
		t.Fatal("new effect not exactly once", err)
	}
	t.Log("RESTORED_WRITER_TLS_AND_EFFECT_PASS old_key_rejected=true history_not_replayed=true new_effect_once=true pending_telemetry_resumed=true")
	if len(life.calls) != 0 {
		t.Fatal("writer recovery replayed lifecycle effect")
	}
	prepareStart := func(id string, fence int64) protocol.Command {
		t.Helper()
		inspect := cmd(id+"-read", "inspect", instance, fence)
		inspect.WriterGeneration = generation
		inspect.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		inspect.Version = inspect.WireVersion()
		if err := s.Enqueue(ctx, inspect, inspect.Actor); err != nil {
			t.Fatal(err)
		}
		if err := syncer.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		read, err := s.Job(ctx, inspect.ID)
		if err != nil || read.State != "verified" || read.Receipt == nil || read.Receipt.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal("new writer did not observe stopped intent", read, err)
		}
		start, err := protocol.InstanceActionFromInspection(read.Command, *read.Receipt, id+"-start", "start")
		if err != nil {
			t.Fatal(err)
		}
		return start
	}
	start := prepareStart("new-writer-lifecycle", 0)
	if nativeBackhaul && original.Intent.Source.Snapshot.SchemaVersion == 1 {
		// The native instance was first created after the source snapshot.
		// Handover imports historical receipts, not new central intent.
		// Explicit exact local authority return supplies current evidence
		// while preserving the deliberate stop, without a native mutation.
		before := databaseContent(t, ctx, conn)
		if err := s.Enqueue(ctx, start, start.Actor); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("missing restored current intent must be reconciled", err)
		}
		if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) || len(life.calls) != 0 {
			t.Fatal("unreconciled historical intent changed state")
		}
		take := execute(t, j, cmd("restore-backhaul-take", "takeover", instance, 0), "local", "verified")
		if take.CurrentFence != 1 || !take.LocalAuthority {
			t.Fatal("exact local takeover did not retain authority")
		}
		inspect := cmd("restore-backhaul-inspect", "inspect", instance, 1)
		inspect.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		inspect.Version = inspect.WireVersion()
		read := execute(t, j, inspect, "local", "verified")
		release, err := protocol.InstanceActionFromInspection(inspect, read, "restore-backhaul-release", "release")
		if err != nil {
			t.Fatal(err)
		}
		returned := execute(t, j, release, "local", "verified")
		if returned.CurrentFence != 2 || returned.LocalAuthority || returned.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal("exact authority return changed paused intent")
		}
		if err := syncer.cycle(ctx); err != nil || len(life.calls) != 0 {
			t.Fatal("authority return changed native activation", err)
		}
		start = prepareStart("reconciled-writer-lifecycle", 2)
		t.Log("RESTORED_POST_SNAPSHOT_BACKHAUL_INTENT_PASS exact_local_return=true stopped_preserved=true no_native_effect=true")
	}
	if e = s.Enqueue(ctx, start, start.Actor); e != nil {
		t.Fatal(e)
	}
	if e = syncer.cycle(ctx); e != nil {
		t.Fatal(e)
	}
	if got, e := s.Job(ctx, start.ID); e != nil || got.State != "verified" || got.Receipt == nil || got.Receipt.DesiredLifecycle != protocol.InstanceActive || life.calls["start:"+instance.Key()] != 1 {
		t.Fatal("exact post-handover start failed", got, e)
	}
	if e = syncer.cycle(ctx); e != nil || life.calls["start:"+instance.Key()] != 1 {
		t.Fatal("post-handover replay", e)
	}
	t.Logf("INSTANCE_LIFECYCLE_WRITER_HANDOVER_PASS source_schema=%d bound_schema=%d exact_history=true no_replay=true new_writer_mtls=true synthetic_native_effects=true", original.Intent.Source.Snapshot.SchemaVersion, boundVersion)

	// Later independent node admission and explicit enrollment for an
	// absent historical node must use the same existing protocol.
	b := makeHandover("node-b")
	if _, err := s.AdmitWriterHandover(ctx, b, controller.WriterHandoverSelection{CertificateSHA256: protocol.Digest(certB.Raw)}); err != nil {
		t.Fatal("late node admission", err)
	}
	if _, err := s.Authenticate(ctx, protocol.Digest(certB.Raw)); err != nil {
		t.Fatal("late node authentication", err)
	}
	bJournal, err := Open(ctx, filepath.Join(dir, "node-b.db"), "node-b", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bJournal.Close()
	bSync, err := NewSyncer(bJournal, syncConfig(newServer.URL, clientB))
	if err != nil {
		t.Fatal(err)
	}
	defer bSync.client.CloseIdleConnections()
	if err := bSync.session(ctx); err != nil {
		t.Fatal("late node HTTPS session", err)
	}

	orphan := makeHandover("node-orphan")
	orphanSelection := controller.WriterHandoverSelection{CertificateSHA256: protocol.Digest(certOrphan.Raw)}
	if _, err := s.AdmitWriterHandover(ctx, orphan, orphanSelection); err == nil {
		t.Fatal("missing node silently enrolled")
	}
	secret := strings.Repeat("fixture-join", 4)
	reg := protocol.NodeRegistration{Node: "node-orphan", CertificateSHA256: orphanSelection.CertificateSHA256, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
	orphanSelection.Registration = &reg
	if admitted, err := s.AdmitWriterHandover(ctx, orphan, orphanSelection); err != nil || admitted.Enrolled {
		t.Fatal("explicit enrollment transition", admitted, err)
	}
	orphanJournal, err := Open(ctx, filepath.Join(dir, "node-orphan.db"), "node-orphan", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer orphanJournal.Close()
	joinFile := filepath.Join(dir, "fixture-orphan-join")
	if err := os.WriteFile(joinFile, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	orphanConfig := syncConfig(newServer.URL, clientOrphan)
	orphanConfig.JoinFile = joinFile
	orphanSync, err := NewSyncer(orphanJournal, orphanConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer orphanSync.client.CloseIdleConnections()
	if err := orphanSync.session(ctx); err != nil {
		t.Fatal("actual explicit orphan join", err)
	}
	for _, node := range []string{"node-unreachable", "node-revoked"} {
		if _, err := poll(node, generation); err == nil {
			t.Fatal("unselected or revoked node enabled", node)
		}
	}
	t.Log("RESTORED_WRITER_NODE_ISOLATION_PASS late_node=true orphan_explicit_join=true unreachable_and_revoked_unadmitted=true")
	// A new backup must identify the actual new writer, while keeping
	// the original stable epoch. Never package the retired private key.
	native := controller.NativeDumpProfile{}
	if service := os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE"); service != "" {
		native.Service, native.ServiceFile = "fixture-target-native", service
	}
	nextArchive := filepath.Join(dir, "next-controller.zip")
	if _, err := s.CreateRecoveryBundle(ctx, nextArchive, material, controller.BackupOptions{Native: native}); err == nil {
		t.Fatal("retired key packaged for migrated writer")
	}
	nextMaterial := recoveryFixtureMaterial(t, dir, "epoch-a", cfg.ConnString(), nextPair, certA.Raw)
	m, err := s.CreateRecoveryBundle(ctx, nextArchive, nextMaterial, controller.BackupOptions{Native: native})
	if err != nil || m.Snapshot.Epoch != "epoch-a" || m.Snapshot.SchemaVersion != wantBound {
		t.Fatal("new writer backup", err)
	}
	predecessor := selectedLifecyclePredecessor(t)
	if nativeBackhaul {
		predecessor = selectedNativeBackhaulPredecessor(t)
	}
	if predecessor != "" {
		// The selected recovered writer produced a real bound schema snapshot.
		waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(waitCtx, predecessor, "recovery", "plan", "-archive", nextArchive).CombinedOutput()
		var plan struct {
			State  string `json:"state"`
			Report struct {
				Findings []struct {
					Scope string `json:"scope"`
					State string `json:"state"`
				} `json:"findings"`
			} `json:"report"`
		}
		if err != nil || json.Unmarshal(raw, &plan) != nil || plan.State != "source_inspected" {
			t.Fatalf("actual predecessor failed native inspection: %v %s", err, raw)
		}
		unsupported := false
		for _, finding := range plan.Report.Findings {
			unsupported = unsupported || (finding.Scope == "writer_preparation_schema" && finding.State == "unsupported")
		}
		if !unsupported {
			t.Fatal("predecessor accepted recovered lifecycle writer schema")
		}
		// Same isolated DB, selected current writer certificate; never the
		// retired writer. Keep test-owned credentials in a separate directory.
		probeDir := t.TempDir()
		probeMaterial := recoveryFixtureMaterial(t, probeDir, "epoch-a", cfg.ConnString(), nextPair, certA.Raw)
		config := filepath.Join(probeDir, "controller.json")
		for name, value := range map[string][]byte{"controller.json": probeMaterial.Config,
			"cert.pem": probeMaterial.Certificate, "key.pem": probeMaterial.PrivateKey, "ca.pem": probeMaterial.ClientCA} {
			if err := os.WriteFile(filepath.Join(probeDir, name), value, 0600); err != nil {
				t.Fatal(err)
			}
		}
		before := databaseContent(t, ctx, conn)
		raw, err = exec.CommandContext(waitCtx, predecessor, "controller", "-config", config).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(raw), "unsupported Controller schema") {
			t.Fatalf("actual predecessor did not refuse schema %d: %v %s", wantBound, err, raw)
		}
		if !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
			t.Fatal("incompatible predecessor changed recovered writer database")
		}
		t.Logf("INSTANCE_LIFECYCLE_BOUND_CONTROLLER_PREDECESSOR_PASS schema=%d actual plan and startup refusal, DB unchanged", wantBound)
	}
	t.Log("RESTORED_WRITER_HANDOVER_PASS source_absent=true actual_mtls=true rollback_atomic=true subsequent_backup=true")
}
