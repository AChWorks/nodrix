package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// Real native product ZIP restore, explicit writer/journal binding, real
// PostgreSQL, SQLite, mTLS and HPKE. The native effects alone are fixtures.
// All databases, credentials and local files belong to this private test.
func TestNativePairingWriterRecovery(t *testing.T) {
	sourceDSN, restoreDSN := os.Getenv("NODRIX_TEST_PAIRING_WRITER_SOURCE_DSN"), os.Getenv("NODRIX_TEST_PAIRING_WRITER_RESTORE_DSN")
	if sourceDSN == "" && restoreDSN == "" {
		t.Skip("requires dedicated private pairing writer source and restore databases")
	}
	sourceCfg, err := pgx.ParseConfig(sourceDSN)
	if err != nil || sourceCfg.Database != "nodrix_stage_b_test_pairing_writer_source" || !filepath.IsAbs(sourceCfg.Host) || sourceCfg.Password != "" {
		t.Fatal("select dedicated private pairing writer source")
	}
	targetCfg, err := pgx.ParseConfig(restoreDSN)
	if err != nil || targetCfg.Database != "nodrix_stage_b_test_pairing_writer_restore" ||
		targetCfg.Host != sourceCfg.Host || targetCfg.Port != sourceCfg.Port || targetCfg.User != sourceCfg.User || targetCfg.Password != "" {
		t.Fatal("select independent private pairing writer restore")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, cfg := range []*pgx.ConnConfig{sourceCfg, targetCfg} {
		conn, err := pgx.ConnectConfig(ctx, cfg.Copy())
		must(err)
		var tables int
		err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
		conn.Close(ctx)
		must(err)
		if tables != 0 {
			t.Fatal("pairing writer databases must be empty")
		}
	}
	const owner = "pairing-writer-fixture-owner"
	const epoch = "epoch-a"
	root := t.TempDir()
	old, err := controller.Open(ctx, sourceDSN, epoch)
	must(err)
	defer old.Close()
	oldTLS, oldLeaf := writerFixtureCert(t, 301, x509.ExtKeyUsageServerAuth)
	nextTLS, nextLeaf := writerFixtureCert(t, 302, x509.ExtKeyUsageServerAuth)
	clientPool := x509.NewCertPool()
	type endpoint struct {
		id, path, join string
		cert           tls.Certificate
		j              *Journal
		sync           *Syncer
		stl            *quickPairFixture
		addr           *addressFixtureEngine
	}
	type scenario struct {
		name, mode   string
		a, b         *endpoint
		pair         protocol.STLQuickPairing
		review       controller.CreationOwnerReview
		source       controller.Job
		handoff      controller.HandoffStatus
		frontier     controller.CreationPlanView
		localReceipt *protocol.HandoffReceipt
	}
	cases := []scenario{{name: "received", mode: "wireguard"}, {name: "waiting-source", mode: "ipsec"}, {name: "waiting-recipient", mode: "wss"}, {name: "rejected-import", mode: "quic"}, {name: "settled-transfer", mode: "masque"}, {name: "late-receipt", mode: "ipsec"}, {name: "late-removed", mode: "wireguard"}, {name: "changed-source", mode: "wireguard"}}
	newEndpoint := func(id string, serial int64, original []byte) *endpoint {
		t.Helper()
		dir := filepath.Join(root, id)
		must(os.Mkdir(dir, 0700))
		cert, leaf := writerFixtureCert(t, serial, x509.ExtKeyUsageClientAuth)
		clientPool.AddCert(leaf)
		n := &endpoint{id: id, path: filepath.Join(dir, "journal.db"), join: filepath.Join(dir, "join"), cert: cert,
			stl:  &quickPairFixture{native: map[string]protocol.Resource{}, original: original},
			addr: &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}}
		secret := "private-pairing-writer-fixture-" + id
		must(os.WriteFile(n.join, []byte(secret), 0600))
		must(old.Register(ctx, protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest(cert.Certificate[0]), JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		t.Cleanup(func() {
			if n.sync != nil {
				n.sync.client.CloseIdleConnections()
			}
			if n.j != nil {
				n.j.Close()
			}
		})
		return n
	}
	for i := range cases {
		c := &cases[i]
		p := quickPairFixtureSelection(c.mode, fmt.Sprintf("lnk_%032x", i+1))
		original := fixtureHandoff(t, c.mode, p.Handoff.LinkID)
		c.a, c.b = newEndpoint(c.name+"-a", int64(310+i*2), original), newEndpoint(c.name+"-b", int64(311+i*2), original)
		p.Handoff.Sender, p.Handoff.Recipient = c.a.id, c.b.id
		c.pair = p
	}
	startServer := func(store *controller.Store, cert tls.Certificate) *httptest.Server {
		s := httptest.NewUnstartedServer(store.Remote(5 * time.Second))
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}, ClientCAs: clientPool, ClientAuth: tls.RequireAndVerifyClientCert}
		s.StartTLS()
		return s
	}
	server := startServer(old, oldTLS)
	defer server.Close()
	openEndpoint := func(n *endpoint, url string, leaf *x509.Certificate) {
		t.Helper()
		var err error
		n.j, err = Open(ctx, n.path, n.id, epoch, engine.Registry{"stl": n.stl, "address": n.addr})
		must(err)
		roots := x509.NewCertPool()
		roots.AddCert(leaf)
		n.sync, err = NewSyncer(n.j, SyncConfig{URL: url, JoinFile: n.join, TLS: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{n.cert}, MinVersion: tls.VersionTLS12}, RequestTimeout: 5 * time.Second, EffectTimeout: 5 * time.Second, PollInterval: time.Millisecond, Parallelism: 1})
		must(err)
		must(n.sync.session(ctx))
	}
	offer := func(n *endpoint) {
		t.Helper()
		key, err := n.j.handoffKey(ctx)
		must(err)
		cursor := ""
		must(n.sync.syncHandoff(ctx, n.sync.handoffOpportunity(), &cursor, key))
	}
	allow := func(context.Context, controller.CreationPlannedStage) error { return nil }
	deny := func(context.Context, controller.CreationPlannedStage) error { return controller.ErrDenied }
	for i := range cases {
		c := &cases[i]
		openEndpoint(c.a, server.URL, oldLeaf)
		openEndpoint(c.b, server.URL, oldLeaf)
		draft := controller.PairCreationDraft{WorkflowID: "writer-" + c.name, Pair: controller.CreationPair{NodeA: c.a.id, NodeB: c.b.id}, QuickPairings: []protocol.STLQuickPairing{c.pair}}
		if c.name == "settled-transfer" {
			draft.Transfer = []controller.PairEndpoint{{Node: c.b.id, Resource: protocol.Resource{Engine: "address", Instance: "after-pair", Address: &protocol.LogicalAddress{IP: "198.51.100.8"}}}}
		}
		c.review, err = old.PreviewPanelCreationPair(ctx, draft, owner)
		must(err)
		_, err = old.ConfirmPanelCreation(ctx, c.review, owner)
		must(err)
		if c.name == "late-receipt" || c.name == "late-removed" {
			// Capture a real backup with the exact admitted creator but
			// before the Agent executes it or sends its verified receipt.
			c.handoff, err = old.HandoffStatus(ctx, c.pair.Handoff.ID)
			must(err)
			c.frontier, err = old.ReadCreationPlan(ctx, draft.WorkflowID)
			must(err)
			queued, e := old.Job(ctx, c.review.Plan.Stages[0].Commands[0].ID)
			must(e)
			if queued.State != "queued" || queued.FinishedAt != nil || queued.Receipt != nil || c.a.stl.creates != 0 {
				t.Fatal("late receipt fixture already executed")
			}
			continue
		}
		must(c.a.sync.cycle(ctx))
		c.source, err = old.Job(ctx, c.review.Plan.Stages[0].Commands[0].ID)
		must(err)
		if c.source.State != "verified" || c.source.Receipt == nil || c.source.Receipt.QuickPairingResource == nil || c.a.stl.creates != 1 {
			t.Fatal("initial creator did not settle", c.name)
		}
		offer(c.b)
		if c.name != "waiting-source" {
			offer(c.a)
			if c.name == "waiting-recipient" {
				// Recipient durably stored the bytes, but the old writer never
				// observed the ACK. The old receipt must remain unchanged.
				key, err := c.b.j.handoffKey(ctx)
				must(err)
				task, err := old.PollHandoff(ctx, c.b.id, protocol.HandoffPoll{Version: protocol.Version, Node: c.b.id, Epoch: epoch, PublicKey: key.PublicKey().Bytes()})
				must(err)
				if task.Task == nil {
					t.Fatal("expected unacknowledged ciphertext")
				}
				r, err := c.b.j.openHandoff(ctx, *task.Task, key)
				must(err)
				c.localReceipt = &r
			} else {
				offer(c.b)
			}
		}
		if c.name == "rejected-import" || c.name == "settled-transfer" {
			if c.name == "rejected-import" {
				c.b.stl.fault = "no-effect"
			}
			progress, err := old.AdvanceCreationPlan(ctx, draft.WorkflowID, c.review.Plan.Actor, allow)
			must(err)
			if progress.State != "admitted" {
				t.Fatal("initial import not admitted", c.name, progress)
			}
			must(c.b.sync.cycle(ctx))
			c.b.stl.fault = ""
		}
		c.handoff, err = old.HandoffStatus(ctx, c.pair.Handoff.ID)
		must(err)
		c.frontier, err = old.ReadCreationPlan(ctx, draft.WorkflowID)
		must(err)
	}
	oldKey, err := x509.MarshalPKCS8PrivateKey(oldTLS.PrivateKey)
	must(err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldLeaf.Raw})
	material := recovery.Material{Config: []byte(`{"epoch":"epoch-a","dsn":"private-fixture-dsn"}`), Certificate: certPEM, PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: oldKey}), ClientCA: certPEM,
		References: []recovery.ExternalReference{{Scope: recovery.ReferenceDatabaseConnection, Locator: "private-fixture-locator"}}}
	archive := filepath.Join(root, "source.zip")
	_, err = old.CreateRecoveryBundle(ctx, archive, material, controller.BackupOptions{})
	must(err)
	for i := range cases {
		c := &cases[i]
		if c.name != "late-receipt" && c.name != "late-removed" {
			continue
		}
		must(c.a.sync.cycle(ctx))
		c.source, err = old.Job(ctx, c.review.Plan.Stages[0].Commands[0].ID)
		must(err)
		if c.source.State != "verified" || c.source.Receipt == nil || c.source.Receipt.QuickPairingResource == nil || c.a.stl.creates != 1 {
			t.Fatal("late creator did not settle")
		}
		if c.name == "late-removed" {
			remove := protocol.Command{ID: "late-creator-removed", Node: c.a.id, Action: "remove", Resource: *c.source.Receipt.QuickPairingResource}
			must(old.Enqueue(ctx, remove, c.review.Plan.Actor))
			must(c.a.sync.cycle(ctx))
			job, e := old.Job(ctx, remove.ID)
			must(e)
			if job.State != "verified" {
				t.Fatal("late fixture removal did not settle")
			}
		}
	}
	// A later old-writer removal is present in the selected Agent but not
	// in the Controller backup. The historical desired row alone must
	// never qualify the removed creator as the current native source.
	changed := &cases[len(cases)-1]
	remove := protocol.Command{ID: "after-backup-remove", Node: changed.a.id, Action: "remove", Resource: *changed.source.Receipt.QuickPairingResource}
	must(old.Enqueue(ctx, remove, changed.review.Plan.Actor))
	must(changed.a.sync.cycle(ctx))
	job, err := old.Job(ctx, remove.ID)
	must(err)
	if job.State != "verified" {
		t.Fatal("fixture removal not verified", job.State)
	}
	server.Close()
	old.Close()
	for i := range cases {
		for _, n := range []*endpoint{cases[i].a, cases[i].b} {
			n.sync.client.CloseIdleConnections()
			n.j.Close()
			n.j = nil
			n.sync = nil
		}
	}
	preview, err := controller.PreviewRecoveryTarget(ctx, archive, targetCfg)
	must(err)
	recordPath := filepath.Join(root, "restore-record")
	restored, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, controller.RestoreDatabaseInput{Expected: preview, Target: targetCfg, ScratchParent: root}, recordPath)
	must(err)
	if restored.State != controller.RestoreIdentityVerified {
		t.Fatal("native restore", restored.State)
	}
	record, err := controller.ReadRestoreOperation(recordPath)
	must(err)
	transition, err := controller.PrepareRestoredWriter(ctx, recordPath, targetCfg, controller.WriterTransitionInput{Expected: record, SourceCertificatePEM: certPEM, SelectedCertificate: nextLeaf})
	must(err)
	generation := protocol.WriterKey(nextLeaf)
	if transition.State != "prepared" || transition.Generation != generation {
		t.Fatal("writer selection", transition.State)
	}
	s, err := controller.OpenWithWriterKey(ctx, restoreDSN, epoch, generation)
	must(err)
	defer s.Close()
	nextServer := startServer(s, nextTLS)
	defer nextServer.Close()
	for i := range cases {
		c := &cases[i]
		t.Run(c.name, func(t *testing.T) {
			frontier, err := s.ReadCreationPlan(ctx, c.review.Plan.WorkflowID)
			must(err)
			if frontier.Progress.State != "historical" || !reflect.DeepEqual(frontier.Plan, c.frontier.Plan) || frontier.History.Revision != c.frontier.History.Revision {
				t.Fatal("retired review changed")
			}
			if _, err = s.ConfirmPanelCreation(ctx, c.review, owner); !errors.Is(err, controller.ErrConflict) {
				t.Fatal("retired review accepted", err)
			}
			draft := controller.CreationCorrectionDraft{WorkflowID: frontier.Plan.WorkflowID, ExpectedPlanRevision: frontier.Plan.Revision, ExpectedStageRevision: frontier.History.Revision}
			if c.name == "rejected-import" {
				draft.Operations = []controller.CreationOperationChange{{OperationID: c.review.Plan.Stages[1].Commands[0].ID}}
			}
			if _, err = s.PreviewPanelCreationCorrection(ctx, draft, owner); err == nil {
				t.Fatal("unadmitted recovered nodes accepted")
			}
			handoverStarted := time.Now().Truncate(time.Microsecond)
			for _, n := range []*endpoint{c.a, c.b} {
				dest := filepath.Join(root, n.id, "bound")
				binding, manifest, err := BindAndBackupWriterGeneration(ctx, n.path, n.id, epoch, dest, "", generation)
				must(err)
				if binding.Generation != generation || manifest.Version != 1 {
					t.Fatal("incorrect SQLite-only writer handover")
				}
				h, err := StageWriterHandover(ctx, dest, dest+"-staged", manifest)
				must(err)
				admitted, err := s.AdmitWriterHandover(ctx, h, controller.WriterHandoverSelection{CertificateSHA256: protocol.Digest(n.cert.Certificate[0])})
				must(err)
				if admitted.State != "admitted" {
					t.Fatal("node handover", admitted.State)
				}
				openEndpoint(n, nextServer.URL, nextLeaf)
			}
			review, err := s.PreviewPanelCreationCorrection(ctx, draft, owner)
			if c.name == "changed-source" || c.name == "late-removed" {
				if err == nil {
					t.Fatal("removed source from newer selected Journal accepted")
				}
				if c.name == "late-removed" {
					state, e := s.Authority(ctx, c.a.id, c.source.Command.Resource.Key())
					must(e)
					if _, exists := state["central_desired"]; exists {
						t.Fatal("missing projection reconstructed for removed source")
					}
				}
				t.Log("PAIRING_WRITER_STALE_SOURCE_REJECTED", c.name)
				return
			}
			must(err)
			if c.name == "late-receipt" {
				state, e := s.Authority(ctx, c.a.id, c.source.Command.Resource.Key())
				must(e)
				if _, exists := state["central_desired"]; !exists {
					t.Fatal("missing projection was not restored")
				}
				source, e := s.Job(ctx, c.source.Command.ID)
				must(e)
				// The archive held a queued job. The replacement records arrival
				// during handover, not the retired writer's completion time.
				if c.source.FinishedAt == nil || source.FinishedAt == nil ||
					source.FinishedAt.Before(handoverStarted) || source.FinishedAt.After(time.Now()) {
					t.Fatal("late receipt missing its handover arrival time")
				}
				want := c.source
				want.FinishedAt = source.FinishedAt
				if !reflect.DeepEqual(source, want) {
					t.Fatal("late receipt or command identity changed")
				}
				// Subsequent reconciliation must preserve the arrival time too.
				c.source = source
				t.Log("PAIRING_WRITER_LATE_RECEIPT_RESTORED")
			}
			if len(review.Plan.Stages) != 1 || review.Plan.WriterGeneration != generation {
				t.Fatal("wrong remaining intent")
			}
			command := review.Plan.Stages[0].Commands[0]
			if c.name == "settled-transfer" {
				if command.QuickPairing != nil || command.Resource.Engine != "address" {
					t.Fatal("settled pair was recreated")
				}
			} else {
				p := command.QuickPairing
				if p == nil || !p.IsReference() || p.SourceOperation != c.source.Command.ID || p.HistoricalSourceFingerprint != c.source.Command.Fingerprint() {
					t.Fatal("review lacks exact historical source")
				}
				if c.name == "rejected-import" && command.ID == c.review.Plan.Stages[1].Commands[0].ID {
					t.Fatal("rejected operation identity reused")
				}
				if c.name == "waiting-source" || c.name == "waiting-recipient" || c.name == "late-receipt" {
					if p.RecoveryDelivery == nil || p.RecoveryDelivery.RecoveryOriginalID != c.pair.Handoff.ID {
						t.Fatal("missing exact successor delivery")
					}
					if _, err = s.HandoffStatus(ctx, p.RecoveryDelivery.ID); !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("preview prepared transfer", err)
					}
				} else if p.RecoveryDelivery != nil {
					t.Fatal("received original unnecessarily retransmitted")
				}
			}
			if _, err = s.Job(ctx, command.ID); !errors.Is(err, pgx.ErrNoRows) {
				t.Fatal("preview admitted recipient", err)
			}
			confirmed, err := s.ConfirmPanelCreation(ctx, review, owner)
			must(err)
			if !reflect.DeepEqual(confirmed, review.Plan) {
				t.Fatal("review changed during confirm")
			}
			_, err = s.ConfirmPanelCreation(ctx, review, owner)
			must(err)
			if p := command.QuickPairing; p != nil && p.RecoveryDelivery != nil {
				after, err := s.ReadPanelCreation(ctx, review.Plan.WorkflowID, owner)
				must(err)
				if after.History.Revision != frontier.History.Revision || after.NextAdmission == nil || after.NextAdmission.State != "waiting_handoff" {
					t.Fatal("incorrect confirmed pending frontier", after.Progress)
				}
				if _, err = s.Job(ctx, command.ID); !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("recipient admitted before delivery")
				}
				if _, err = s.AdvanceCreationPlan(ctx, review.Plan.WorkflowID, review.Plan.Actor, deny); !errors.Is(err, controller.ErrDenied) {
					t.Fatal("waiting stage failed authority recheck", err)
				}
				offer(c.b)
				key, err := c.a.j.handoffKey(ctx)
				must(err)
				legacy, err := s.PollHandoff(ctx, c.a.id, protocol.HandoffPoll{Version: protocol.Version, Node: c.a.id, Epoch: epoch, WriterGeneration: generation, PublicKey: key.PublicKey().Bytes()})
				must(err)
				if legacy.Task != nil {
					t.Fatal("legacy handoff codec received successor task")
				}
				task, err := s.PollHandoff(ctx, c.a.id, protocol.HandoffPoll{Version: protocol.Version, Node: c.a.id, Epoch: epoch, WriterGeneration: generation, PublicKey: key.PublicKey().Bytes(), WriterRecovery: true})
				must(err)
				if task.Task == nil {
					t.Fatal("successor handoff not scheduled")
				}
				wrong := *task.Task
				wrong.Intent.RecoverySourceFingerprint = protocol.Digest([]byte("different-source"))
				if _, err = c.a.j.sealHandoff(ctx, wrong); err == nil {
					t.Fatal("changed source binding accepted")
				}
				offer(c.a)
				offer(c.b)
				delivery, err := s.HandoffStatus(ctx, p.RecoveryDelivery.ID)
				must(err)
				if delivery.Receipt == nil || delivery.State != "received" {
					t.Fatal("successor delivery did not settle", delivery.State)
				}
				if _, err = s.AdvanceCreationPlan(ctx, review.Plan.WorkflowID, review.Plan.Actor, deny); !errors.Is(err, controller.ErrDenied) {
					t.Fatal("new native admission ignored current authority", err)
				}
				// Reopened Store drives the retained exact confirmation without
				// another operator approval, or a duplicate creator.
				reopened, err := controller.OpenWithWriterKey(ctx, restoreDSN, epoch, generation)
				must(err)
				defer reopened.Close()
				run, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { defer close(done); reopened.RunCreationPlans(run, nil, owner, 3*time.Second) }()
				deadline := time.Now().Add(8 * time.Second)
				for {
					j, err := s.Job(ctx, command.ID)
					if err == nil && j.State == "queued" {
						break
					}
					if time.Now().After(deadline) {
						stop()
						<-done
						t.Fatal("retained review not automatically admitted", err)
					}
					time.Sleep(20 * time.Millisecond)
				}
				stop()
				<-done
			}
			queued, err := s.Job(ctx, command.ID)
			must(err)
			if queued.State != "queued" {
				t.Fatal("remaining native operation not queued", queued.State)
			}
			if q := queued.Command.QuickPairing; q != nil {
				features := protocol.ResourceFeatures()
				features = slices.DeleteFunc(features, func(f string) bool { return f == protocol.ResourceFeatureSTLPairingWriterRecovery })
				legacy, err := s.Poll(ctx, c.b.id, protocol.PollRequest{Version: protocol.Version, Node: c.b.id, Epoch: epoch, WriterGeneration: generation, ConfiguredAdapters: []string{"stl"}, ResourceFeatures: features})
				must(err)
				if len(legacy.Commands) != 0 {
					t.Fatal("unsupported historical pairing dispatched")
				}
				data, err := c.b.j.receivedQuickPairingOriginal(ctx, queued.Command)
				must(err)
				if !bytes.Equal(data, c.a.stl.original) {
					t.Fatal("original bytes changed")
				}
				clear(data)
				wrong := queued.Command
				p := *q
				receipt := *p.Delivery
				receipt.EnvelopeSHA256 = protocol.Digest([]byte("changed-receipt"))
				p.Delivery = &receipt
				wrong.QuickPairing = &p
				if data, err = c.b.j.receivedQuickPairingOriginal(ctx, wrong); err == nil || data != nil {
					t.Fatal("changed original receipt accepted")
				}
				if c.handoff.Receipt != nil && q.RecoveryDelivery == nil && *q.Delivery != *c.handoff.Receipt {
					t.Fatal("historical received receipt changed")
				}
			}
			must(c.b.sync.cycle(ctx))
			must(c.b.sync.cycle(ctx))
			final, err := s.ReadCreationPlan(ctx, review.Plan.WorkflowID)
			must(err)
			if final.Progress.State != "complete" || c.a.stl.creates != 1 {
				t.Fatal("remaining workflow did not settle", final.Progress)
			}
			wantImports := 1
			if c.name == "rejected-import" {
				wantImports = 2
			}
			if c.b.stl.imports != wantImports {
				t.Fatal("native recipient effect count", c.b.stl.imports, wantImports)
			}
			source, err := s.Job(ctx, c.source.Command.ID)
			must(err)
			if !reflect.DeepEqual(source, c.source) {
				t.Fatal("historical creator changed")
			}
			oldDelivery, err := s.HandoffStatus(ctx, c.pair.Handoff.ID)
			must(err)
			if !reflect.DeepEqual(oldDelivery.Intent, c.handoff.Intent) || !reflect.DeepEqual(oldDelivery.Receipt, c.handoff.Receipt) || !reflect.DeepEqual(oldDelivery.PublishedAt, c.handoff.PublishedAt) || !reflect.DeepEqual(oldDelivery.ReceivedAt, c.handoff.ReceivedAt) {
				t.Fatal("historical transfer changed")
			}
			if c.localReceipt != nil {
				r, err := c.b.j.readHandoffReceipt(c.pair.Handoff.ID)
				must(err)
				if r.Receipt != *c.localReceipt {
					t.Fatal("unacknowledged historical local receipt overwritten")
				}
			}
			t.Log("PAIRING_WRITER_RECOVERY_PASS", c.name, c.mode)
		})
	}
}
