package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// The executable, Unix CLI, management transport, journals and database
// are real; the native adapter is intentionally effect-free on the host.
type creationProcessAdapter struct {
	mu      sync.Mutex
	present map[string]bool
	count   int
	reject  string
}

func (a *creationProcessAdapter) Inspect(_ context.Context, r protocol.Resource) (engine.Observation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return engine.Observation{Present: a.present[r.Key()], Exact: true, Owned: a.present[r.Key()]}, nil
}

func (a *creationProcessAdapter) Ensure(_ context.Context, r protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.reject == r.Key() {
		return engine.NoEffect(errors.New("fixture rejected before native effect"))
	}
	a.count++
	a.present[r.Key()] = true
	return nil
}

func (a *creationProcessAdapter) Remove(_ context.Context, r protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.present, r.Key())
	return nil
}

func (a *creationProcessAdapter) Claims(r protocol.Resource) []string {
	return (engine.LogicalAddress{}).Claims(r)
}

func TestNativeOwnerCreationProcess(t *testing.T) {
	dsn, bin := os.Getenv("NODRIX_TEST_CREATION_PROCESS_DSN"), os.Getenv("NODRIX_TEST_CREATION_PROCESS_BIN")
	restoreDSN := os.Getenv("NODRIX_TEST_CREATION_PROCESS_RESTORE_DSN")
	newWriter := os.Getenv("NODRIX_TEST_CREATION_PROCESS_NEW_WRITER") == "1"
	if dsn == "" && bin == "" && restoreDSN == "" && !newWriter {
		t.Skip("requires dedicated private PostgreSQL fixture and exact candidate executable")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_creation_process" || !filepath.IsAbs(cfg.Host) ||
		cfg.Password != "" || !filepath.IsAbs(bin) {
		t.Fatal("select dedicated private socket database and exact executable")
	}
	if newWriter && restoreDSN == "" {
		t.Fatal("select the private restore database for the replacement writer case")
	}
	var restoreTarget *pgx.ConnConfig
	if restoreDSN != "" {
		restoreTarget, err = pgx.ParseConfig(restoreDSN)
		if err != nil || restoreTarget.Database != "nodrix_stage_b_test_creation_process_restore" ||
			restoreTarget.Host != cfg.Host || restoreTarget.Port != cfg.Port ||
			restoreTarget.User != cfg.User || restoreTarget.Password != "" {
			t.Fatal("select distinct private restore database on the same fixture cluster")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("private fixture connection", err)
	}
	var tables int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	conn.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("private fixture must be empty")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if restoreTarget != nil {
		target, e := pgx.Connect(ctx, restoreDSN)
		must(e)
		e = target.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
		target.Close(ctx)
		if e != nil || tables != 0 {
			t.Fatal("private restore fixture must be empty")
		}
	}
	const epoch = "owner-creation-process"
	dir := t.TempDir()
	m := recoveryRuntimeMaterial(t, dir, epoch, dsn)
	var config map[string]any
	must(json.Unmarshal(m.Config, &config))
	config["remote_access"] = remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0", Cert: filepath.Join(dir, "cert.pem"), Key: filepath.Join(dir, "key.pem")}
	m.Config, err = json.Marshal(config)
	must(err)
	configPath := installRecoveryRuntimeMaterial(t, dir, m)
	socket := filepath.Join(dir, "controller.sock")
	logGeneration := 0
	accessEndpoint := ""
	start := func() (string, func()) {
		t.Helper()
		logGeneration++
		logPath := filepath.Join(dir, "runtime-"+strconv.Itoa(logGeneration)+".log")
		log, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		must(err)
		run := exec.CommandContext(ctx, bin, "controller", "-config", configPath)
		run.Stdout, run.Stderr = log, log
		must(run.Start())
		var once sync.Once
		done := make(chan error, 1)
		go func() { done <- run.Wait() }()
		stop := func() {
			once.Do(func() {
				if err := run.Process.Signal(os.Interrupt); err != nil && !errors.Is(err, os.ErrProcessDone) {
					t.Error("Controller stop signal", err)
				}
				select {
				case err := <-done:
					if err != nil {
						t.Error("Controller did not stop cleanly", err)
					}
				case <-time.After(8 * time.Second):
					_ = run.Process.Kill()
					<-done
					t.Error("Controller did not stop within fixture budget")
				}
				log.Close()
			})
		}
		t.Cleanup(stop)
		accessEndpoint = ""
		agentEndpoint := ""
		for ctx.Err() == nil {
			raw, err := os.ReadFile(logPath)
			must(err)
			for _, line := range bytes.Split(raw, []byte("\n")) {
				var event struct {
					Message string `json:"msg"`
					Address string `json:"address"`
				}
				if json.Unmarshal(line, &event) != nil {
					continue
				}
				if event.Message == "controller ready" || event.Message == "delegated HTTPS access ready" {
					host, port, err := net.SplitHostPort(event.Address)
					if err != nil || host != "127.0.0.1" || port == "0" {
						t.Fatal("missing private listener identity")
					}
					if event.Message == "controller ready" {
						agentEndpoint = "https://" + event.Address
					} else {
						accessEndpoint = "https://" + event.Address
					}
				}
			}
			if agentEndpoint != "" && accessEndpoint != "" {
				return agentEndpoint, stop
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("Controller executable did not become ready")
		return "", stop
	}
	endpoint, stopController := start()
	cli := func(action, id string, input, output any) {
		t.Helper()
		args := []string{"ops", "-socket", socket}
		if id != "" {
			args = append(args, "-id", id)
		}
		run := exec.CommandContext(ctx, bin, append(args, action)...)
		if input != nil {
			raw, err := json.Marshal(input)
			must(err)
			run.Stdin = bytes.NewReader(raw)
		}
		raw, err := run.Output()
		if err != nil {
			t.Fatal("actual CLI action failed", action, err)
		}
		if output != nil {
			must(json.Unmarshal(raw, output))
		}
	}
	certBlock, _ := pem.Decode(m.ClientCA)
	keyBlock, _ := pem.Decode(m.PrivateKey)
	ca, err := x509.ParseCertificate(certBlock.Bytes)
	must(err)
	caKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	must(err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	type endpointFixture struct {
		id, journal, join string
		tls               *tls.Config
		adapter           *creationProcessAdapter
	}
	nodes := make([]endpointFixture, 2)
	for i := range nodes {
		id := []string{"process-a", "process-b"}[i]
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, cert, ca, pub, caKey)
		must(err)
		join := filepath.Join(dir, id+".join")
		secret := "nodrix-private-process-test-only-enrollment-" + id
		if !protocol.ValidJoinSecret(secret) {
			t.Fatal("invalid fixture enrollment credential")
		}
		must(os.WriteFile(join, []byte(secret), 0600))
		cli("register", "", protocol.NodeRegistration{Node: id, CertificateSHA256: protocol.Digest(der),
			JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}, nil)
		nodes[i] = endpointFixture{id: id, journal: filepath.Join(dir, id+".db"), join: join,
			tls:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
			adapter: &creationProcessAdapter{present: map[string]bool{}}}
	}
	runAgent := func(n endpointFixture, endpoint string) func() {
		t.Helper()
		j, err := agent.Open(ctx, n.journal, n.id, epoch, engine.Registry{"address": n.adapter})
		must(err)
		syncer, err := agent.NewSyncer(j, agent.SyncConfig{URL: endpoint, JoinFile: n.join, TLS: n.tls, RequestTimeout: 3 * time.Second, EffectTimeout: 3 * time.Second, PollInterval: 50 * time.Millisecond, Parallelism: 1})
		if err != nil {
			j.Close()
			t.Fatal(err)
		}
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); syncer.Run(runCtx) }()
		var once sync.Once
		finish := func() { once.Do(func() { stop(); <-done; j.Close() }) }
		t.Cleanup(finish)
		return finish
	}
	stopA, stopB := runAgent(nodes[0], endpoint), runAgent(nodes[1], endpoint)
	wait := func(f func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for ctx.Err() == nil && time.Now().Before(deadline) {
			if f() {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatal("private executable fixture did not reach expected state")
	}
	for _, n := range nodes {
		wait(func() bool {
			var inv protocol.NodeInventory
			cliNode := exec.CommandContext(ctx, bin, "ops", "-socket", socket, "-node", n.id, "node")
			raw, err := cliNode.Output()
			return err == nil && json.Unmarshal(raw, &inv) == nil && inv.Enrolled && inv.LastSeen != nil
		})
	}
	stopB()
	makeEndpoints := func(instance string, ips []string) []controller.PairEndpoint {
		out := []controller.PairEndpoint{}
		for i, n := range nodes {
			out = append(out, controller.PairEndpoint{Node: n.id,
				Resource: protocol.Resource{Engine: "address", Instance: instance, Address: &protocol.LogicalAddress{IP: ips[i]}}})
		}
		return out
	}
	pair := controller.CreationPair{NodeA: nodes[0].id, NodeB: nodes[1].id}
	draft := controller.PairCreationDraft{WorkflowID: "process-composed", Pair: pair,
		Connectivity: makeEndpoints("first", []string{"192.0.2.210", "192.0.2.211"}),
		Transfer:     makeEndpoints("second", []string{"192.0.2.212", "192.0.2.213"})}
	var review controller.CreationOwnerReview
	cli("creation-pair-preview", "", draft, &review)
	if review.Plan.Pair == nil || *review.Plan.Pair != pair || len(review.Plan.Stages) != 2 || len(review.Plan.Stages[1].Dependencies) != 2 {
		t.Fatal("actual CLI did not compile exact pair selection")
	}
	var page controller.BrowsePage[controller.CreationPairSummary]
	cli("creation-pairs", "", nil, &page)
	if len(page.Items) != 0 {
		t.Fatal("preview unexpectedly persisted pair")
	}
	var confirmed controller.CreationPlanRecord
	cli("creation-confirm", "", review, &confirmed)
	if !reflect.DeepEqual(review.Plan, confirmed) {
		t.Fatal("CLI confirmation differs from review")
	}
	status := func() controller.CreationOwnerStatus {
		var v controller.CreationOwnerStatus
		cli("creation-status", "process-composed", nil, &v)
		return v
	}
	wait(func() bool {
		v := status()
		return v.Progress.State == "pending" && v.Progress.StageRevision == 1 && len(v.History.Stages) == 1 &&
			v.History.Stages[0].Children[0].Job != nil && v.History.Stages[0].Children[0].Job.State == "verified" &&
			v.History.Stages[0].Children[1].Job != nil && v.History.Stages[0].Children[1].Job.State == "queued"
	})
	original := status().History.Stages[0].Children[0].Job.Receipt
	stopA()
	stopController()
	endpoint, stopController = start()
	stopA, stopB = runAgent(nodes[0], endpoint), runAgent(nodes[1], endpoint)
	wait(func() bool { return status().Progress.State == "complete" })
	final := status()
	if final.Progress.StageRevision != 2 || !final.History.Stages[0].Children[0].Job.Receipt.Equal(*original) {
		t.Fatal("Controller restart lost successful receipt or stage")
	}
	if final.PairDetails == nil || final.PairDetails.Pair != pair || final.PairDetails.Members != 4 {
		t.Fatal("actual executable did not expose complete pair")
	}
	for _, m := range final.PairDetails.Resources {
		if m.Admission != "verified" || m.RecordState != "retained_match" || m.Current == nil || !m.Current.Present {
			t.Fatal("actual executable pair member missing exact current record")
		}
	}
	cli("creation-pairs", "", nil, &page)
	if len(page.Items) != 1 || page.Items[0].Pair != pair || page.Items[0].Progress.State != "complete" {
		t.Fatal("actual executable pair list missed completed pair")
	}
	var catalog controller.BrowsePage[controller.ConnectionSummary]
	cli("connections", "", nil, &catalog)
	if len(catalog.Items) != 1 || catalog.Items[0].Kind != "workflow" || catalog.Items[0].ID != "process-composed" {
		t.Fatal("actual executable unified workflow list")
	}
	var record controller.ConnectionRecord
	cli("connection-save", "", controller.ConnectionChange{ID: "process-existing", CatalogEdit: controller.CatalogEdit{WriterGeneration: final.Plan.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "Existing connection", Members: []controller.InspectSelection{final.PairDetails.Resources[0].Current.Selection}}}, &record)
	var detail controller.ConnectionDetail
	cli("connection-detail", "", controller.ConnectionSelection{Kind: "group", ID: record.ID}, &detail)
	if record.Revision != 1 || detail.Group == nil || detail.Members != 1 || detail.Evidence.Members[0].RecordState != "retained_match" {
		t.Fatal("actual executable explicit group readback")
	}
	cli("connections", "", nil, &catalog)
	if len(catalog.Items) != 2 {
		t.Fatal("actual executable unified group/workflow list")
	}
	// Reuse the same real Controller/Agent pair and database for a
	// delegated plan. Rotation before restart does not change the
	// authority lifetime. No client remains connected while it resumes.
	stopB()
	token, e := controller.NewAccessToken()
	must(e)
	change := controller.AccessChange{ID: "process-delegated", Revision: diagnostic.NewRequestID(), CredentialSHA256: protocol.Digest([]byte(token)), Grants: []controller.AccessGrant{
		{Operation: "creation_pair_preview", Node: "*", Resource: "*", Action: "ensure"},
		{Operation: "creation_preview", Node: "*", Resource: "*", Action: "ensure"},
		{Operation: "creation_correction_preview", Node: "*", Resource: "*", Action: "ensure"},
		{Operation: "resources", Node: "*", Resource: "*"},
		{Operation: "creation_confirm", Node: "*", Resource: "*", Action: "ensure"},
		{Operation: "creation_status", Node: "*", Resource: "*"},
	}}
	cli("access-save", "", change, nil)
	// Establish a non-default authority generation before reviewing the
	// delegated plan. Restore must preserve this lifetime, not just a
	// default value that happens to match a newly initialized client.
	revokedToken := token
	revocation := controller.AccessRevocation{ID: change.ID, ExpectedRevision: change.Revision, Revision: diagnostic.NewRequestID()}
	cli("access-revoke", "", revocation, nil)
	token, e = controller.NewAccessToken()
	must(e)
	change.ExpectedRevision = revocation.Revision
	change.Revision = diagnostic.NewRequestID()
	change.CredentialSHA256 = protocol.Digest([]byte(token))
	cli("access-save", "", change, nil)
	accessTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
	defer accessTransport.CloseIdleConnections()
	accessClient := &http.Client{Transport: accessTransport}
	request := func(credential, op string, input any) (int, []byte) {
		t.Helper()
		raw, e := json.Marshal(input)
		must(e)
		req, e := http.NewRequestWithContext(ctx, "POST", accessEndpoint+"/v1/api/"+op, bytes.NewReader(raw))
		must(e)
		req.Header.Set("Authorization", "Bearer "+credential)
		req.Header.Set("Content-Type", "application/json")
		response, e := accessClient.Do(req)
		must(e)
		body, e := io.ReadAll(response.Body)
		response.Body.Close()
		must(e)
		return response.StatusCode, body
	}
	api := func(op string, input, output any) {
		t.Helper()
		code, body := request(token, op, input)
		if code != http.StatusOK {
			var failure struct {
				Error struct{ Stage, Class string }
			}
			_ = json.Unmarshal(body, &failure)
			t.Fatal("delegated runtime request", op, code, failure.Error.Stage, failure.Error.Class)
		}
		var envelope struct {
			Result  json.RawMessage
			Outcome string
		}
		must(json.Unmarshal(body, &envelope))
		if envelope.Outcome != "completed" {
			t.Fatal("delegated runtime response", op, envelope.Outcome)
		}
		if output != nil {
			must(json.Unmarshal(envelope.Result, output))
		}
	}
	delegated := controller.PairCreationDraft{WorkflowID: "process-delegated-composed", Pair: pair,
		Connectivity: makeEndpoints("delegated-first", []string{"192.0.2.214", "192.0.2.215"}),
		Transfer:     makeEndpoints("delegated-second", []string{"192.0.2.216", "192.0.2.217"})}
	var delegatedReview controller.CreationOwnerReview
	api("creation_pair_preview", delegated, &delegatedReview)
	wantStages, wantMembers, wantEffects := 2, 4, 4
	if newWriter {
		// Exercise an arbitrary remaining suffix, including a future
		// dependency whose preceding command is not yet admitted.
		third := controller.CreationPlannedStage{ID: "third"}
		for _, ep := range makeEndpoints("delegated-third", []string{"192.0.2.220", "192.0.2.221"}) {
			third.Commands = append(third.Commands, protocol.Command{ID: "process-delegated-third-" + ep.Node, Node: ep.Node, Action: "ensure", Resource: ep.Resource})
		}
		for _, c := range delegatedReview.Plan.Stages[1].Commands {
			third.Dependencies = append(third.Dependencies, controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID})
		}
		d := controller.CreationPlanSubmission{WorkflowID: delegated.WorkflowID, Pair: &pair, Stages: append(delegatedReview.Plan.Stages, third)}
		api("creation_preview", d, &delegatedReview)
		wantStages, wantMembers, wantEffects = 3, 6, 6
	}
	if delegatedReview.Plan.Origin != "api-client" || delegatedReview.Plan.AuthorityGeneration <= 1 || len(delegatedReview.Plan.Stages) != wantStages {
		t.Fatal("delegated pair review identity")
	}
	api("creation_confirm", delegatedReview, nil)
	delegatedStatus := func() controller.CreationOwnerStatus {
		var v controller.CreationOwnerStatus
		cli("creation-status", delegated.WorkflowID, nil, &v)
		return v
	}
	wait(func() bool {
		v := delegatedStatus()
		return v.Progress.State == "pending" && v.History.Revision == 1 && v.History.Stages[0].Children[0].Job != nil && v.History.Stages[0].Children[0].Job.State == "verified" && v.History.Stages[0].Children[1].Job != nil && v.History.Stages[0].Children[1].Job.State == "queued"
	})
	delegatedOriginal := delegatedStatus().History.Stages[0].Children[0].Job.Receipt
	rotatedToken := token
	token, e = controller.NewAccessToken()
	must(e)
	change.ExpectedRevision = change.Revision
	change.Revision = diagnostic.NewRequestID()
	change.CredentialSHA256 = protocol.Digest([]byte(token))
	cli("access-save", "", change, nil)
	// For the distinct writer case, finish only the already admitted
	// stage under the original writer. The existing grant mechanism
	// stops admission of the next stage, leaving a real verified frontier.
	fullGrants := append([]controller.AccessGrant{}, change.Grants...)
	var retiredReview, partialReview controller.CreationOwnerReview
	var partialSaved controller.CreationOwnerStatus
	if newWriter {
		change.ExpectedRevision = change.Revision
		change.Revision = diagnostic.NewRequestID()
		change.CredentialSHA256 = ""
		for i := range change.Grants {
			if change.Grants[i].Operation == "creation_confirm" {
				change.Grants[i].Resource = "address:delegated-first"
			}
		}
		cli("access-save", "", change, nil)
		stopB = runAgent(nodes[1], endpoint)
		wait(func() bool {
			v := delegatedStatus()
			return v.Progress.State == "ready" && v.NextAdmission != nil && v.NextAdmission.State == "blocked" &&
				v.History.Revision == 1 && v.History.Stages[0].EffectState == "verified"
		})
		// The local owner has a separate settled partial workflow. The
		// unsuccessful sibling is rejected before any native effect.
		nodes[1].adapter.mu.Lock()
		nodes[1].adapter.reject = "address:partial"
		nodes[1].adapter.mu.Unlock()
		partial := controller.PairCreationDraft{WorkflowID: "process-partial", Pair: pair,
			Connectivity: makeEndpoints("partial", []string{"192.0.2.222", "192.0.2.223"})}
		cli("creation-pair-preview", "", partial, &partialReview)
		cli("creation-confirm", "", partialReview, nil)
		wait(func() bool {
			cli("creation-status", partial.WorkflowID, nil, &partialSaved)
			return partialSaved.Progress.State == "partial" && partialSaved.History.Revision == 1 &&
				partialSaved.History.Stages[0].Children[0].Job.State == "verified" &&
				partialSaved.History.Stages[0].Children[1].Job.State == "rejected"
		})
		stopB()
		nodes[1].adapter.mu.Lock()
		nodes[1].adapter.reject = ""
		nodes[1].adapter.mu.Unlock()
		// A separate admitted but never dispatched operation must stay
		// historical, not be replayed by the replacement writer.
		retired := controller.PairCreationDraft{WorkflowID: "process-retired", Pair: pair,
			Connectivity: makeEndpoints("retired", []string{"192.0.2.218", "192.0.2.219"})[1:]}
		cli("creation-pair-preview", "", retired, &retiredReview)
		cli("creation-confirm", "", retiredReview, nil)
		var pending controller.CreationOwnerStatus
		cli("creation-status", retired.WorkflowID, nil, &pending)
		if pending.History.Stages[0].Children[0].Job.State != "queued" {
			t.Fatal("retired operation fixture not queued")
		}
	}
	var savedClient controller.AccessClient
	cli("access-client", change.ID, nil, &savedClient)
	savedPlan := delegatedStatus()
	accessTransport.CloseIdleConnections()
	stopA()
	stopController()
	var generation string
	if restoreTarget != nil {
		// The old process and both syncers are stopped. Capture the
		// exact loaded writer/trust and PG state through the product's
		// native ZIP path, then activate a distinct restored database.
		// No engine or native tunnel effect is involved in this fixture.
		runtime, e := openControllerRuntime(ctx, configPath)
		must(e)
		archive := filepath.Join(dir, "controller-recovery.zip")
		manifest, e := runtime.createRecoveryBundle(ctx, archive, controller.BackupOptions{HistoryScope: recovery.WithoutTelemetryHistory})
		runtime.store.Close()
		must(e)
		if manifest.DatabaseScope != string(recovery.WithoutTelemetryHistory) {
			t.Fatal("wrong backup scope")
		}
		preview, e := controller.PreviewRecoveryTarget(ctx, archive, restoreTarget)
		must(e)
		if preview.Target == nil || preview.Target.Database != restoreTarget.Database || preview.Target.NonSystemRelations != 0 {
			t.Fatal("restore target is not the selected empty fixture")
		}
		recordPath := filepath.Join(dir, "restore-record")
		result, e := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, controller.RestoreDatabaseInput{Expected: preview, Target: restoreTarget, ScratchParent: dir}, recordPath)
		must(e)
		if result.State != controller.RestoreIdentityVerified || result.RestoredEpoch != epoch {
			t.Fatal("restored database identity not verified")
		}
		staged := filepath.Join(dir, "replacement")
		socket = filepath.Join(dir, "replacement.sock")
		binding := controllerRestoreBinding{
			DSN: restoreDSN, Listen: "127.0.0.1:0", Socket: socket, LocalOwners: []uint32{uint32(os.Getuid())},
		}
		if newWriter {
			pub, key, e := ed25519.GenerateKey(rand.Reader)
			must(e)
			serverCert := &x509.Certificate{SerialNumber: big.NewInt(10), NotBefore: time.Now().Add(-time.Minute),
				NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}}
			der, e := x509.CreateCertificate(rand.Reader, serverCert, ca, pub, caKey)
			must(e)
			leaf, e := x509.ParseCertificate(der)
			must(e)
			generation = protocol.WriterKey(leaf)
			identityDir := filepath.Join(dir, "replacement-identity")
			must(os.Mkdir(identityDir, 0700))
			tls := tlsFiles{Cert: filepath.Join(identityDir, "cert.pem"), Key: filepath.Join(identityDir, "key.pem"), CA: filepath.Join(identityDir, "ca.pem")}
			privateDER, e := x509.MarshalPKCS8PrivateKey(key)
			must(e)
			must(os.WriteFile(tls.Cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
			must(os.WriteFile(tls.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600))
			must(os.WriteFile(tls.CA, m.ClientCA, 0600))
			binding.TLS = &tls
			record, e := controller.ReadRestoreOperation(recordPath)
			must(e)
			transition, e := controller.PrepareRestoredWriter(ctx, recordPath, restoreTarget, controller.WriterTransitionInput{
				Expected: record, SourceCertificatePEM: m.Certificate, SelectedCertificate: leaf,
			})
			must(e)
			if transition.State != "prepared" || transition.Generation != generation {
				t.Fatal("new writer preparation not verified")
			}
			// The destination has no eligible node until its selected
			// offline state has been bound, verified and admitted.
			destStore, e := controller.OpenWithWriterKey(ctx, restoreDSN, epoch, generation)
			must(e)
			func() {
				defer destStore.Close()
				for _, n := range nodes {
					artifactPath := filepath.Join(dir, n.id+"-writer")
					bind, manifest, e := agent.BindAndBackupWriterGeneration(ctx, n.journal, n.id, epoch, artifactPath, savedPlan.Plan.WriterGeneration, generation)
					must(e)
					if bind.Generation != generation || manifest.Version != 1 {
						t.Fatal("selected writer artifact not bound or contains local sidecar")
					}
					handover, e := agent.StageWriterHandover(ctx, artifactPath, artifactPath+"-verified", manifest)
					must(e)
					admitted, e := destStore.AdmitWriterHandover(ctx, handover, controller.WriterHandoverSelection{
						CertificateSHA256: protocol.Digest(n.tls.Certificates[0].Certificate[0]),
					})
					must(e)
					if admitted.State != "admitted" || !admitted.Enrolled || admitted.Generation != generation {
						t.Fatal("selected node not admitted")
					}
				}
			}()
		}
		_, e = stageControllerRestore(ctx, archive, staged, binding)
		must(e)
		configPath = filepath.Join(staged, recovery.CandidateConfigMember)
		raw, e := os.ReadFile(configPath)
		must(e)
		restored, e := decodeControllerRuntimeConfig(raw)
		must(e)
		if restored.RemoteAccess != nil || restored.DSN != restoreDSN || restored.Socket != socket {
			t.Fatal("restored configuration did not retain explicit local selection")
		}
		// This fixture explicitly opts in to the new deployment's
		// existing optional HTTPS listener. The archived configuration
		// must not automatically activate the old endpoint.
		var localConfig map[string]any
		must(json.Unmarshal(raw, &localConfig))
		accessTLS := restored.TLS
		localConfig["remote_access"] = remoteAccessConfig{Enabled: true, Listen: "127.0.0.1:0",
			Cert: accessTLS.Cert, Key: accessTLS.Key}
		raw, e = json.Marshal(localConfig)
		must(e)
		must(os.WriteFile(configPath, raw, 0600))
	}
	endpoint, stopController = start()
	var restoredClient controller.AccessClient
	cli("access-client", change.ID, nil, &restoredClient)
	restoredPlan := delegatedStatus()
	expectedClient := savedClient
	expectedHistory := savedPlan.History
	staleTokens := []string{revokedToken, rotatedToken}
	if newWriter {
		expectedClient.State = "retired_writer"
		// The receipt bytes and prior selection do not change; only the
		// relative writer observation changes in the read model.
		for i := range expectedHistory.Stages {
			expectedHistory.Stages[i].WriterState = "historical"
		}
		staleTokens = append(staleTokens, token)
		if restoredPlan.Progress.State != "historical" {
			t.Fatal("old workflow was not historical")
		}
	}
	if !reflect.DeepEqual(expectedClient, restoredClient) || !reflect.DeepEqual(savedPlan.Plan, restoredPlan.Plan) ||
		!reflect.DeepEqual(expectedHistory, restoredPlan.History) {
		t.Fatal("replacement lost exact delegated authority or workflow history")
	}
	for _, stale := range staleTokens {
		code, _ := request(stale, "creation_status", map[string]string{"id": delegated.WorkflowID})
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatal("obsolete delegated credential accepted by replacement", code)
		}
	}
	stopA, stopB = runAgent(nodes[0], endpoint), runAgent(nodes[1], endpoint)
	if newWriter {
		// Same stable principal, fresh credential and intended grants.
		// Neither old bearer nor old review may authorize new admission.
		token, e = controller.NewAccessToken()
		must(e)
		change.ExpectedRevision = change.Revision
		change.Revision = diagnostic.NewRequestID()
		change.Grants = fullGrants
		change.CredentialSHA256 = protocol.Digest([]byte(token))
		cli("access-save", "", change, nil)
		var historical controller.CreationOwnerStatus
		api("creation_status", map[string]string{"id": delegated.WorkflowID}, &historical)
		if historical.Progress.State != "historical" || historical.History.Revision != 1 {
			t.Fatal("renewed credential silently advanced old plan")
		}
		if code, _ := request(token, "creation_confirm", delegatedReview); code != http.StatusConflict {
			t.Fatal("old writer review accepted by replacement", code)
		}
		// Explicitly select the existing current retained dependencies,
		// not a reissued Ensure of either successful endpoint.
		var resources controller.BrowsePage[controller.ResourceInventory]
		api("resources", map[string]string{}, &resources)
		if resources.WriterGeneration != generation {
			t.Fatal("current resources not bound to replacement")
		}
		stage := delegatedReview.Plan.Stages[1]
		var changes []controller.CreationDependencyChange
		for _, dep := range stage.Dependencies {
			found := false
			for _, item := range resources.Items {
				if item.Node == dep.Node && item.Resource == dep.Resource && item.CentralDesired != nil && item.CentralDesired.Present &&
					item.CentralDesired.Fence == item.Fence && item.CentralDesired.OperationID == dep.OperationID {
					current := controller.InspectSelection{Node: item.Node, Resource: item.Resource, Source: "central", OperationID: item.CentralDesired.OperationID,
						Fence: item.Fence, Epoch: resources.Epoch, WriterGeneration: resources.WriterGeneration}
					changes = append(changes, controller.CreationDependencyChange{StageID: stage.ID, Before: dep, After: current})
					found = true
					break
				}
			}
			if !found {
				t.Fatal("retained dependency not recoverable")
			}
		}
		d := controller.CreationCorrectionDraft{WorkflowID: delegated.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1}
		if code, _ := request(token, "creation_correction_preview", d); code != http.StatusConflict {
			t.Fatal("historical admitted dependency silently rebound", code)
		}
		d.Dependencies = changes
		var renewed controller.CreationOwnerReview
		api("creation_correction_preview", d, &renewed)
		if renewed.Plan.Revision != 2 || renewed.Plan.WriterGeneration != generation || renewed.Plan.AuthorityGeneration <= delegatedReview.Plan.AuthorityGeneration ||
			len(renewed.Plan.Stages) != wantStages-1 || len(renewed.Plan.Stages[0].Commands) != 2 {
			t.Fatal("renewed review lost remaining intent or current authority")
		}
		for i, stage := range renewed.Plan.Stages {
			old := delegatedReview.Plan.Stages[i+1]
			if stage.ID != old.ID || len(stage.Commands) != len(old.Commands) || len(stage.Dependencies) != len(old.Dependencies) {
				t.Fatal("renewed stage membership changed")
			}
			for j, c := range stage.Commands {
				prior := old.Commands[j]
				if c.WriterGeneration != generation || c.ID != prior.ID || !reflect.DeepEqual(c.Resource, prior.Resource) {
					t.Fatal("unadmitted command intent changed")
				}
			}
			for _, dep := range stage.Dependencies {
				if dep.WriterGeneration != generation {
					t.Fatal("future dependency not prepared for current writer")
				}
			}
		}
		if before := delegatedStatus(); before.Progress.State != "historical" || before.History.Revision != 1 {
			t.Fatal("review admitted effects before confirmation")
		}
		api("creation_confirm", renewed, nil)
	}
	wait(func() bool { return delegatedStatus().Progress.State == "complete" })
	var delegatedFinal controller.CreationOwnerStatus
	api("creation_status", map[string]string{"id": delegated.WorkflowID}, &delegatedFinal)
	if delegatedFinal.History.Revision != int64(wantStages) || (!newWriter && delegatedFinal.Plan.AuthorityGeneration != delegatedReview.Plan.AuthorityGeneration) ||
		!delegatedFinal.History.Stages[0].Children[0].Job.Receipt.Equal(*delegatedOriginal) || delegatedFinal.PairDetails == nil || delegatedFinal.PairDetails.Members != wantMembers {
		t.Fatal("actual delegated runtime lost review, receipt or authority continuity")
	}
	if newWriter {
		// Re-review only the unsuccessful child of the historical partial
		// stage. The verified sibling stays in history and the pair view.
		var partialNow controller.CreationOwnerStatus
		cli("creation-status", partialReview.Plan.WorkflowID, nil, &partialNow)
		if partialNow.Progress.State != "historical" || partialNow.History.Stages[0].EffectState != "partial" {
			t.Fatal("historical partial stage not retained")
		}
		rejected := partialSaved.History.Stages[0].Children[1].Job
		var corrected controller.CreationOwnerReview
		cli("creation-correction-preview", "", controller.CreationCorrectionDraft{
			WorkflowID: partialReview.Plan.WorkflowID, ExpectedPlanRevision: 1, ExpectedStageRevision: 1,
			Operations: []controller.CreationOperationChange{{OperationID: rejected.Command.ID}},
		}, &corrected)
		if len(corrected.Plan.Stages) != 1 || len(corrected.Plan.Stages[0].Commands) != 1 {
			t.Fatal("historical successful sibling was queued again")
		}
		retry := corrected.Plan.Stages[0].Commands[0]
		if retry.ID == rejected.Command.ID || retry.Node != rejected.Command.Node || retry.WriterGeneration != generation ||
			!reflect.DeepEqual(retry.Resource, rejected.Command.Resource) {
			t.Fatal("historical partial retry changed selected native intent")
		}
		cli("creation-confirm", "", corrected, nil)
		wait(func() bool {
			cli("creation-status", partialReview.Plan.WorkflowID, nil, &partialNow)
			return partialNow.Progress.State == "complete"
		})
		if partialNow.History.Revision != 2 || partialNow.PairDetails == nil || partialNow.PairDetails.Members != 2 ||
			len(partialNow.History.Stages[1].Children) != 1 {
			t.Fatal("historical partial correction lost membership")
		}
		for i, child := range partialSaved.History.Stages[0].Children {
			if !partialNow.History.Stages[0].Children[i].Job.Receipt.Equal(*child.Job.Receipt) {
				t.Fatal("historical partial receipt changed")
			}
		}
		t.Log("OWNER_CREATION_NEW_WRITER_PARTIAL_PASS exact historical verified sibling and rejected receipt, fresh retry only, two retained pair members")
		var retired controller.CreationOwnerStatus
		cli("creation-status", retiredReview.Plan.WorkflowID, nil, &retired)
		if retired.Progress.State != "historical" || retired.History.Stages[0].Children[0].Job.State != "queued" ||
			retired.History.Stages[0].Children[0].Job.Receipt != nil {
			t.Fatal("retired unresolved Job replayed or rewritten")
		}
		for i, child := range expectedHistory.Stages[0].Children {
			if child.Job == nil || child.Job.Receipt == nil ||
				!delegatedFinal.History.Stages[0].Children[i].Job.Receipt.Equal(*child.Job.Receipt) {
				t.Fatal("successful receipt changed across writer replacement")
			}
		}
		t.Log("DELEGATED_CREATION_NEW_WRITER_PASS fresh TLS writer, recorded restore, native Agent handover, retired authority, explicit re-review of remaining intent, original receipts and non-replayed historical pending work")
	}
	t.Log("DELEGATED_CREATION_PROCESS_PG_MTLS_PASS real Controller process, TLS pair preview/confirm, token rotation, process restart, real mTLS/SQLite agents, exact retained receipt and completion without connected API client; synthetic native effects")
	stopA()
	stopB()
	stopController()
	if restoreTarget != nil {
		// Only the selected restored writer progressed. The stopped
		// source's durable history is still the captured frontier.
		source, e := pgx.Connect(ctx, dsn)
		must(e)
		var stages int64
		e = source.QueryRow(ctx, "SELECT count(*) FROM creation_workflow_stages WHERE workflow_id=$1", delegated.WorkflowID).Scan(&stages)
		source.Close(ctx)
		must(e)
		if stages != savedPlan.History.Revision {
			t.Fatal("old Controller database progressed during replacement recovery")
		}
		if !newWriter {
			t.Log("DELEGATED_CREATION_PRODUCT_RESTORE_PASS actual compact native ZIP backup and restore, staged deployment, selected replacement process and database, same writer/trust, non-default authority generation, revoked/rotated credential rejection, exact original receipt and continuation without duplicate effects")
		}
	}
	for _, n := range nodes {
		if n.adapter.count != wantEffects {
			t.Fatal("duplicate or missing native fixture effects", n.id, n.adapter.count)
		}
	}
	t.Log("OWNER_CREATION_PAIR_EXECUTABLE_PASS actual pair draft, list/detail, automatic resume and retained exact resources")
	t.Log("OWNER_CREATION_EXECUTABLE_PASS actual Controller process, CLI preview/one confirm/status, real mTLS/SQLite/PG, process restart with partially settled stage and automatic completion; synthetic native effects")
}
