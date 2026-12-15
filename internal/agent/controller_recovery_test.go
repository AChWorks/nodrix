package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgservicefile"
	"github.com/jackc/pgx/v5"
)

type tableSnapshot struct {
	Rows   int
	SHA256 string
}

// Compare complete management, telemetry, incident, identity, and receipt
// contents without printing any row/credential/seed values.
func databaseContent(t *testing.T, ctx context.Context, conn *pgx.Conn) map[string]tableSnapshot {
	t.Helper()
	if _, err := conn.Exec(ctx, "SET TIME ZONE 'UTC'"); err != nil {
		t.Fatal(diagnostic.Wrap("fixture.timezone", err))
	}
	rows, err := conn.Query(ctx, "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' ORDER BY tablename")
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.tables", err))
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	out := make(map[string]tableSnapshot)
	for _, name := range names {
		ident := pgx.Identifier{"public", name}.Sanitize()
		rows, err := conn.Query(ctx, "SELECT to_jsonb(t)::text FROM "+ident+" t ORDER BY to_jsonb(t)::text COLLATE \"C\"")
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.table_content", err))
		}
		h := sha256.New()
		n := 0
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				rows.Close()
				t.Fatal(diagnostic.Wrap("fixture.row", err))
			}
			io.WriteString(h, raw)
			h.Write([]byte{'\n'})
			n++
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
		out[name] = tableSnapshot{Rows: n, SHA256: hex.EncodeToString(h.Sum(nil))}
	}
	return out
}

func databaseSchemaEvidence(t *testing.T, ctx context.Context, conn *pgx.Conn) []string {
	t.Helper()
	// Compare native sequence positions, constraints and indexes, not
	// only rows. The controlled concurrent registration consumes no
	// job sequence value.
	const query = `SELECT 'seq:'||sequencename||':'||coalesce(last_value::text,'NULL') FROM pg_catalog.pg_sequences WHERE schemaname='public'
UNION ALL SELECT 'constraint:'||c.conname||':'||c.conrelid::regclass::text||':'||pg_get_constraintdef(c.oid)
 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_namespace n ON n.oid=c.connamespace WHERE n.nspname='public'
UNION ALL SELECT 'index:'||indexname||':'||indexdef FROM pg_catalog.pg_indexes WHERE schemaname='public' ORDER BY 1`
	rows, err := conn.Query(ctx, query)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.schema_evidence", err))
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		out = append(out, value)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func shellValue(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// Reuse fixture-only trust/config capture for full and compact native recovery.
func recoveryFixtureMaterial(t *testing.T, dir, epoch, sourceDSN string, serverCert tls.Certificate, caDER []byte) recovery.Material {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverCert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	config, err := json.Marshal(map[string]any{
		"epoch": epoch, "dsn": sourceDSN, "listen": "127.0.0.1:8443",
		"socket":        filepath.Join(dir, "controller.sock"),
		"tls":           map[string]string{"cert": filepath.Join(dir, "cert.pem"), "key": filepath.Join(dir, "key.pem"), "ca": filepath.Join(dir, "ca.pem")},
		"request_bytes": 1048576, "request_timeout": "5s", "local_owners": []uint32{uint32(os.Getuid())},
	})
	if err != nil {
		t.Fatal(err)
	}
	return recovery.Material{Config: config, Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCert.Certificate[0]}),
		PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), ClientCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
}

func testRecoveryBundle(t *testing.T, ctx context.Context, s *controller.Store, sourceDSN, restoreDSN string, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	sourceConfig, err := pgx.ParseConfig(sourceDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.source_config", err))
	}
	targetConfig, err := pgx.ParseConfig(restoreDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.restore_config", err))
	}
	// Test-only identity guard; product restore accepts independently
	// selected configurations, not fixture names or fixed PostgreSQL versions.
	if targetConfig.Database != "nodrix_stage_b_test_recovery_restore" ||
		!filepath.IsAbs(targetConfig.Host) || targetConfig.Password != "" ||
		(targetConfig.Host == sourceConfig.Host && targetConfig.Port == sourceConfig.Port && targetConfig.Database == sourceConfig.Database) {
		t.Fatal("restore fixture requires a distinct, explicitly provisioned private Unix-socket test database")
	}
	native := controller.NativeDumpProfile{}
	tlsDestination := false
	if dsn := os.Getenv("NODRIX_TEST_RECOVERY_RESTORE_TLS_DSN"); dsn != "" {
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil || cfg.Host != "127.0.0.1" || cfg.Port != targetConfig.Port || cfg.User != targetConfig.User ||
			cfg.Database != targetConfig.Database || cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify ||
			cfg.ChannelBinding != "require" || len(cfg.Fallbacks) != 0 ||
			(cfg.Host == sourceConfig.Host && cfg.Port == sourceConfig.Port) {
			t.Fatal("restore requires dedicated loopback TLS target with independently selected trust")
		}
		targetConfig, restoreDSN = cfg, dsn
		native.Service, native.ServiceFile = "fixture-target-native", os.Getenv("NODRIX_TEST_RECOVERY_PREVIEW_NATIVE_FILE")
		if native.ServiceFile == "" {
			t.Fatal("missing independent native target profile")
		}
		tlsDestination = true
	}
	source, err := pgx.Connect(ctx, sourceDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.source_connect", err))
	}
	defer source.Close(ctx)
	target, err := pgx.Connect(ctx, restoreDSN)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.restore_connect", err))
	}
	defer target.Close(ctx)
	var objects int
	if err := target.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&objects); err != nil || objects != 0 {
		t.Fatal("restore target must be empty", diagnostic.Wrap("fixture.empty_target", err))
	}
	// Exercise references to actual cluster globals in the self-contained
	// fixture. A direct integration invocation need not provision them.
	checkDependencies := os.Getenv("NODRIX_TEST_RECOVERY_DEPENDENCIES") == "1"
	if checkDependencies {
		if _, err := source.Exec(ctx, "GRANT SELECT ON public.controller_identity TO fixture_recovery_reader; ALTER TABLE public.controller_identity SET TABLESPACE fixture_recovery_space"); err != nil {
			t.Fatal(diagnostic.Wrap("fixture.recovery.dependencies", err))
		}
	}
	// Exercise populated catalog records through the ordinary APIs before
	// the existing native exported-snapshot/restore equality test.
	inventory, err := s.Inventory(ctx, "node-a")
	if err != nil {
		t.Fatal("catalog recovery inventory", err)
	}
	_, err = s.SaveNodeMetadata(ctx, controller.NodeMetadataChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: inventory.ControllerWriterGeneration}, Node: "node-a", Labels: map[string]string{"site": "recovery-fixture"}, Groups: []string{"edge", "relay"}}, "fixture-owner")
	if err != nil {
		t.Fatal("catalog recovery metadata", err)
	}
	page, err := s.ListResources(ctx, controller.BrowseQuery{Node: "node-a"})
	if err != nil {
		t.Fatal("catalog recovery resources", err)
	}
	var binding *controller.ServiceBindingSelection
	for _, r := range page.Items {
		if r.CentralDesired != nil {
			binding = &controller.ServiceBindingSelection{Selection: controller.InspectSelection{Node: r.Node, Resource: r.Resource, Source: "central", Fence: r.Fence, OperationID: r.CentralDesired.OperationID, Epoch: page.Epoch, WriterGeneration: page.WriterGeneration}, Endpoints: []string{"entry"}}
			break
		}
	}
	if binding == nil {
		t.Fatal("catalog recovery requires retained resource")
	}
	service := controller.ServiceChange{CatalogEdit: controller.CatalogEdit{WriterGeneration: page.WriterGeneration}, ID: "recovery-service", Name: "Original logical service", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.invalid", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBindingSelection{*binding}, PathRunIDs: []string{}}
	_, err = s.SaveService(ctx, service, "fixture-owner")
	if err != nil {
		t.Fatal("catalog recovery service", err)
	}
	service.ExpectedRevision = 1
	service.Name = "Renamed logical service"
	_, err = s.SaveService(ctx, service, "fixture-owner")
	if err != nil {
		t.Fatal("catalog recovery revision", err)
	}
	before := databaseContent(t, ctx, source)
	schema := databaseSchemaEvidence(t, ctx, source)
	for _, name := range []string{"controller_identity", "nodes", "node_metadata", "services", "service_revisions", "resource_authority", "jobs", "desired", "local_evidence", "returned_state", "telemetry_streams", "telemetry_observations", "incident_policy_revisions", "incident_domains", "incident_transitions"} {
		if before[name].Rows == 0 {
			t.Fatal("representative recovery fixture lacks populated table", name)
		}
	}
	dir := t.TempDir()
	material := recoveryFixtureMaterial(t, dir, "epoch-a", sourceDSN, serverCert, caDER)
	expectedVersion := recovery.ClusterFormatVersion
	if tlsDestination {
		// A source reference is an opaque declaration, not a source
		// of permission or a destination DSN. The independently
		// provisioned destination credential file is selected explicitly.
		material.References = []recovery.ExternalReference{
			{Scope: recovery.ReferenceDatabaseConnection, Locator: "offline-vault:private-fixture-db-reference"},
			{Scope: recovery.ReferenceCASigning, Locator: "offline-signer:private-fixture-signing-reference"},
		}
	}
	pgDump, err := exec.LookPath("pg_dump")
	if err != nil {
		t.Fatal(err)
	}
	pgRestore, err := exec.LookPath("pg_restore")
	if err != nil {
		t.Fatal(err)
	}
	native.Executable = pgRestore
	profile := controller.NativeDumpProfile{Service: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RECOVERY_NATIVE_SERVICE_FILE")}
	// Coordinate a genuine native dump: the wrapper runs only after
	// the source snapshot was exported, and execs the actual pg_dump
	// with exactly the production-generated arguments and inherited fd.
	ready, permit := filepath.Join(dir, "exported"), filepath.Join(dir, "proceed")
	wrapper := filepath.Join(dir, "pg-dump-gate")
	body := "#!/bin/sh\nset -eu\n[ -z \"${PGPASSWORD+x}\" ] || exit 97\nfor arg do case \"$arg\" in *password=*) exit 98;; esac; done\n: > " + shellValue(ready) + "\nwhile [ ! -e " + shellValue(permit) + " ]; do sleep .02; done\nexec " + shellValue(pgDump) + " \"$@\"\n"
	if err := os.WriteFile(wrapper, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	profile.Executable = wrapper
	archive := filepath.Join(dir, "controller-recovery.zip")
	catalog := filepath.Join(dir, "backup-catalog")
	if err := os.Mkdir(catalog, 0700); err != nil {
		t.Fatal(err)
	}
	type result struct {
		entry controller.BackupEntry
		err   error
	}
	out := make(chan result, 1)
	backupCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	start := time.Now()
	go func() {
		entry, err := s.CreateCatalogBackup(backupCtx, catalog, material, controller.BackupOptions{Native: profile})
		out <- result{entry, err}
	}()
	// If the test fails before opening the gate, cancel and join the
	// owned backup rather than leaving the exporter/native child.
	joined := false
	defer func() {
		if !joined {
			cancel()
			<-out
		}
	}()
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		select {
		case r := <-out:
			joined = true
			t.Fatal("backup ended before snapshot gate", r.err)
		case <-backupCtx.Done():
			t.Fatal("snapshot gate", backupCtx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	// The independent catalog reader can observe an in-flight backup
	// without blocking on PostgreSQL or treating it as a terminal failure.
	pending, err := controller.ListBackupCatalog(ctx, catalog)
	if err != nil || len(pending.Entries) != 1 || pending.Entries[0].State != controller.BackupOutcomeUnknown ||
		pending.Entries[0].ArtifactState != controller.BackupArtifactMissing || pending.LastCompletedID != "" {
		t.Fatal("catalog observation during native backup", err)
	}
	// Actual management commit after the exported snapshot. It must
	// succeed while the backup exporter is held, and must not appear
	// inside the restored point-in-time database.
	const lateNode = "recovery-after-snapshot"
	if err := s.Register(ctx, protocol.NodeRegistration{Node: lateNode, CertificateSHA256: protocol.Digest([]byte("recovery-late-certificate")), JoinSHA256: protocol.Digest([]byte("recovery-late-join")), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal("concurrent management commit failed", err)
	}
	if err := os.WriteFile(permit, nil, 0600); err != nil {
		t.Fatal(err)
	}
	r := <-out
	joined = true
	if r.err != nil {
		t.Fatal("native snapshot backup", r.err)
	}
	backupDuration := time.Since(start)
	listed, err := controller.ListBackupCatalog(ctx, catalog)
	if err != nil || len(listed.Entries) != 1 || listed.LastCompletedID != r.entry.ID ||
		!reflect.DeepEqual(listed.Entries[0], r.entry) || r.entry.State != controller.BackupCompleted ||
		r.entry.ArtifactState != controller.BackupArtifactPresent || r.entry.Completion == nil ||
		r.entry.Completion.Artifact == nil || pending.Entries[0].ID != r.entry.ID {
		t.Fatal("completed native backup not durably listed", err)
	}
	// Download actual bytes from the same receipt-verified descriptor
	// into a separate private file. Subsequent restore uses this export,
	// not the source catalog path.
	downloadStart := time.Now()
	f, downloaded, artifact, err := controller.OpenCatalogBackup(ctx, catalog, r.entry.ID)
	if err != nil || downloaded.ArtifactState != controller.BackupArtifactVerified ||
		!reflect.DeepEqual(artifact, *r.entry.Completion.Artifact) {
		t.Fatal("verified native backup download", err)
	}
	dst, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(dst, hash), f)
	if err := errors.Join(copyErr, f.Close(), dst.Sync(), dst.Close()); err != nil ||
		uint64(n) != artifact.Bytes || hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
		t.Fatal("downloaded archive bytes differ", err)
	}
	t.Logf("RECOVERY_CATALOG_DOWNLOAD_PASS bytes=%d download_ms=%d original_preserved=true", n, time.Since(downloadStart).Milliseconds())
	// Transfer the real native archive to a disposable loopback Bot API
	// fixture. The receiving side independently saves and hashes the
	// multipart document; subsequent native restore consumes only that
	// received ZIP, never a second read of the original catalog path.
	received := filepath.Join(dir, "telegram-received.zip")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/bot1:fixture-token/getFile":
			if request.Method != "POST" || request.FormValue("file_id") != "fixture-document" {
				t.Error("wrong received file selection")
				w.WriteHeader(400)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{
				"file_id": "fixture-document", "file_unique_id": "fixture-unique",
				"file_size": artifact.Bytes, "file_path": "documents/fixture.zip",
			}})
			return
		case "/file/bot1:fixture-token/documents/fixture.zip":
			if request.Method != "GET" {
				w.WriteHeader(400)
				return
			}
			f, err := os.Open(received)
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			defer f.Close()
			if _, err := io.Copy(w, f); err != nil {
				t.Error(err)
			}
			return
		}
		if request.URL.Path != "/bot1:fixture-token/sendDocument" || request.Method != "POST" {
			t.Error("incorrect selected fixture endpoint")
			w.WriteHeader(400)
			return
		}
		reader, err := request.MultipartReader()
		if err != nil {
			t.Error("multipart fixture", err)
			w.WriteHeader(400)
			return
		}
		var chat string
		var documents int
		for {
			part, err := reader.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Error("multipart fixture part", err)
				w.WriteHeader(400)
				return
			}
			switch part.FormName() {
			case "chat_id":
				value, err := io.ReadAll(part)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				chat = string(value)
			case "document":
				documents++
				if part.FileName() != "nodrix-"+r.entry.ID+".zip" {
					t.Error("wrong backup filename")
					w.WriteHeader(400)
					return
				}
				output, err := os.OpenFile(received, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err != nil {
					t.Error(err)
					w.WriteHeader(400)
					return
				}
				digest := sha256.New()
				size, copyErr := io.Copy(io.MultiWriter(output, digest), part)
				if err := errors.Join(copyErr, output.Sync(), output.Close()); err != nil ||
					uint64(size) != artifact.Bytes || hex.EncodeToString(digest.Sum(nil)) != artifact.SHA256 {
					t.Error("received document differs", err)
					w.WriteHeader(400)
					return
				}
			}
			if err := part.Close(); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
		}
		if documents != 1 || chat != "-100123" {
			t.Error("wrong selected fixture destination")
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": map[string]any{
			"message_id": 17, "chat": map[string]any{"id": int64(-100123)},
			"document": map[string]any{"file_id": "fixture-document", "file_unique_id": "fixture-unique", "file_size": artifact.Bytes},
		}})
	}))
	defer server.Close()
	deliveryStart := time.Now()
	delivered, err := controller.DeliverCatalogBackup(ctx, catalog, r.entry.ID, controller.TelegramBackupDestination{
		BaseURL: server.URL, BotToken: "1:fixture-token", ChatID: "-100123",
	}, server.Client())
	if err != nil || delivered.State != controller.DeliveryDelivered || delivered.Intent == nil || delivered.Intent.Artifact != artifact ||
		delivered.Completion == nil || delivered.Completion.Receipt == nil || delivered.Completion.Receipt.MessageID != 17 {
		t.Fatal("native catalog Telegram fixture delivery", err)
	}
	deliveries, err := controller.ListBackupDeliveries(ctx, catalog, r.entry.ID)
	if err != nil || len(deliveries.Attempts) != 1 || deliveries.LastDeliveredID != delivered.ID || !reflect.DeepEqual(deliveries.Attempts[0], delivered) {
		t.Fatal("delivery receipt not durable", err)
	}
	t.Logf("RECOVERY_CATALOG_TELEGRAM_FIXTURE_PASS bytes=%d delivery_ms=%d ordinary_zip=true", artifact.Bytes, time.Since(deliveryStart).Milliseconds())
	// Exercise the actual getFile/download consumer using only the
	// independent fixture receipt and provider-held ZIP.
	selected, err := controller.TelegramFileFromDelivery(deliveries.Attempts[0])
	if err != nil {
		t.Fatal(err)
	}
	retrieved := filepath.Join(dir, "telegram-retrieved.zip")
	retrievalStart := time.Now()
	retrievalObservation, err := controller.RetrieveTelegramBackup(ctx, controller.TelegramBackupSource{
		BaseURL: server.URL, BotToken: "1:fixture-token",
	}, selected, retrieved, server.Client())
	if err != nil || !retrievalObservation.MatchedExpected || retrievalObservation.Artifact == nil || *retrievalObservation.Artifact != artifact {
		t.Fatal("native Telegram fixture readback", err)
	}
	server.Close()
	t.Logf("RECOVERY_CATALOG_TELEGRAM_RETRIEVAL_PASS bytes=%d retrieval_ms=%d receipt_bound=true", artifact.Bytes, time.Since(retrievalStart).Milliseconds())
	archive = retrieved
	verified, err := recovery.Inspect(ctx, archive)
	if err != nil || verified.Version != artifact.FormatVersion || verified.DatabaseScope != artifact.DatabaseScope ||
		!verified.Snapshot.StartedAt.Equal(artifact.SnapshotAt) || verified.Snapshot.SchemaVersion != artifact.SchemaVersion {
		t.Fatal("bundle verification", err)
	}
	if verified.Snapshot.Epoch != "epoch-a" || verified.Snapshot.Database != sourceConfig.Database || verified.Snapshot.SchemaVersion != controller.ControllerSchemaCurrent {
		t.Fatal("wrong database snapshot identity")
	}
	// Catalog observation belongs to the same exporting snapshot and is
	// deliberately scoped to this database, not all cluster globals.
	deps := verified.Snapshot.Dependencies
	if verified.Version != expectedVersion || deps == nil || deps.Catalog == nil ||
		deps.CatalogUnavailable != nil || deps.Cluster == nil || deps.Cluster.State != "observed" || deps.Connection.Login != sourceConfig.User ||
		deps.Catalog.Owner != sourceConfig.User || deps.Catalog.Encoding == "" {
		t.Fatal("native recovery lacks observed catalog or source identity")
	}
	cat := deps.Catalog
	if !slices.ContainsFunc(cat.Extensions, func(e recovery.ExtensionReference) bool { return e.Name == "plpgsql" && e.Version != "" }) {
		t.Fatal("installed extension reference absent")
	}
	if checkDependencies {
		if !slices.Contains(cat.ReferencedRoles, "fixture_recovery_reader") ||
			!slices.Contains(cat.Tablespaces, "fixture_recovery_space") ||
			slices.Contains(cat.ReferencedRoles, "fixture_unrelated") ||
			slices.Contains(cat.Tablespaces, "fixture_unrelated_space") {
			t.Fatal("missing database-scoped dependency or unrelated cluster global included")
		}
		if !slices.ContainsFunc(deps.Cluster.Memberships, func(g recovery.ClusterMembership) bool {
			return g.Member == "fixture_app" && g.Role == "fixture_recovery_storage"
		}) || !slices.ContainsFunc(deps.Cluster.Memberships, func(g recovery.ClusterMembership) bool {
			return g.Member == "fixture_recovery_storage" && g.Role == "fixture_recovery_storage_parent"
		}) || slices.ContainsFunc(deps.Cluster.Roles, func(r recovery.ClusterRole) bool {
			return r.Name == "fixture_recovery_unrelated_member" || r.Name == "fixture_unrelated"
		}) {
			t.Fatal("source grant ancestry or scope missing")
		}
	}
	manifestBytes, err := json.Marshal(verified)
	encodedPassword, _ := json.Marshal(sourceConfig.Password)
	if err != nil || (sourceConfig.Password != "" && bytes.Contains(manifestBytes, encodedPassword[1:len(encodedPassword)-1])) {
		t.Fatal("manifest encoding or source credential disclosure")
	}
	if tlsDestination {
		// Use a real independently selected credential file, then remove
		// that disposable input. All following preview/restore operations
		// use a connection config parsed from the verified recovered bytes.
		sourceFile := filepath.Join(dir, "offline-destination-credential")
		if err := os.WriteFile(sourceFile, []byte(restoreDSN), 0600); err != nil {
			t.Fatal(err)
		}
		recovered := filepath.Join(dir, "external-material")
		receipt, err := recovery.StageExternalMaterial(ctx, archive, recovered, verified, []recovery.LocalReferenceSelection{{Index: 0, Path: sourceFile}})
		if err != nil || !receipt.ReferencesDeclared || len(receipt.Entries) != 2 ||
			receipt.Entries[0].State != recovery.ReferenceRecovered || receipt.Entries[1].State != recovery.ReferenceNotSelected {
			t.Fatal("actual external credential recovery failed", err)
		}
		raw, err := os.ReadFile(filepath.Join(recovered, recovery.ExternalMaterialReceiptMember))
		if err != nil || bytes.Contains(raw, []byte(sourceFile)) || bytes.Contains(raw, []byte("private-fixture-db-reference")) ||
			(targetConfig.Password != "" && bytes.Contains(raw, []byte(targetConfig.Password))) {
			t.Fatal("external credential or locator leaked into receipt")
		}
		if err := os.Remove(sourceFile); err != nil {
			t.Fatal(err)
		}
		f, err := recovery.OpenRecoveredExternalMaterial(ctx, recovered, verified, 0)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := io.ReadAll(f)
		closeErr := f.Close()
		if err != nil || closeErr != nil || string(credential) != restoreDSN {
			t.Fatal("verified recovered credential differs")
		}
		recoveredConfig, err := pgx.ParseConfig(string(credential))
		if err != nil || recoveredConfig.Database != targetConfig.Database || recoveredConfig.Host != targetConfig.Host ||
			recoveredConfig.Port != targetConfig.Port || recoveredConfig.User != targetConfig.User ||
			recoveredConfig.Password != targetConfig.Password || recoveredConfig.TLSConfig == nil ||
			recoveredConfig.TLSConfig.InsecureSkipVerify || recoveredConfig.ChannelBinding != "require" ||
			len(recoveredConfig.Fallbacks) != 0 {
			t.Fatal("recovered independently selected credential or policy mismatch")
		}
		targetConfig = recoveredConfig
		t.Log("RECOVERY_EXTERNAL_MATERIAL_CREDENTIAL_REOPEN_PASS")
	}
	preview, err := controller.PreviewRecoveryTarget(ctx, archive, targetConfig)
	if err != nil || preview.Target == nil || !reflect.DeepEqual(preview.Source, verified) ||
		preview.SourceCatalogState != "observed" || preview.Target.Database != targetConfig.Database ||
		preview.Target.Connection.Login != targetConfig.User ||
		(checkDependencies && preview.Target.Connection.Endpoint == deps.Connection.Endpoint) ||
		preview.Target.ControllerIdentityRelation || preview.Target.NonSystemRelations != 0 ||
		preview.Target.PostgreSQLVersion != verified.Snapshot.PostgreSQLVersion {
		t.Fatal("empty separate-cluster preview mismatch", err)
	}
	if checkDependencies && !slices.ContainsFunc(preview.ClusterComparison.Entries, func(e recovery.ClusterComparisonEntry) bool {
		return e.Kind == "role" && e.Name == "fixture_recovery_reader" && e.State == "different"
	}) {
		t.Fatal("actual destination role attribute difference not observed")
	}
	if len(preview.Target.Roles) != len(cat.ReferencedRoles) || len(preview.Target.Tablespaces) != len(cat.Tablespaces) ||
		len(preview.Target.Extensions) != len(cat.Extensions) {
		t.Fatal("preview did not cover exact source references")
	}
	for _, r := range preview.Target.Roles {
		if !r.Present || r.CanLogin == nil {
			t.Fatal("provisioned role reported absent")
		}
	}
	for _, space := range preview.Target.Tablespaces {
		if !space.Present {
			t.Fatal("provisioned tablespace reported absent")
		}
	}
	if !slices.ContainsFunc(preview.Target.Extensions, func(e controller.RestoreExtension) bool {
		return e.Name == "plpgsql" && e.ExactVersionAvailable && e.InstalledVersion != nil &&
			*e.InstalledVersion == e.SourceVersion && e.DefaultVersion != nil
	}) {
		t.Fatal("target extension observation missing")
	}
	if !slices.ContainsFunc(preview.Properties, func(p controller.RestoreProperty) bool {
		return p.Name == "encoding" && p.State == "equal"
	}) {
		t.Fatal("database property comparison missing")
	}
	if err := target.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'").Scan(&objects); err != nil || objects != 0 {
		t.Fatal("preview changed destination")
	}
	t.Log("RESTORE_PREFLIGHT_MATCHING_PASS target_empty_relations=true references_observed=true")
	// Use the product native execution path, not a fixture-specific
	// pg_restore invocation. Reuse the preview as the accepted plan.
	restoreInput := controller.RestoreDatabaseInput{Expected: preview, Target: targetConfig, ScratchParent: dir, Native: native}
	badPlan := restoreInput
	changed := *preview.Target
	changed.DatabaseOID++
	badPlan.Expected.Target = &changed
	rejected, err := controller.RestoreRecoveryDatabase(ctx, archive, badPlan)
	if err == nil || rejected.State != controller.RestoreNotStarted ||
		diagnostic.Describe(err).Stage != "recovery.restore.target_changed" {
		t.Fatal("changed target plan reached native restore", err)
	}
	if tlsDestination {
		// Actual bad native authentication/trust through pg_restore,
		// not a weaker or automatically retried native connection.
		for _, service := range []string{"fixture-target-bad-auth", "fixture-target-bad-ca"} {
			bad := restoreInput
			bad.Native.Service = service
			outcome, err := controller.RestoreRecoveryDatabase(ctx, archive, bad)
			if err == nil || outcome.State != controller.RestoreOutcomeUnknown ||
				outcome.NativeExitCode == nil || *outcome.NativeExitCode == 0 {
				t.Fatal("native restore authentication/trust failure misreported", err)
			}
			untouched, err := controller.PreviewRecoveryTarget(ctx, archive, targetConfig)
			if err != nil || untouched.Target == nil || untouched.Target.NonSystemRelations != 0 || untouched.Target.ControllerIdentityRelation {
				t.Fatal("failed native connection modified selected target", err)
			}
			t.Log("RECOVERY_RESTORE_NATIVE_CONNECTION_FAILURE_PASS", service)
		}
	}
	restoreStart := time.Now()
	record := filepath.Join(dir, "successful-operation")
	outcome, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, restoreInput, record)
	if err != nil || outcome.State != controller.RestoreIdentityVerified || outcome.NativeExitCode == nil ||
		*outcome.NativeExitCode != 0 || outcome.RestoredEpoch != verified.Snapshot.Epoch ||
		outcome.RestoredSchemaVersion != verified.Snapshot.SchemaVersion ||
		outcome.After == nil || outcome.After.DatabaseOID != preview.Target.DatabaseOID ||
		!reflect.DeepEqual(outcome.Source, verified) {
		t.Fatal("product native restore failed", err)
	}
	restoreDuration := time.Since(restoreStart)
	if tlsDestination && (outcome.After.Connection.Network != "tcp" ||
		outcome.After.Connection.SourceSSLPolicy != "verify-full" ||
		outcome.After.Connection.ChannelBinding != "require") {
		t.Fatal("selected TLS destination evidence mismatch")
	}
	recorded, observation, err := controller.ReconcileRestoreOperation(ctx, record, targetConfig)
	if err != nil || recorded.State != controller.RestoreIdentityVerified || recorded.Intent == nil ||
		recorded.Completion == nil || observation.State != controller.RestoreIdentityMatches ||
		!reflect.DeepEqual(recorded.Intent.Source, verified) || recorded.Intent.Target.DatabaseOID != preview.Target.DatabaseOID {
		t.Fatal("durable successful restore record or independent observation mismatch", err)
	}
	t.Logf("RECOVERY_NATIVE_EXECUTION_PASS target_tls=%t identity_verified=true", tlsDestination)
	if tlsDestination {
		t.Log("RECOVERY_EXTERNAL_MATERIAL_NATIVE_RESTORE_PASS")
	}
	t.Log("RECOVERY_OPERATION_REOPEN_SUCCESS_PASS")
	t.Log("RECOVERY_NATIVE_STAGING_PASS")
	after := databaseContent(t, ctx, target)
	for name, want := range before {
		if got, ok := after[name]; !ok || got != want {
			t.Fatal("restored table differs from exported snapshot", name)
		}
	}
	if len(before) != len(after) || !reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, target)) {
		t.Fatal("restored native schema/sequence state differs")
	}
	t.Log("CATALOG_NATIVE_RECOVERY_PASS populated metadata, stable service identity and immutable revisions match exported snapshot")
	if checkDependencies {
		var allowed bool
		var space string
		err := target.QueryRow(ctx, `SELECT has_table_privilege('fixture_recovery_reader','public.controller_identity','SELECT'),
		 (SELECT t.spcname FROM pg_catalog.pg_tablespace t JOIN pg_catalog.pg_class c ON c.reltablespace=t.oid WHERE c.oid='public.controller_identity'::regclass)`).Scan(&allowed, &space)
		if err != nil || !allowed || space != "fixture_recovery_space" {
			t.Fatal("restored role grant or tablespace differs", diagnostic.Wrap("fixture.recovery.restored_dependencies", err))
		}
		t.Log("RECOVERY_SCOPED_DEPENDENCIES_PASS role_acl_and_tablespace_restored=true unrelated_globals_excluded=true")
	}
	occupied, err := controller.PreviewRecoveryTarget(ctx, archive, targetConfig)
	if err != nil || occupied.Target == nil || !occupied.Target.ControllerIdentityRelation ||
		occupied.Target.NonSystemRelations <= 0 || !reflect.DeepEqual(after, databaseContent(t, ctx, target)) ||
		!reflect.DeepEqual(schema, databaseSchemaEvidence(t, ctx, target)) {
		t.Fatal("occupied destination observation or unchanged target regression", err)
	}
	occupiedInput := restoreInput
	occupiedInput.Expected = occupied
	refused, err := controller.RestoreRecoveryDatabase(ctx, archive, occupiedInput)
	if err == nil || refused.State != controller.RestoreNotStarted ||
		diagnostic.Describe(err).Stage != "recovery.restore.occupied_target" ||
		!reflect.DeepEqual(after, databaseContent(t, ctx, target)) {
		t.Fatal("occupied independent destination was not preserved", err)
	}
	t.Log("RESTORE_PREFLIGHT_OCCUPIED_PASS controller_identity_relation=true data_and_schema_unchanged=true")
	testNativeRestoreFailureBoundaries(t, ctx, archive, dir, restoreInput, before, schema)
	var sourceLate, targetLate bool
	if err := source.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", lateNode).Scan(&sourceLate); err != nil {
		t.Fatal(err)
	}
	if err := target.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1)", lateNode).Scan(&targetLate); err != nil {
		t.Fatal(err)
	}
	if !sourceLate || targetLate {
		t.Fatal("concurrent post-snapshot registration not isolated")
	}
	st, err := os.Stat(archive)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, table := range after {
		total += table.Rows
	}
	t.Log("RECOVERY_CATALOG_DELIVERED_NATIVE_RESTORE_PASS exact_database=true")
	t.Logf("RECOVERY_BUNDLE_RESTORE_PASS tables=%d rows=%d schema_and_sequences=exact post_snapshot_registration=excluded source_management=continued archive_bytes=%d backup_ms=%d restore_ms=%d pg_version_num=%d",
		len(after), total, st.Size(), backupDuration.Milliseconds(), restoreDuration.Milliseconds(), verified.Snapshot.PostgreSQLVersion)
	// Native failure is separately exercised through the real Store:
	// the snapshot must unwind and no completed artifact may appear.
	failedNative := func(name string, p controller.NativeDumpProfile) error {
		t.Helper()
		failed := filepath.Join(dir, name+".zip")
		_, failure := s.CreateRecoveryBundle(ctx, failed, material, controller.BackupOptions{Native: p})
		if failure == nil {
			t.Fatal("failed native backup reported success", name)
		}
		if _, err := os.Stat(failed); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed native dump published artifact", name)
		}
		return failure
	}
	missing := profile
	missing.Executable = filepath.Join(dir, "missing-pg-dump")
	// A real native-client failure is recorded separately without
	// replacing the previous successful catalog artifact.
	failed, err := s.CreateCatalogBackup(ctx, catalog, material, controller.BackupOptions{Native: missing})
	if err == nil || failed.State != controller.BackupFailed || failed.ArtifactState != controller.BackupArtifactMissing ||
		failed.Completion == nil || failed.Completion.Failure == nil {
		t.Fatal("failed native backup was not recorded", err)
	}
	listed, err = controller.ListBackupCatalog(ctx, catalog)
	if err != nil || len(listed.Entries) != 2 || listed.LastCompletedID != r.entry.ID ||
		!slices.ContainsFunc(listed.Entries, func(e controller.BackupEntry) bool {
			return e.ID == r.entry.ID && e.State == controller.BackupCompleted && e.ArtifactState == controller.BackupArtifactPresent
		}) {
		t.Fatal("failed native backup changed prior successful artifact", err)
	}
	t.Log("RECOVERY_CATALOG_NATIVE_FAILURE_PASS previous_backup_preserved=true")
	junk := profile
	junk.Executable = filepath.Join(dir, "wrong-format-tool")
	if err := os.WriteFile(junk.Executable, []byte("#!/bin/sh\nprintf 'not a native dump'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	failedNative("wrong-native-format", junk)
	// The actual pg_dump process must fail when its explicit native
	// authentication is incompatible, without publishing a backup.
	badProfile := controller.NativeDumpProfile{Executable: pgDump, Service: "bad-native", ServiceFile: filepath.Join(dir, "bad-service.conf")}
	badSettings := "[bad-native]\npassword=fixture-intentionally-wrong\n"
	_, tlsSource := source.PgConn().Conn().(*tls.Conn)
	if tlsSource && profile.ServiceFile != "" {
		services, err := pgservicefile.ReadServicefile(profile.ServiceFile)
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.native_profile", err))
		}
		service, err := services.GetService(profile.Service)
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.native_profile", err))
		}
		if ca := service.Settings["sslrootcert"]; ca != "" {
			badSettings += "sslrootcert=" + ca + "\n"
		}
	}
	if sourceConfig.Password != "" {
		if err := os.WriteFile(badProfile.ServiceFile, []byte(badSettings), 0600); err != nil {
			t.Fatal(err)
		}
		failedNative("bad-native-auth", badProfile)
	}
	if tlsSource {
		// Use the correct source password but wrong CA. Failure must be
		// attributable to source TLS trust, not an invalid password.
		wrongCA := filepath.Join(dir, "wrong-pg-ca.pem")
		if err := os.WriteFile(wrongCA, material.ClientCA, 0600); err != nil {
			t.Fatal(err)
		}
		wrongTrust := controller.NativeDumpProfile{Executable: pgDump, Service: "bad-trust", ServiceFile: filepath.Join(dir, "bad-trust.conf")}
		if err := os.WriteFile(wrongTrust.ServiceFile, []byte("[bad-trust]\nsslmode=prefer\nsslrootcert="+wrongCA+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		failedNative("bad-native-trust", wrongTrust)

		// An incompatible explicit GSS transport requirement must fail
		// before launching the native client, with no published artifact.
		invoked := filepath.Join(dir, "gss-conflict-native-invoked")
		notCalled := filepath.Join(dir, "gss-conflict-native")
		if err := os.WriteFile(notCalled, []byte("#!/bin/sh\n: > "+shellValue(invoked)+"\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
		for _, via := range []string{"environment", "service"} {
			t.Run("gss_conflict_"+via, func(t *testing.T) {
				p := controller.NativeDumpProfile{Executable: notCalled}
				if via == "environment" {
					t.Setenv("PGGSSENCMODE", "require")
				} else {
					t.Setenv("PGGSSENCMODE", "disable")
					p.Service = "gss-conflict"
					p.ServiceFile = filepath.Join(dir, "gss-conflict.conf")
					if err := os.WriteFile(p.ServiceFile, []byte("[gss-conflict]\ngssencmode=require\n"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				err := failedNative("gss-conflict-"+via, p)
				d := diagnostic.Describe(err)
				if d.Class != "configuration" || !strings.HasSuffix(d.Stage, "recovery.native_gssencmode") {
					t.Fatal("wrong conflict diagnostic", err)
				}
				if _, err := os.Stat(invoked); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("incompatible transport launched native client")
				}
			})
		}
		t.Log("NATIVE_GSS_CONFLICT_NO_PUBLICATION_PASS")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".partial") {
			t.Fatal("native failure left partial artifact")
		}
	}
	if err := source.Ping(ctx); err != nil {
		t.Fatal("source unavailable after native failure", err)
	}
}

// Additional fixture databases are explicitly provisioned by the
// self-contained private cluster harness. They are not product policy.
func testNativeRestoreFailureBoundaries(t *testing.T, ctx context.Context, archive, dir string, base controller.RestoreDatabaseInput, before map[string]tableSnapshot, schema []string) {
	t.Helper()
	for _, suffix := range []string{"rollback", "uncertain"} {
		dsn := os.Getenv("NODRIX_TEST_RECOVERY_RESTORE_" + strings.ToUpper(suffix) + "_DSN")
		if dsn == "" {
			continue
		}
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_restore_"+suffix ||
			cfg.Host != base.Target.Host || cfg.Port != base.Target.Port || cfg.User != base.Target.User ||
			len(cfg.Fallbacks) != 0 || (cfg.TLSConfig == nil) != (base.Target.TLSConfig == nil) ||
			(cfg.TLSConfig != nil && (cfg.TLSConfig.InsecureSkipVerify || cfg.ChannelBinding != "require")) {
			t.Fatal("requires dedicated independent restore failure database")
		}
		plan, err := controller.PreviewRecoveryTarget(ctx, archive, cfg)
		if err != nil || plan.Target == nil || plan.Target.NonSystemRelations != 0 || plan.Target.ControllerIdentityRelation {
			t.Fatal("restore failure fixture not empty of relations", err)
		}
		input := base
		input.Target, input.Expected = cfg, plan
		if suffix == "rollback" {
			// Obstruct atomic intent publication after the dedicated
			// destination connection begins. The executor must not
			// launch the native tool without the durable intent.
			blockedPath := filepath.Join(dir, "obstructed-operation")
			blocked := input
			blocked.Target = cfg.Copy()
			dial := blocked.Target.DialFunc
			blocked.Target.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
				if err := os.Mkdir(filepath.Join(blockedPath, "intent.json"), 0700); err != nil {
					return nil, err
				}
				return dial(ctx, network, address)
			}
			marker := filepath.Join(dir, "obstructed-native-started")
			blocked.Native.Executable = filepath.Join(dir, "obstructed-native")
			if err := os.WriteFile(blocked.Native.Executable, []byte("#!/bin/sh\n: > "+shellValue(marker)+"\nexit 9\n"), 0700); err != nil {
				t.Fatal(err)
			}
			result, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, blocked, blockedPath)
			if err == nil || result.State != controller.RestoreNotStarted ||
				diagnostic.Describe(err).Stage != "recovery.operation.publish_event" {
				t.Fatal("failed durable intent publication reached native execution", err)
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("native executable launched without durable intent")
			}
			if _, err := controller.ReadRestoreOperation(blockedPath); err == nil {
				t.Fatal("foreign event shape accepted")
			}
			t.Log("RECOVERY_OPERATION_WRITE_AHEAD_FAILURE_PASS")
		}
		if suffix == "uncertain" {
			// A process claiming success without producing the restored
			// identity must not be reported as a verified restore.
			fake := filepath.Join(dir, "native-false-success")
			if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			check := input
			check.Native.Executable = fake
			unverifiedRecord := filepath.Join(dir, "unverified-operation")
			unverified, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, check, unverifiedRecord)
			if err == nil || unverified.State != controller.RestoreUnverified ||
				unverified.NativeExitCode == nil || *unverified.NativeExitCode != 0 ||
				unverified.After == nil || unverified.After.ControllerIdentityRelation ||
				diagnostic.Describe(err).Stage != "recovery.restore.verify_target" {
				t.Fatal("native process exit zero was mistaken for verified restore", err)
			}
			prior, observation, err := controller.ReconcileRestoreOperation(ctx, unverifiedRecord, cfg)
			if err != nil || prior.State != controller.RestoreUnverified || observation.State != controller.RestoreIdentityAbsent {
				t.Fatal("unverified operation was promoted", err)
			}
			t.Log("RECOVERY_RESTORE_UNVERIFIED_SUCCESS_PASS")
			// A real successful pg_restore whose wrapper loses the
			// successful completion acknowledgement. This models the
			// uncertain commit boundary, not an actual power loss.
			wrapper := filepath.Join(dir, "native-lost-ack")
			body := "#!/bin/sh\n" + shellValue(base.Native.Executable) + " \"$@\" || exit $?\nexit 23\n"
			if err := os.WriteFile(wrapper, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			input.Native.Executable = wrapper
		}
		record := filepath.Join(dir, suffix+"-operation")
		outcome, err := controller.RestoreRecoveryDatabaseRecorded(ctx, archive, input, record)
		if err == nil || outcome.State != controller.RestoreOutcomeUnknown ||
			outcome.NativeExitCode == nil || *outcome.NativeExitCode == 0 || outcome.After != nil {
			t.Fatal("failed execution reported rollback or success", err)
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal("protected native causal error not retained")
		}
		// Read a fresh observation without modifying the immutable
		// uncertain completion or using any archived credentials.
		recorded, obs, reconcileErr := controller.ReconcileRestoreOperation(ctx, record, cfg)
		expected := controller.RestoreIdentityAbsent
		if suffix == "uncertain" {
			expected = controller.RestoreIdentityMatches
		}
		if reconcileErr != nil || recorded.State != controller.RestoreOutcomeUnknown ||
			recorded.Completion == nil || recorded.Completion.NativeExitCode == nil ||
			*recorded.Completion.NativeExitCode != *outcome.NativeExitCode || obs.State != expected {
			t.Fatal("recorded uncertain result or reconciliation mismatch", reconcileErr)
		}
		encoded, err := json.Marshal(recorded)
		if err != nil || bytes.Contains(encoded, []byte("fixture-native-rollback-sentinel")) ||
			(cfg.Password != "" && bytes.Contains(encoded, []byte(cfg.Password))) {
			t.Fatal("private diagnostic or credential in record")
		}
		other, wrongObs, err := controller.ReconcileRestoreOperation(ctx, record, base.Target)
		if err != nil || other.State != controller.RestoreOutcomeUnknown || wrongObs.State != controller.RestoreTargetDifferent || wrongObs.Epoch != "" {
			t.Fatal("wrong database was accepted or its identity read", err)
		}
		again, err := controller.ReadRestoreOperation(record)
		if err != nil || !reflect.DeepEqual(recorded, again) {
			t.Fatal("reconciliation rewrote uncertain record", err)
		}
		t.Log("RECOVERY_OPERATION_UNCERTAIN_RECONCILIATION_PASS", suffix)
		conn, err := pgx.ConnectConfig(ctx, cfg)
		if err != nil {
			t.Fatal(diagnostic.Wrap("fixture.restore.failure_recheck", err))
		}
		if suffix == "rollback" {
			var count int
			var trigger bool
			err = conn.QueryRow(ctx, `SELECT (SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'), EXISTS(SELECT 1 FROM pg_catalog.pg_event_trigger WHERE evtname='fixture_restore_abort')`).Scan(&count, &trigger)
			if err != nil || count != 0 || !trigger || !bytes.Contains(exit.Stderr, []byte("fixture-native-rollback-sentinel")) {
				conn.Close(ctx)
				t.Fatal("actual native DDL failure did not roll back or preserve existing fixture object", diagnostic.Wrap("fixture.restore.rollback", err))
			}
			t.Log("RECOVERY_RESTORE_TRANSACTION_ROLLBACK_PASS")
		} else {
			if *outcome.NativeExitCode != 23 || !reflect.DeepEqual(databaseContent(t, ctx, conn), before) ||
				!reflect.DeepEqual(databaseSchemaEvidence(t, ctx, conn), schema) {
				conn.Close(ctx)
				t.Fatal("lost acknowledgement fixture did not actually commit")
			}
			t.Log("RECOVERY_RESTORE_LOST_ACK_RECONCILED_PASS")
		}
		conn.Close(ctx)
	}
	testInterruptedRecordedRestore(t, ctx, archive, dir, base, before, schema)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "nodrix-native-restore-") {
			t.Fatal("restore retained task-owned private scratch")
		}
	}
}

// The self-contained private fixture runs a separate Go test process
// only for the crash boundary. Its actual native restore finishes, then
// the wrapper kills that exact disposable parent before result publication.
// This proves process loss after real commit, not a host power loss.
func testInterruptedRecordedRestore(t *testing.T, ctx context.Context, archive, dir string, base controller.RestoreDatabaseInput, before map[string]tableSnapshot, schema []string) {
	t.Helper()
	dsn := os.Getenv("NODRIX_TEST_RECOVERY_RESTORE_INTERRUPTED_DSN")
	if dsn == "" {
		return
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_restore_interrupted" ||
		cfg.Host != base.Target.Host || cfg.Port != base.Target.Port || cfg.User != base.Target.User ||
		len(cfg.Fallbacks) != 0 || (cfg.TLSConfig == nil) != (base.Target.TLSConfig == nil) ||
		(cfg.TLSConfig != nil && (cfg.TLSConfig.InsecureSkipVerify || cfg.ChannelBinding != "require")) {
		t.Fatal("requires dedicated independent interruption fixture")
	}
	crashDir, err := os.MkdirTemp(dir, "interrupted-worker-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(crashDir)
	// Child writes only inside its private directory and authenticates
	// through the independently selected fixture config. No DSN in argv.
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInterruptedRecordedRestoreChild$")
	child.Env = append(os.Environ(),
		"NODRIX_TEST_RESTORE_CHILD_DIR="+crashDir,
		"NODRIX_TEST_RESTORE_CHILD_ARCHIVE="+archive,
		"NODRIX_TEST_RESTORE_CHILD_DSN="+dsn,
		"NODRIX_TEST_RESTORE_CHILD_NATIVE="+base.Native.Executable,
		"NODRIX_TEST_RESTORE_CHILD_SERVICE="+base.Native.Service,
		"NODRIX_TEST_RESTORE_CHILD_SERVICE_FILE="+base.Native.ServiceFile)
	// The fixture does not expose arbitrary child output or credentials.
	err = child.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatal("disposable child did not terminate by signal")
	}
	status, ok := exit.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatal("unexpected child termination")
	}
	record := filepath.Join(crashDir, "operation")
	prior, obs, err := controller.ReconcileRestoreOperation(ctx, record, cfg)
	if err != nil || prior.State != controller.RestoreOutcomeUnknown || prior.Intent == nil || prior.Completion != nil ||
		obs.State != controller.RestoreIdentityMatches {
		t.Fatal("interrupted execution lost intent or fabricated completion", err)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(diagnostic.Wrap("fixture.interrupted.recheck", err))
	}
	defer conn.Close(ctx)
	if !reflect.DeepEqual(databaseContent(t, ctx, conn), before) || !reflect.DeepEqual(databaseSchemaEvidence(t, ctx, conn), schema) {
		t.Fatal("interrupted native operation did not actually commit exact data")
	}
	entries, err := os.ReadDir(crashDir)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(e os.DirEntry) bool { return strings.HasPrefix(e.Name(), "nodrix-native-restore-") && e.IsDir() }) {
		t.Fatal("expected crash-retained scratch not found")
	}
	t.Log("RECOVERY_OPERATION_PROCESS_LOSS_AFTER_COMMIT_PASS")
}

func TestInterruptedRecordedRestoreChild(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_RESTORE_CHILD_DIR")
	if dir == "" {
		t.Skip("disposable interruption subprocess only")
	}
	cfg, err := pgx.ParseConfig(os.Getenv("NODRIX_TEST_RESTORE_CHILD_DSN"))
	if err != nil || cfg.Database != "nodrix_stage_b_test_recovery_restore_interrupted" ||
		(!filepath.IsAbs(cfg.Host) && cfg.Host != "127.0.0.1") || len(cfg.Fallbacks) != 0 {
		t.Fatal("invalid private interruption target")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	archive := os.Getenv("NODRIX_TEST_RESTORE_CHILD_ARCHIVE")
	plan, err := controller.PreviewRecoveryTarget(ctx, archive, cfg)
	if err != nil || plan.Target == nil || plan.Target.NonSystemRelations != 0 || plan.Target.ControllerIdentityRelation {
		t.Fatal("invalid private interruption preview", err)
	}
	native := os.Getenv("NODRIX_TEST_RESTORE_CHILD_NATIVE")
	if !filepath.IsAbs(native) {
		t.Fatal("explicit native fixture executable required")
	}
	wrapper := filepath.Join(dir, "interrupted-native")
	// The shell is a direct child of this Go test process. Verify its
	// parent identity before running the native tool or sending a signal.
	// Only a successful real commit reaches the deliberate parent kill.
	pid := strconv.Itoa(os.Getpid())
	body := "#!/bin/sh\n[ \"$PPID\" = " + pid + " ] || exit 91\n" + shellValue(native) + " \"$@\" || exit $?\nkill -KILL " + pid + "\n"
	if err := os.WriteFile(wrapper, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	input := controller.RestoreDatabaseInput{Expected: plan, Target: cfg, ScratchParent: dir,
		Native: controller.NativeDumpProfile{Executable: wrapper, Service: os.Getenv("NODRIX_TEST_RESTORE_CHILD_SERVICE"), ServiceFile: os.Getenv("NODRIX_TEST_RESTORE_CHILD_SERVICE_FILE")}}
	_, err = controller.RestoreRecoveryDatabaseRecorded(ctx, archive, input, filepath.Join(dir, "operation"))
	t.Fatal("interruption child unexpectedly returned", err)
}
