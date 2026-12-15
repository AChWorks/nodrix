package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

// Invoked only by the private, disposable two-cluster fixture script.
// Synthetic telemetry rows measure exact snapshot/restore, not Agent intake.
func TestNativeMultipartRecovery(t *testing.T) {
	root := os.Getenv("NODRIX_MULTIPART_FIXTURE")
	if root == "" {
		t.Skip("requires validation/stage-b/recovery-fixture.sh multipart")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "nodrix-multipart-") {
		t.Fatal("select the private multipart fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dsn := func(side string) string {
		q := url.Values{"host": {filepath.Join(root, side, "sock")}, "sslmode": {"disable"}}
		return "postgresql://fixture_app@/nodrix_multipart_" + side + "?" + q.Encode()
	}
	connect := func(side string) *pgx.Conn {
		c, err := pgx.Connect(ctx, dsn(side))
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
		var n int
		if err = c.QueryRow(ctx, "SELECT count(*) FROM pg_tables WHERE schemaname='public'").Scan(&n); err != nil || n != 0 {
			c.Close(ctx)
			t.Fatal("fixture database must be empty", diagnostic.Describe(err))
		}
		return c
	}
	source := connect("source")
	defer source.Close(context.Background())
	target := connect("target")
	defer target.Close(context.Background())
	const epoch = "multipart-fixture"
	configDir := filepath.Join(root, "source-config")
	targetDir := filepath.Join(root, "target-config")
	catalog := filepath.Join(root, "catalog")
	download := filepath.Join(root, "download")
	for _, p := range []string{configDir, targetDir, catalog, download} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	cfg := installRecoveryRuntimeMaterial(t, configDir, recoveryRuntimeMaterial(t, configDir, epoch, dsn("source")))
	r, err := openControllerRuntime(ctx, cfg)
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	defer r.store.Close()
	if err = r.store.Register(ctx, protocol.NodeRegistration{Node: "fixture-node", CertificateSHA256: strings.Repeat("a", 64), JoinSHA256: strings.Repeat("b", 64), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	const rows = 24_000
	const payloadBytes = 4096
	if _, err = source.Exec(ctx, `INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES('fixture-node',$1,'fixture-stream',$2,$2)`, epoch, rows); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	random := rand.New(rand.NewSource(73))
	hash := sha256.New()
	var lastDigest string
	now := time.Now().UTC()
	n, err := source.CopyFrom(ctx, pgx.Identifier{"telemetry_observations"}, []string{"node", "epoch", "stream", "sequence", "resource", "started_at", "observed_at", "payload", "payload_sha256"}, pgx.CopyFromSlice(rows, func(i int) ([]any, error) {
		p := make([]byte, payloadBytes)
		random.Read(p)
		hash.Write(p)
		lastDigest = protocol.Digest(p)
		return []any{"fixture-node", epoch, "fixture-stream", int64(i + 1), "node:fixture", now, now, p, lastDigest}, nil
	}))
	if err != nil || n != rows {
		t.Fatal("native fixture population", diagnostic.Describe(err))
	}
	if _, err = source.Exec(ctx, `UPDATE telemetry_streams SET retained_head_sequence=$1,retained_head_sha256=$2 WHERE node='fixture-node'`, rows, lastDigest); err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	wantDigest := hex.EncodeToString(hash.Sum(nil))
	start := time.Now()
	entry, err := r.createCatalogBackup(ctx, catalog, controller.BackupOptions{})
	if err != nil || entry.Completion == nil || entry.Completion.Artifact == nil {
		t.Fatal("native backup", diagnostic.Describe(err))
	}
	a := *entry.Completion.Artifact
	if a.Bytes <= 90_000_000 {
		t.Fatalf("native backup too small for three default parts: %d", a.Bytes)
	}
	t.Logf("NATIVE_MULTIPART_BACKUP bytes=%d elapsed=%s sha256=%s", a.Bytes, time.Since(start), a.SHA256)
	r.store.Close()
	source.Close(context.Background())
	var mu sync.Mutex
	var paths []string
	var sizes []int64
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		m, err := req.MultipartReader()
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		var path string
		var size int64
		for {
			p, err := m.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			if p.FormName() == "document" {
				if !strings.HasSuffix(p.FileName(), ".zip") || !strings.Contains(p.FileName(), "-part-") {
					t.Error("expected named ZIP part")
				}
				f, err := os.CreateTemp(download, "client-download-*.zip")
				if err != nil {
					t.Error(err)
					return
				}
				path = f.Name()
				size, err = io.Copy(f, p)
				f.Close()
				if err != nil || size > int64(recovery.DefaultPartBytes) {
					t.Error("complete part size", size, err)
					w.WriteHeader(400)
					return
				}
			}
			p.Close()
		}
		if path == "" {
			t.Error("missing uploaded ZIP")
			w.WriteHeader(400)
			return
		}
		paths = append(paths, path)
		sizes = append(sizes, size)
		id := len(paths)
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":-100},"document":{"file_id":"file-%d","file_unique_id":"unique-%d","file_size":%d}}}`, id, id, id, size)
	}))
	defer provider.Close()
	start = time.Now()
	delivered, err := controller.DeliverCatalogBackup(ctx, catalog, entry.ID, controller.TelegramBackupDestination{BaseURL: provider.URL, BotToken: "123:synthetic-fixture", ChatID: "-100"}, provider.Client())
	if err != nil || delivered.State != controller.DeliveryDelivered || delivered.DeliveredParts < 3 {
		t.Fatal("native multipart send", diagnostic.Describe(err), delivered.State)
	}
	provider.Close()
	mu.Lock()
	selected := append([]string{}, paths...)
	partSizes := append([]int64{}, sizes...)
	mu.Unlock()
	if uint64(len(selected)) != delivered.DeliveredParts {
		t.Fatal("all parts not independently received")
	}
	t.Logf("NATIVE_MULTIPART_DELIVERY parts=%d sizes=%v elapsed=%s", len(selected), partSizes, time.Since(start))
	// Only these fixture-local files survive as the import input; the
	// source archive and provider are no longer available to the merge.
	if err = os.Remove(filepath.Join(catalog, "backup-"+entry.ID, "backup.zip")); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "received-original.zip")
	args := []string{"merge", "-archive", archive, "-archive-sha256", a.SHA256}
	for i := len(selected) - 1; i >= 0; i-- {
		args = append(args, "-part", selected[i])
	}
	start = time.Now()
	merged := operatorJSON(t, ctx, false, args...)
	if operatorField[string](t, merged, "state") != "reassembled_verified" || operatorField[uint64](t, merged, "bytes") != a.Bytes || operatorField[string](t, merged, "sha256") != a.SHA256 {
		t.Fatal("merge did not reconstruct exact native archive")
	}
	t.Logf("NATIVE_MULTIPART_MERGE elapsed=%s", time.Since(start))
	cont := installRecoveryRuntimeMaterial(t, targetDir, recoveryRuntimeMaterial(t, targetDir, epoch, dsn("target")))
	plan := filepath.Join(targetDir, "plan.json")
	p := operatorJSON(t, ctx, false, "plan", "-archive", archive, "-config", cont, "-plan", plan)
	generation := operatorField[string](t, p, "writer_generation")
	if !protocol.ValidDigest(generation) {
		t.Fatal("fresh writer not selected")
	}
	start = time.Now()
	operatorJSON(t, ctx, false, "apply", "-archive", archive, "-config", cont, "-plan", plan, "-confirm", "-scratch", root)
	var actualEpoch, actualGeneration string
	var schema int
	if err = target.QueryRow(ctx, "SELECT epoch,schema_version,writer_generation FROM controller_identity WHERE singleton").Scan(&actualEpoch, &schema, &actualGeneration); err != nil || actualEpoch != epoch || schema != controller.ControllerSchemaRecovered || actualGeneration != generation {
		t.Fatal("restored selected writer", diagnostic.Describe(err))
	}
	records, err := target.Query(ctx, "SELECT sequence,payload,payload_sha256 FROM telemetry_observations ORDER BY sequence")
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	defer records.Close()
	hash.Reset()
	count := 0
	for records.Next() {
		var seq int64
		var payload []byte
		var digest string
		if err = records.Scan(&seq, &payload, &digest); err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
		count++
		if seq != int64(count) || len(payload) != payloadBytes || protocol.Digest(payload) != digest {
			t.Fatal("native restored row differs", count)
		}
		hash.Write(payload)
	}
	if err = records.Err(); err != nil || count != rows || hex.EncodeToString(hash.Sum(nil)) != wantDigest {
		t.Fatal("native restored payload digest differs", diagnostic.Describe(err))
	}
	t.Logf("NATIVE_MULTIPART_RESTORE_PASS rows=%d bytes=%d digest=%s schema=%d elapsed=%s", count, count*payloadBytes, wantDigest, schema, time.Since(start))
}
