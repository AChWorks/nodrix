package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func catalogFixtureMaterial(t *testing.T, epoch string) recovery.Material {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "catalog-fixture"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return recovery.Material{Config: []byte(`{"epoch":"` + epoch + `","dsn":"private-fixture-dsn"}`), Certificate: p, PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), ClientCA: p,
		References: []recovery.ExternalReference{{Scope: recovery.ReferenceDatabaseConnection, Locator: "private-fixture-locator"}}}
}

func catalogFixture(t *testing.T, compact ...bool) func(context.Context, string) (recovery.ArchiveReceipt, error) {
	t.Helper()
	m := catalogFixtureMaterial(t, "fixture")
	return func(ctx context.Context, path string) (recovery.ArchiveReceipt, error) {
		s := recovery.Snapshot{Epoch: "fixture", SchemaVersion: 1, PostgreSQLVersion: 170012, Database: "private-fixture-db", StartedAt: time.Now().UTC(), Dependencies: &recovery.DependencyInventory{
			Connection:         recovery.DatabaseConnection{Network: "unix", Endpoint: "/private-fixture-endpoint/.s.PGSQL.5432", Login: "fixture", EffectiveRole: "fixture", SourceSSLPolicy: "disable"},
			CatalogUnavailable: &recovery.InventoryFailure{Class: "database_authorization", SQLState: "42501"},
		}}
		if len(compact) > 0 && compact[0] {
			rows := int64(7)
			s.OmittedTelemetryObservations = &rows
		}
		return recovery.CreateWithReceipt(ctx, path, s, m, func(_ context.Context, w io.Writer) error {
			chunk := bytes.Repeat([]byte("fixture-native-bytes"), 4096)
			for range 16 {
				if _, err := w.Write(chunk); err != nil {
					return err
				}
			}
			return nil
		})
	}
}

func assertCatalogEntry(t *testing.T, cat BackupCatalog, id string) BackupEntry {
	t.Helper()
	for _, entry := range cat.Entries {
		if entry.ID == id {
			return entry
		}
	}
	t.Fatal("catalog omitted entry")
	return BackupEntry{}
}
func readCatalog(t *testing.T, dir string) BackupCatalog {
	t.Helper()
	c, err := ListBackupCatalog(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func readDownload(t *testing.T, ctx context.Context, dir, id string) (BackupEntry, BackupArtifact, []byte) {
	t.Helper()
	f, e, a, err := OpenCatalogBackup(ctx, dir, id)
	if err != nil {
		t.Fatal("open catalog artifact", err)
	}
	b, err := io.ReadAll(f)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal("read verified descriptor", err, closeErr)
	}
	if a.Bytes != uint64(len(b)) || a.SHA256 != protocol.Digest(b) || e.ArtifactState != BackupArtifactVerified {
		t.Fatal("download evidence mismatch")
	}
	return e, a, b
}

func TestBackupCatalogPublicationAndDownload(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	original, err := createCatalogBackup(ctx, dir, create)
	if err != nil || original.State != BackupCompleted || original.ArtifactState != BackupArtifactPresent || original.Completion == nil || original.Completion.Artifact == nil {
		t.Fatal("native catalog publication", err)
	}
	entryDir := backupDirectory(dir, original.ID)
	for _, name := range []string{".", recoveryOperationStart, recoveryOperationResult, backupArchive} {
		info, err := os.Stat(filepath.Join(entryDir, name))
		want := os.FileMode(0600)
		if name == "." {
			want = 0700
		}
		if err != nil || info.Mode().Perm() != want {
			t.Fatal("private catalog entry permissions", err)
		}
	}
	// Retained metadata is deliberately compact and excludes private
	// archive material/locators/connection data.
	raw, err := json.Marshal(original)
	if err != nil || bytes.Contains(raw, []byte("private-fixture-")) || bytes.Contains(raw, []byte("controller.json")) {
		t.Fatal("catalog leaked archive contents")
	}
	for _, name := range []string{"unmanaged.zip", "arbitrary-file"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("unmanaged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := readCatalog(t, dir)
	if len(c.Entries) != 1 || c.LastCompletedID != original.ID || !reflect.DeepEqual(c.Entries[0], original) {
		t.Fatal("catalog reopen mismatch")
	}
	downloaded, artifact, b := readDownload(t, ctx, dir, original.ID)
	if downloaded.State != BackupCompleted || !reflect.DeepEqual(artifact, *original.Completion.Artifact) {
		t.Fatal("download rewrote publication identity")
	}
	originalFile := filepath.Join(entryDir, backupArchive)
	if m, err := recovery.Inspect(ctx, originalFile); err != nil || m.Version != artifact.FormatVersion || !m.Snapshot.StartedAt.Equal(artifact.SnapshotAt) {
		t.Fatal("ordinary ZIP changed", err)
	}
	// No archive read occurs at list: same-size corruption remains only
	// present_unverified and is caught at the actual download boundary.
	corrupt := bytes.Clone(b)
	corrupt[len(corrupt)/2] ^= 1
	if err := os.WriteFile(originalFile, corrupt, 0600); err != nil {
		t.Fatal(err)
	}
	c = readCatalog(t, dir)
	if c.Entries[0].ArtifactState != BackupArtifactPresent || c.LastCompletedID != original.ID {
		t.Fatal("metadata listing claimed current integrity or lost execution history")
	}
	if f, observed, _, err := OpenCatalogBackup(ctx, dir, original.ID); err == nil || f != nil || observed.ArtifactState != BackupArtifactChanged || diagnostic.Describe(err).Class != "conflict" {
		t.Fatal("same-size corruption passed receipt", err)
	}
	if err := os.Truncate(originalFile, int64(len(b)-1)); err != nil {
		t.Fatal(err)
	}
	if e := assertCatalogEntry(t, readCatalog(t, dir), original.ID); e.ArtifactState != BackupArtifactDifferent || e.State != BackupCompleted {
		t.Fatal("size mismatch not distinguished")
	}
	if err := os.Remove(originalFile); err != nil {
		t.Fatal(err)
	}
	if e := assertCatalogEntry(t, readCatalog(t, dir), original.ID); e.ArtifactState != BackupArtifactMissing || e.State != BackupCompleted {
		t.Fatal("missing artifact confused with historical outcome")
	}
	// Restoring exact bytes to the trusted catalog retains original receipt.
	if err := os.WriteFile(originalFile, b, 0600); err != nil {
		t.Fatal(err)
	}
	f, _, _, err := OpenCatalogBackup(ctx, dir, original.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	moved := filepath.Join(entryDir, "moved.zip")
	if err := os.Rename(originalFile, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(originalFile, []byte("different file"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	if err != nil || !bytes.Equal(got, b) {
		t.Fatal("download reopened selected path", err)
	}
	if _, _, _, err := OpenCatalogBackup(ctx, dir, "../arbitrary-file"); err == nil {
		t.Fatal("catalog id selected another path")
	}
}

func TestBackupCatalogFailuresAndIndependentRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	first, err := createCatalogBackup(ctx, dir, create)
	if err != nil {
		t.Fatal(err)
	}
	// Failure/cancellation is persisted separately from historical success.
	failed, err := createCatalogBackup(ctx, dir, func(context.Context, string) (recovery.ArchiveReceipt, error) {
		return recovery.ArchiveReceipt{}, diagnostic.Known("recovery.native_dump", "native_exit", errors.New("native backup failed"))
	})
	if err == nil || failed.State != BackupFailed || failed.Completion.Failure.Stage != "recovery.native_dump" || failed.ArtifactState != BackupArtifactMissing {
		t.Fatal("failed backup record", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	canceled, err := createCatalogBackup(cancelCtx, dir, func(ctx context.Context, _ string) (recovery.ArchiveReceipt, error) {
		cancel()
		return recovery.ArchiveReceipt{}, diagnostic.Wrap("fixture.canceled", ctx.Err())
	})
	if !errors.Is(err, context.Canceled) || canceled.State != BackupFailed || canceled.Completion.Failure.Class != "canceled" {
		t.Fatal("canceled backup record", err)
	}
	if c := readCatalog(t, dir); len(c.Entries) != 3 || c.LastCompletedID != first.ID {
		t.Fatal("failed run changed last successful backup")
	}
	// Simulate the native publisher's documented post-publication error.
	uncertain, err := createCatalogBackup(ctx, dir, func(ctx context.Context, path string) (recovery.ArchiveReceipt, error) {
		r, err := create(ctx, path)
		if err != nil {
			return r, err
		}
		return r, diagnostic.WithDetail("recovery.sync_destination", "publication_uncertain", "fixture uncertain sync", syscall.EIO)
	})
	if err == nil || uncertain.State != BackupPublicationUncertain || uncertain.ArtifactState != BackupArtifactPresent || uncertain.Completion.Artifact == nil {
		t.Fatal("uncertain publication lost artifact", err)
	}
	e, _, _ := readDownload(t, ctx, dir, uncertain.ID)
	if e.State != BackupPublicationUncertain {
		t.Fatal("successful verification rewrote uncertain outcome")
	}
	// Actual archive with no terminal event: e.g. abrupt interruption
	// after native publication or failed record publication.
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournal(backupDirectory(dir, id), id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := create(ctx, filepath.Join(backupDirectory(dir, id), backupArchive)); err != nil {
		t.Fatal(err)
	}
	if err := j.root.WriteFile(".event-unpublished.partial", []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	j.root.Close()
	e, _, _ = readDownload(t, ctx, dir, id)
	if e.State != BackupOutcomeUnknown || e.Completion != nil {
		t.Fatal("unrecorded archive not recoverable independently")
	}
	// A damaged result is isolated and reported, not a whole-catalog error.
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, id), recoveryOperationResult), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	e, _, _ = readDownload(t, ctx, dir, id)
	if e.State != BackupRecordInvalid || e.RecordFailure == nil || e.Completion != nil {
		t.Fatal("record corruption hidden or made valid ZIP unavailable")
	}
	// An unrecorded malformed archive cannot be downloaded as verified.
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, id), backupArchive), []byte("invalid zip"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, _, _, err := OpenCatalogBackup(ctx, dir, id); err == nil || f != nil {
		t.Fatal("invalid unrecorded archive admitted")
	}
	// Nonregular entries cannot follow unmanaged symlinks or block on FIFO.
	symlinkID := diagnostic.NewRequestID()
	if err := os.Symlink(backupDirectory(dir, first.ID), backupDirectory(dir, symlinkID)); err != nil {
		t.Fatal(err)
	}
	fifoID := diagnostic.NewRequestID()
	if err := os.Mkdir(backupDirectory(dir, fifoID), 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(backupDirectory(dir, fifoID), backupArchive), 0600); err != nil {
		t.Fatal(err)
	}
	c := readCatalog(t, dir)
	if assertCatalogEntry(t, c, symlinkID).State != BackupRecordInvalid || assertCatalogEntry(t, c, fifoID).ArtifactState != BackupArtifactInvalid || c.LastCompletedID != first.ID {
		t.Fatal("invalid entry was omitted or treated as success")
	}
	if f, _, _, err := OpenCatalogBackup(ctx, dir, fifoID); err == nil || f != nil {
		t.Fatal("FIFO admitted")
	}
	if f, _, _, err := OpenCatalogBackup(ctx, dir, symlinkID); err == nil || f != nil {
		t.Fatal("symlink directory admitted")
	}
	if _, _, _, err := OpenCatalogBackup(cancelCtx, dir, first.ID); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled download", err)
	}
}

func TestBackupCatalogConcurrentAndRecordPublicationFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	reached := make(chan string, 2)
	proceed := make(chan struct{})
	type result struct {
		entry BackupEntry
		err   error
	}
	out := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			e, err := createCatalogBackup(ctx, dir, func(ctx context.Context, path string) (recovery.ArchiveReceipt, error) {
				reached <- path
				<-proceed
				return create(ctx, path)
			})
			out <- result{e, err}
		})
	}
	paths := []string{<-reached, <-reached}
	if paths[0] == paths[1] {
		close(proceed)
		wg.Wait()
		t.Fatal("concurrent attempts share destination")
	}
	c := readCatalog(t, dir)
	if len(c.Entries) != 2 || c.LastCompletedID != "" || slices.ContainsFunc(c.Entries, func(e BackupEntry) bool {
		return e.State != BackupOutcomeUnknown || e.ArtifactState != BackupArtifactMissing
	}) {
		close(proceed)
		wg.Wait()
		t.Fatal("incomplete active invocations presented as terminal")
	}
	close(proceed)
	wg.Wait()
	one, two := <-out, <-out
	if one.err != nil || two.err != nil || one.entry.ID == two.entry.ID || one.entry.State != BackupCompleted || two.entry.State != BackupCompleted {
		t.Fatal("concurrent publication", one.err, two.err)
	}
	c = readCatalog(t, dir)
	if len(c.Entries) != 2 || c.LastCompletedID == "" {
		t.Fatal("concurrent catalog reopen")
	}
	// Fail the terminal event publication after the native ZIP exists.
	// The product must not delete it or report durable terminal success.
	entry, err := createCatalogBackup(ctx, dir, func(ctx context.Context, path string) (recovery.ArchiveReceipt, error) {
		r, err := create(ctx, path)
		if err != nil {
			return r, err
		}
		if err := os.Mkdir(filepath.Join(filepath.Dir(path), recoveryOperationResult), 0700); err != nil {
			return r, err
		}
		return r, nil
	})
	if err == nil || entry.State != BackupRecordInvalid || entry.ArtifactState != BackupArtifactPresent ||
		entry.ObservedCompletion == nil || entry.ObservedCompletion.State != BackupCompleted || entry.ObservedCompletion.Artifact == nil {
		t.Fatal("record publication failure lost usable archive or claimed success", err)
	}
	download, _, _ := readDownload(t, ctx, dir, entry.ID)
	if download.State != BackupRecordInvalid {
		t.Fatal("verification rewrote invalid history")
	}
	c = readCatalog(t, dir)
	if c.LastCompletedID == entry.ID || len(c.Entries) != 3 {
		t.Fatal("failed result publication changed successful frontier")
	}
	for _, path := range paths {
		names, err := os.ReadDir(filepath.Dir(path))
		if err != nil || len(names) != 3 || slices.ContainsFunc(names, func(e os.DirEntry) bool { return strings.HasSuffix(e.Name(), ".partial") }) {
			t.Fatal("unexpected staging debris", err)
		}
	}
}
