package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

func TestBackupStorageInventory(t *testing.T) {
	ctx := context.Background()
	dir, other := t.TempDir(), t.TempDir()
	create := catalogFixture(t)
	var artifactBytes atomic.Uint64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		telegramFixtureAck(w, 42, artifactBytes.Load(), 123)
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-private-token", ChatID: "123"}
	p := BackupDeliveryPolicy{ID: "fixture", ScheduleID: "nightly", Catalog: dir, CheckInterval: time.Second, Destination: d}
	sel, err := p.Selection()
	if err != nil {
		t.Fatal(err)
	}
	b, err := createCatalogBackupForSchedule(ctx, dir, p.ScheduleID, create, sel)
	if err != nil {
		t.Fatal(err)
	}
	artifactBytes.Store(b.Completion.Artifact.Bytes)
	delivered, err := deliverCatalogBackup(ctx, dir, b.ID, d, server.Client(), &scheduledDeliveryAdmission{Selection: sel, ScheduleID: p.ScheduleID, Artifact: *b.Completion.Artifact})
	if err != nil || delivered.State != DeliveryDelivered {
		t.Fatal("fixture delivery", err, delivered.State)
	}
	retained, err := createCatalogBackup(ctx, other, create)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	preview, err := PreviewBackupRetention(ctx, other, BackupRetentionSelection{MaxArtifacts: &zero})
	if err != nil {
		t.Fatal(err)
	}
	op, err := ExecuteBackupRetention(ctx, other, preview)
	if err != nil || op.State != RetentionCompleted {
		t.Fatal("fixture retention", err)
	}
	base := backupDirectory(dir, b.ID)
	retainedBase := backupDirectory(other, retained.ID)
	retentionBase := filepath.Join(other, backupRetentionPrefix+op.ID)
	deliveryBase := filepath.Join(base, deliveryPrefix+delivered.ID)
	archive := filepath.Join(base, backupArchive)
	// The publishers use hard links before unlinking their staging names.
	// Observe both names, including an alias across distinct catalogs.
	link := func(src, dst string) {
		t.Helper()
		if err := os.Link(src, dst); err != nil {
			t.Fatal(err)
		}
	}
	link(archive, filepath.Join(base, ".nodrix-recovery-"+diagnostic.NewRequestID()+".partial"))
	link(filepath.Join(base, recoveryOperationResult), filepath.Join(base, recoveryEventStagingPrefix+diagnostic.NewRequestID()+recoveryEventStagingSuffix))
	aliasBackup := backupDirectory(other, diagnostic.NewRequestID())
	if err := os.Mkdir(aliasBackup, 0700); err != nil {
		t.Fatal(err)
	}
	link(archive, filepath.Join(aliasBackup, backupArchive))
	sparse := filepath.Join(base, ".nodrix-recovery-"+diagnostic.NewRequestID()+".partial")
	f, err := os.OpenFile(sparse, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	partialEvent := filepath.Join(retentionBase, recoveryEventStagingPrefix+diagnostic.NewRequestID()+recoveryEventStagingSuffix)
	if err := os.WriteFile(partialEvent, []byte("unfinished event"), 0600); err != nil {
		t.Fatal(err)
	}
	// An alias root is selected deliberately and recognized by inode.
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	want := []BackupStorageCategory{{Kind: "archives"}, {Kind: "records"}, {Kind: "staging"}, {Kind: "ambiguous"}}
	add := func(index int, paths ...string) {
		t.Helper()
		for _, path := range paths {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			want[index].ObservedFiles++
			want[index].ApparentBytes += uint64(info.Size())
			want[index].AllocatedBytes += uint64(info.Sys().(*syscall.Stat_t).Blocks) * 512
		}
	}
	add(0, archive)
	for _, name := range []string{recoveryOperationStart, recoveryOperationResult, backupScheduleMember, backupDeliveryPlanMember} {
		add(1, filepath.Join(base, name))
	}
	for _, name := range []string{recoveryOperationStart, recoveryOperationResult, deliveryIntentMember, deliverySelectionMember} {
		add(1, filepath.Join(deliveryBase, name))
	}
	for _, name := range []string{recoveryOperationStart, recoveryOperationResult} {
		add(1, filepath.Join(retainedBase, name))
	}
	for _, name := range []string{recoveryOperationStart, backupRetentionIntent, recoveryOperationResult, retentionItemMember(retained.ID)} {
		add(1, filepath.Join(retentionBase, name))
	}
	add(2, sparse, partialEvent)
	got, err := InspectBackupStorage(ctx, []string{dir, alias, other, other})
	if err != nil || got.Partial || !reflect.DeepEqual(got.Categories, want) || got.DuplicateNames != 3 || got.ChangedFiles != 0 ||
		len(got.Catalogs) != 4 || got.Catalogs[0].State != "observed" || got.Catalogs[2].State != "observed" ||
		got.Catalogs[1].State != "duplicate" || got.Catalogs[1].DuplicateOf == nil || *got.Catalogs[1].DuplicateOf != 0 ||
		got.Catalogs[3].State != "duplicate" || got.Catalogs[3].DuplicateOf == nil || *got.Catalogs[3].DuplicateOf != 2 {
		t.Fatalf("native catalog storage differs: %+v want %+v err %v", got, want, err)
	}
	// Reverse selection must produce identical union attribution.
	reverse, err := InspectBackupStorage(ctx, []string{other, dir})
	if err != nil || !reflect.DeepEqual(reverse.Categories, want) || reverse.DuplicateNames != 3 {
		t.Fatal("order dependent union", reverse, err)
	}
	// Missing archive remains missing; the historical delivery and
	// retention evidence and staging names remain available.
	if _, err := os.Stat(filepath.Join(retainedBase, backupArchive)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("retention state changed", err)
	}
	ack, err := ListBackupDeliveries(ctx, dir, b.ID)
	if err != nil || ack.LastDeliveredID != delivered.ID {
		t.Fatal("delivery evidence changed", err)
	}
	record, err := ReadBackupRetention(ctx, other, op.ID)
	if err != nil || record.State != RetentionCompleted {
		t.Fatal("retention evidence changed", err)
	}
	readDownload(t, ctx, dir, b.ID)
	// Known directory symlink and file symlink are not followed; an
	// unrelated subtree is counted as excluded rather than empty.
	foreign := t.TempDir()
	secret := filepath.Join(foreign, "private-sentinel")
	if err := os.WriteFile(secret, []byte("private fixture contents"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(base, deliveryPrefix+diagnostic.NewRequestID())); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(base, recoveryEventStagingPrefix+diagnostic.NewRequestID()+recoveryEventStagingSuffix)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(dir, "unmanaged-private")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(foreign, "missing")
	partial, err := InspectBackupStorage(ctx, []string{dir, other, missing})
	if err == nil || !errors.Is(err, os.ErrNotExist) || !partial.Partial || !reflect.DeepEqual(partial.Categories, want) ||
		partial.Catalogs[0].State != "partial" || partial.Catalogs[0].UnobservedEntries != 2 || partial.Catalogs[0].UnclassifiedEntries != 1 ||
		partial.Catalogs[2].State != "unavailable" || partial.Catalogs[2].Failure == nil {
		t.Fatal("partial observation lost independent evidence", partial, err)
	}
	raw, encodeErr := json.Marshal(partial)
	if encodeErr != nil || strings.Contains(string(raw), dir) || strings.Contains(string(raw), foreign) ||
		strings.Contains(string(raw), "private-sentinel") || strings.Contains(err.Error(), foreign) {
		t.Fatal("storage diagnostics exposed private selection", encodeErr)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	unavailable, err := InspectBackupStorage(canceled, []string{dir, other})
	if !errors.Is(err, context.Canceled) || !unavailable.Partial || len(unavailable.Catalogs) != 2 ||
		unavailable.Catalogs[0].State != "unavailable" || unavailable.Catalogs[1].State != "unavailable" ||
		unavailable.Categories[0].ObservedFiles != 0 {
		t.Fatal("cancellation fabricated usage", unavailable, err)
	}
}

func TestBackupStorageChangedAndAmbiguousIdentities(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture")
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	scope := BackupStorageCatalog{}
	scan := backupStorageScan{scope: &scope, files: map[FilesystemIdentity]backupStorageFile{}}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	scan.observe(info, storageArchive)
	scan.observe(info, storageRecord)
	var out BackupStorageUsage
	out.Catalogs = []BackupStorageCatalog{scope}
	summarizeBackupStorage(&out, scan.files)
	if !out.Partial || out.Categories[3].ObservedFiles != 1 || out.Categories[3].ApparentBytes != uint64(info.Size()) || out.DuplicateNames != 1 {
		t.Fatal("ambiguous role counted twice", out)
	}
	if err := os.Truncate(path, 1024); err != nil {
		t.Fatal(err)
	}
	changed, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	scan.observe(changed, storageStaging)
	out = BackupStorageUsage{Catalogs: []BackupStorageCatalog{scope}}
	summarizeBackupStorage(&out, scan.files)
	if !out.Partial || out.ChangedFiles != 1 || out.DuplicateNames != 2 || out.Categories[3].ObservedFiles != 0 ||
		out.Categories[0].ObservedFiles != 0 || out.Categories[1].ObservedFiles != 0 || out.Categories[2].ObservedFiles != 0 {
		t.Fatal("changing size treated as stable", out)
	}
}
