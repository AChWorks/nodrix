package controller

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestBackupCatalogOverviewAndRetentionPreview(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	newBackup := func() BackupEntry {
		t.Helper()
		e, err := createCatalogBackup(ctx, dir, create)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	old := newBackup()
	newer := newBackup()
	unavailable := newBackup()
	different := newBackup()
	failed, err := createCatalogBackup(ctx, dir, func(context.Context, string) (recovery.ArchiveReceipt, error) {
		return recovery.ArchiveReceipt{}, errors.New("fixture")
	})
	if err == nil || failed.State != BackupFailed {
		t.Fatal("expected failed record")
	}
	// An actual local Bot API fixture supplies separate delivery evidence.
	var accept atomic.Bool
	accept.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		if accept.Load() {
			telegramFixtureAck(w, 42, old.Completion.Artifact.Bytes, 123)
		} else {
			w.WriteHeader(429)
			io.WriteString(w, `{"ok":false,"error_code":429}`)
		}
	}))
	defer server.Close()
	d := TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-token", ChatID: "123"}
	delivered, err := DeliverCatalogBackup(ctx, dir, old.ID, d, server.Client())
	if err != nil || delivered.State != DeliveryDelivered {
		t.Fatal("actual acknowledged fixture", err)
	}
	accept.Store(false)
	rejected, err := DeliverCatalogBackup(ctx, dir, newer.ID, d, server.Client())
	if err == nil || rejected.State != DeliveryRejected {
		t.Fatal("actual rejected fixture", err)
	}
	// Independent historical acknowledgement survives a missing local
	// artifact. Nonregular/changed/invalid entries are separate evidence.
	if err := os.Remove(filepath.Join(backupDirectory(dir, old.ID), backupArchive)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(backupDirectory(dir, unavailable.ID), backupArchive)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(backupDirectory(dir, unavailable.ID), backupArchive), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(backupDirectory(dir, different.ID), backupArchive), 1); err != nil {
		t.Fatal(err)
	}
	badID := diagnostic.NewRequestID()
	if err := os.WriteFile(filepath.Join(backupDirectory(dir, newer.ID), deliveryPrefix+badID), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unmanaged.zip"), []byte("unmanaged"), 0600); err != nil {
		t.Fatal(err)
	}
	overview, err := InspectBackupCatalog(ctx, dir)
	if err != nil || !overview.PartialDeliveryObservation || overview.LastDelivered == nil ||
		overview.LastDelivered.ID != delivered.ID || overview.LastAttempt == nil || overview.LastAttempt.ID != rejected.ID {
		t.Fatal("cross-backup delivery history", overview, err)
	}
	u := overview.ArchiveUsage
	if u.ObservedBytes != newer.Completion.Artifact.Bytes+1 || u.ObservedArchives != 2 || u.MissingArchives != 2 ||
		u.UnobservedArchives != 1 || u.CompletedCandidates != 1 || u.OtherObservedArchives != 1 {
		t.Fatal("archive metadata measurement", u)
	}
	// A second valid artifact makes count and age selection independent.
	last := newBackup()
	none, err := PreviewBackupRetention(ctx, dir, BackupRetentionSelection{})
	if err != nil || len(none.Candidates) != 0 || none.RemainingCompleted != 2 {
		t.Fatal("omitted policy selected data", none, err)
	}
	one := 1
	cut := last.Completion.At
	preview, err := PreviewBackupRetention(ctx, dir, BackupRetentionSelection{OlderThan: cut, MaxArtifacts: &one})
	if err != nil || len(preview.Candidates) != 1 || preview.Candidates[0].ID != newer.ID || !preview.Candidates[0].OlderThan ||
		!preview.Candidates[0].ExcessCount || preview.RemainingCompleted != 1 || preview.CandidateBytes != newer.Completion.Artifact.Bytes {
		t.Fatal("age/count preview", preview, err)
	}
	zero := 0
	all, err := PreviewBackupRetention(ctx, dir, BackupRetentionSelection{MaxArtifacts: &zero})
	if err != nil || len(all.Candidates) != 2 || all.RemainingCompleted != 0 {
		t.Fatal("explicit zero count preview", all, err)
	}
	negative := -1
	if _, err := PreviewBackupRetention(ctx, dir, BackupRetentionSelection{MaxArtifacts: &negative}); err == nil {
		t.Fatal("negative count accepted")
	}
	ctxCanceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := PreviewBackupRetention(ctxCanceled, dir, BackupRetentionSelection{OlderThan: time.Now()}); err == nil {
		t.Fatal("canceled preview reported complete")
	}
	readDownload(t, ctx, dir, newer.ID)
	readDownload(t, ctx, dir, last.ID)
	if raw, err := os.ReadFile(filepath.Join(dir, "unmanaged.zip")); err != nil || string(raw) != "unmanaged" {
		t.Fatal("preview touched unmanaged file", err)
	}
}
