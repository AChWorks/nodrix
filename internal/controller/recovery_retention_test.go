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
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func retentionFixtureBackup(t *testing.T, dir string, create func(context.Context, string) (recovery.ArchiveReceipt, error)) BackupEntry {
	t.Helper()
	e, err := createCatalogBackup(context.Background(), dir, create)
	if err != nil || e.State != BackupCompleted {
		t.Fatal("fixture backup", err, e.State)
	}
	return e
}

func retentionPreview(t *testing.T, dir string, s BackupRetentionSelection) BackupRetentionPreview {
	t.Helper()
	p, err := PreviewBackupRetention(context.Background(), dir, s)
	if err != nil {
		t.Fatal("preview", err)
	}
	return p
}

func TestBackupRetentionConfirmedExecution(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	old := retentionFixtureBackup(t, dir, create)
	newest := retentionFixtureBackup(t, dir, create)
	// Delivery records and a still-open verified descriptor must survive.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		telegramFixtureAck(w, 42, old.Completion.Artifact.Bytes, 123)
	}))
	defer server.Close()
	delivery, err := DeliverCatalogBackup(ctx, dir, old.ID, TelegramBackupDestination{BaseURL: server.URL, BotToken: "123:fixture-token", ChatID: "123"}, server.Client())
	if err != nil || delivery.State != DeliveryDelivered {
		t.Fatal("fixture delivery", err)
	}
	archive, _, artifact, err := OpenCatalogBackup(ctx, dir, old.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	if err := os.WriteFile(filepath.Join(dir, "foreign.zip"), []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	failed, err := createCatalogBackup(ctx, dir, func(context.Context, string) (recovery.ArchiveReceipt, error) {
		return recovery.ArchiveReceipt{}, errors.New("fixture")
	})
	if err == nil || failed.State != BackupFailed {
		t.Fatal("expected failed backup")
	}
	one := 1
	preview := retentionPreview(t, dir, BackupRetentionSelection{MaxArtifacts: &one})
	if len(preview.Candidates) != 1 || preview.Candidates[0].ID != old.ID || preview.RemainingCompleted != 1 {
		t.Fatal("selection", preview)
	}
	// The confirmation survives a serialization boundary and does not
	// alias the caller's original count pointer.
	raw, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	var confirmed BackupRetentionPreview
	if err := json.Unmarshal(raw, &confirmed); err != nil {
		t.Fatal(err)
	}
	one = 0
	if *preview.Selection.MaxArtifacts != 1 {
		t.Fatal("aliased selection")
	}
	op, err := ExecuteBackupRetention(ctx, dir, confirmed)
	if err != nil || op.State != RetentionCompleted || len(op.Items) != 1 || op.Items[0].State != RetentionRemoved ||
		op.Items[0].BackupID != old.ID || op.Intent == nil || op.Intent.PolicyID != "" {
		t.Fatal("confirmed execution", op, err)
	}
	reopened, err := ReadBackupRetention(ctx, dir, op.ID)
	if err != nil || !reflect.DeepEqual(reopened, op) {
		t.Fatal("operation reopen", reopened, err)
	}
	list, err := ListBackupRetentions(ctx, dir)
	if err != nil || len(list) != 1 || !reflect.DeepEqual(list[0], op) {
		t.Fatal("operation discovery", list, err)
	}
	if _, err := os.Stat(filepath.Join(backupDirectory(dir, old.ID), backupArchive)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("archive not removed", err)
	}
	for _, member := range []string{recoveryOperationStart, recoveryOperationResult, deliveryPrefix + delivery.ID} {
		if _, err := os.Stat(filepath.Join(backupDirectory(dir, old.ID), member)); err != nil {
			t.Fatal("lost history", member, err)
		}
	}
	// Linux unlink preserves an already opened verified archive.
	b, err := io.ReadAll(archive)
	if err != nil || uint64(len(b)) != artifact.Bytes {
		t.Fatal("open transfer interrupted", err)
	}
	overview, err := InspectBackupCatalog(ctx, dir)
	if err != nil || overview.LastDelivered == nil || overview.LastDelivered.ID != delivery.ID ||
		overview.Catalog.LastCompletedID != newest.ID || overview.ArchiveUsage.CompletedCandidates != 1 {
		t.Fatal("history lost or altered", overview, err)
	}
	readDownload(t, ctx, dir, newest.ID)
	if raw, err := os.ReadFile(filepath.Join(dir, "foreign.zip")); err != nil || string(raw) != "unrelated" {
		t.Fatal("unmanaged data changed", err)
	}
	if _, err := ExecuteBackupRetention(ctx, dir, confirmed); !errors.Is(err, ErrConflict) {
		t.Fatal("old preview silently replayed", err)
	}
	none := retentionPreview(t, dir, BackupRetentionSelection{})
	noEffect, err := ExecuteBackupRetention(ctx, dir, none)
	if err != nil || noEffect.ID != "" || len(noEffect.Items) != 0 {
		t.Fatal("empty selection had effect", err)
	}
	list, err = ListBackupRetentions(ctx, dir)
	if err != nil || len(list) != 1 {
		t.Fatal("unnecessary journal", err)
	}
}

func TestBackupRetentionRejectsChangedSelection(t *testing.T) {
	ctx := context.Background()
	for _, scenario := range []string{"new_backup", "same_size_replacement", "same_inode_change", "other_catalog", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			create := catalogFixture(t)
			old := retentionFixtureBackup(t, dir, create)
			_ = retentionFixtureBackup(t, dir, create)
			one := 1
			p := retentionPreview(t, dir, BackupRetentionSelection{MaxArtifacts: &one})
			path := filepath.Join(backupDirectory(dir, old.ID), backupArchive)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			runCtx := ctx
			target := dir
			switch scenario {
			case "new_backup":
				_ = retentionFixtureBackup(t, dir, create)
			case "same_size_replacement":
				replacement := path + ".new"
				if err := os.WriteFile(replacement, original, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, path); err != nil {
					t.Fatal(err)
				}
			case "same_inode_change":
				// Ensure observable ctime and mtime change without relying
				// on filesystem clock resolution or a sleep.
				changed := time.Unix(12345, 0)
				if err := os.Chtimes(path, changed, changed); err != nil {
					t.Fatal(err)
				}
			case "other_catalog":
				target = t.TempDir()
			case "canceled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				runCtx = c
			}
			_, err = ExecuteBackupRetention(runCtx, target, p)
			if scenario == "canceled" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation", err)
				}
			} else if !errors.Is(err, ErrConflict) {
				t.Fatal("accepted stale selection", err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("deleted stale selection", err)
			}
			list, err := ListBackupRetentions(ctx, dir)
			if err != nil || len(list) != 0 {
				t.Fatal("stale operation admitted", list, err)
			}
		})
	}
}

func TestBackupRetentionInterruptedHistory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	_ = retentionFixtureBackup(t, dir, create)
	_ = retentionFixtureBackup(t, dir, create)
	zero := 0
	p := retentionPreview(t, dir, BackupRetentionSelection{MaxArtifacts: &zero})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Model a crash after a durable plan and one synced unlink, before its
	// item result. Current absence must not rewrite execution evidence.
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournalAt(root, backupRetentionPrefix+id, id)
	if err != nil {
		t.Fatal(err)
	}
	defer j.root.Close()
	if err := j.publish(backupRetentionIntent, BackupRetentionIntent{ID: id, At: time.Now().UTC(), Preview: p}); err != nil {
		t.Fatal(err)
	}
	state, err := removeRetentionCandidate(ctx, root, p.Candidates[0])
	if err != nil || state != RetentionRemoved {
		t.Fatal(state, err)
	}
	op, err := ReadBackupRetention(ctx, dir, id)
	if err != nil || op.State != RetentionOutcomeUnknown || op.Intent == nil || len(op.Items) != 0 || op.Completion != nil {
		t.Fatal("inferred unrecorded result", op, err)
	}
	c := readCatalog(t, dir)
	if assertCatalogEntry(t, c, p.Candidates[0].ID).ArtifactState != BackupArtifactMissing ||
		assertCatalogEntry(t, c, p.Candidates[1].ID).ArtifactState != BackupArtifactPresent {
		t.Fatal("unexpected archive observations")
	}
	// A fresh policy may act on the remaining archive, never replay the
	// prior operation or promote its uncertain history.
	policy := BackupRetentionPolicy{ID: "test-policy", Catalog: dir, SweepInterval: time.Hour, MaxArtifacts: &zero}
	next, err := sweepBackupRetention(ctx, policy)
	if err != nil || next.ID == id || next.State != RetentionCompleted || len(next.Items) != 1 || next.Items[0].BackupID != p.Candidates[1].ID || next.Intent.PolicyID != policy.ID {
		t.Fatal(next, err)
	}
	reopened, err := ReadBackupRetention(ctx, dir, id)
	if err != nil || reopened.State != RetentionOutcomeUnknown || len(reopened.Items) != 0 {
		t.Fatal("replayed uncertain operation", reopened, err)
	}
	again, err := sweepBackupRetention(ctx, policy)
	if err != nil || again.ID != "" {
		t.Fatal("empty sweep creates record", err)
	}
}

func TestBackupRetentionPartialAndNonregular(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	_ = retentionFixtureBackup(t, dir, create)
	_ = retentionFixtureBackup(t, dir, create)
	_ = retentionFixtureBackup(t, dir, create)
	zero := 0
	p := retentionPreview(t, dir, BackupRetentionSelection{MaxArtifacts: &zero})
	// Simulate a candidate changing after batch confirmation/revalidation
	// but before its individual unlink. Only preceding confirmed items
	// may be removed; a nonregular replacement and later items survive.
	path := filepath.Join(backupDirectory(dir, p.Candidates[1].ID), backupArchive)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "foreign-target")
	if err := os.WriteFile(foreign, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, path); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	op, err := executeBackupRetentionAt(ctx, root, p, "")
	if !errors.Is(err, ErrConflict) || op.State != RetentionInterrupted || len(op.Items) != 2 ||
		op.Items[0].State != RetentionRemoved || op.Items[1].State != RetentionNotRemoved {
		t.Fatal("partial cleanup", op, err)
	}
	if st, err := os.Lstat(path); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Fatal("replacement altered", err)
	}
	if b, err := os.ReadFile(foreign); err != nil || string(b) != "keep" {
		t.Fatal("foreign target changed", err)
	}
	readDownload(t, ctx, dir, p.Candidates[2].ID)
	// Corrupt terminal metadata must not erase independent item evidence.
	record := filepath.Join(dir, backupRetentionPrefix+op.ID, recoveryOperationResult)
	if err := os.WriteFile(record, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := ReadBackupRetention(ctx, dir, op.ID)
	if err != nil || reopened.State != RetentionRecordInvalid || reopened.Intent == nil || len(reopened.Items) != 2 || reopened.Completion != nil {
		t.Fatal("lost earlier evidence", reopened, err)
	}
}

func TestBackupRetentionScheduledPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	catalog := filepath.Join(dir, "catalog")
	zero := 0
	p := BackupRetentionPolicy{ID: "test-scheduled", Catalog: catalog, SweepInterval: 25 * time.Millisecond, Timeout: time.Second, MaxArtifacts: &zero}
	if _, err := sweepBackupRetention(ctx, p); err == nil {
		t.Fatal("missing catalog not diagnosed")
	}
	done := make(chan struct{})
	go func() { defer close(done); RunBackupRetention(ctx, p) }()
	defer func() { cancel(); <-done }()
	// Missing catalog does not kill worker; when available it applies the
	// explicit policy, and newly completed backups are selected on a
	// subsequent sweep.
	if err := os.Mkdir(catalog, 0700); err != nil {
		t.Fatal(err)
	}
	create := catalogFixture(t)
	for range 2 {
		entry := retentionFixtureBackup(t, catalog, create)
		for {
			list, err := ListBackupRetentions(ctx, catalog)
			if err != nil {
				t.Fatal(err)
			}
			found := false
			for _, op := range list {
				if op.State == RetentionCompleted && op.Intent != nil && op.Intent.PolicyID == p.ID && len(op.Items) == 1 && op.Items[0].BackupID == entry.ID {
					found = true
					break
				}
			}
			if found {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("worker did not apply policy")
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("retention worker did not join")
	}
}

// The journal reader must not manufacture a gap while a later result is
// concurrently published. Exercise actual events, not sleep timing.
func TestBackupRetentionConcurrentRecordObservation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	create := catalogFixture(t)
	_ = retentionFixtureBackup(t, dir, create)
	_ = retentionFixtureBackup(t, dir, create)
	zero := 0
	p := retentionPreview(t, dir, BackupRetentionSelection{MaxArtifacts: &zero})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	id := diagnostic.NewRequestID()
	j, err := createRecoveryOperationJournalAt(root, backupRetentionPrefix+id, id)
	if err != nil {
		t.Fatal(err)
	}
	defer j.root.Close()
	if err := j.publish(backupRetentionIntent, BackupRetentionIntent{ID: id, At: time.Now().UTC(), Preview: p}); err != nil {
		t.Fatal(err)
	}
	published := false
	observed := readBackupRetentionRecords(id, func(name string, v any) (bool, error) {
		ok, err := readRecoveryOperationEvent(j.root, name, v)
		if err != nil {
			return ok, err
		}
		if name != recoveryOperationStart && name != recoveryOperationResult && name != backupRetentionIntent && !published {
			if ok {
				t.Fatal("expected initially missing item")
			}
			for _, candidate := range p.Candidates {
				state, err := removeRetentionCandidate(ctx, root, candidate)
				if err != nil || state != RetentionRemoved {
					t.Fatal(state, err)
				}
				if err := j.publish(retentionItemMember(candidate.ID), BackupRetentionItem{BackupID: candidate.ID, At: time.Now().UTC(), State: RetentionRemoved}); err != nil {
					t.Fatal(err)
				}
			}
			if err := j.publish(recoveryOperationResult, BackupRetentionCompletion{ID: id, At: time.Now().UTC(), State: RetentionCompleted}); err != nil {
				t.Fatal(err)
			}
			published = true
		}
		return ok, err
	})
	if !published || observed.State != RetentionOutcomeUnknown || observed.RecordFailure != nil ||
		len(observed.Items) != 1 || observed.Items[0].BackupID != p.Candidates[0].ID || observed.Completion != nil {
		t.Fatal("inconsistent concurrent observation", observed)
	}
	finished, err := ReadBackupRetention(ctx, dir, id)
	if err != nil || finished.State != RetentionCompleted || len(finished.Items) != 2 {
		t.Fatal("terminal record", finished, err)
	}
	// A truly missing earlier record under a later durable result remains
	// invalid, while the independent later evidence is retained.
	if err := j.root.Remove(retentionItemMember(p.Candidates[0].ID)); err != nil {
		t.Fatal(err)
	}
	invalid, err := ReadBackupRetention(ctx, dir, id)
	if err != nil || invalid.State != RetentionRecordInvalid || len(invalid.Items) != 1 ||
		invalid.Items[0].BackupID != p.Candidates[1].ID {
		t.Fatal("lost independent evidence", invalid, err)
	}
}

func TestBackupRetentionRestartEvidence(t *testing.T) {
	dir := t.TempDir()
	entry := retentionFixtureBackup(t, dir, catalogFixture(t))
	path := filepath.Join(backupDirectory(dir, entry.ID), backupArchive)
	zero := 0
	p := BackupRetentionPolicy{ID: "daily", Catalog: dir, MaxArtifacts: &zero, SweepInterval: time.Hour}
	name := filepath.Join(dir, p.clockName())
	for _, state := range []string{"corrupt", "symlink", "wrong_policy", "missing_state", "interrupted", "clock_regression"} {
		t.Run(state, func(t *testing.T) {
			defer os.Remove(name)
			clock := retentionClock{ID: p.ID, Policy: p.clockPolicy(), At: time.Now().UTC().Add(-2 * time.Hour), State: retentionFinished}
			switch state {
			case "wrong_policy":
				clock.ID = "other"
			case "missing_state":
				clock.State = ""
			case "interrupted":
				clock.State = retentionPending
			case "clock_regression":
				clock.At = time.Now().UTC().Add(time.Hour)
			}
			raw, err := json.Marshal(clock)
			if err != nil {
				t.Fatal(err)
			}
			if state == "corrupt" {
				raw = []byte("invalid")
			}
			if state == "symlink" {
				err = os.Symlink(path, name)
			} else {
				err = os.WriteFile(name, raw, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			op, delay, err := scheduledRetention(t.Context(), p, new(retentionClock))
			wantErr := state != "interrupted" && state != "clock_regression"
			if (err != nil) != wantErr || delay != p.SweepInterval || op.ID != "" {
				t.Fatalf("unsafe restart admission: op=%s delay=%s err=%v", op.ID, delay, err)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatal("archive changed", err)
			}
			if state == "symlink" {
				if _, err := os.Readlink(name); err != nil {
					t.Fatal("marker replaced", err)
				}
			} else if retained, e := os.ReadFile(name); e != nil || string(raw) != string(retained) {
				t.Fatal("evidence overwritten", e)
			}
		})
	}
}
