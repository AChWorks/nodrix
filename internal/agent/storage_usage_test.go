package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestSQLiteStorageInspection(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	defer j.Close()
	s := openSpool(t, path, 1<<20)
	defer s.Close()
	execute(t, j, cmd("storage-operation", "ensure", link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30"), 0), "remote", "verified")
	for i := 0; i < 4; i++ {
		if _, lost, err := s.Append(ctx, fixtureObservation()); err != nil || lost {
			t.Fatal("fixture append", err, lost)
		}
	}
	before, err := j.Outbox(ctx)
	if err != nil || len(before) != 1 {
		t.Fatal("fixture receipt", err, len(before))
	}
	stats, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	head, ok, err := s.Peek(ctx)
	if err != nil || !ok {
		t.Fatal("fixture pending observation", err)
	}
	for _, tc := range []struct {
		name, category, path string
		inspect              func(context.Context) (SQLiteStorageUsage, error)
		db                   *sql.DB
	}{
		{"journal", "operational_data", path, j.InspectStorage, j.db},
		{"spool", "telemetry_history", path + ".telemetry", s.InspectStorage, s.db},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.inspect(ctx)
			if err != nil || got.Category != tc.category || got.Pages == nil ||
				got.Pages.PageSize <= 0 || got.Pages.PageCount <= 0 ||
				got.Pages.LogicalBytes != got.Pages.PageCount*got.Pages.PageSize ||
				got.Pages.ReusableBytes != got.Pages.FreelistPages*got.Pages.PageSize ||
				got.Pages.ReusableBytes > got.Pages.LogicalBytes || len(got.Files) != 4 ||
				got.FinishedAt.Before(got.StartedAt) {
				t.Fatal("native page storage", got, err)
			}
			for _, counter := range []struct {
				pragma string
				want   int64
			}{
				{"PRAGMA page_size", got.Pages.PageSize},
				{"PRAGMA page_count", got.Pages.PageCount},
				{"PRAGMA freelist_count", got.Pages.FreelistPages},
			} {
				var observed int64
				if err := tc.db.QueryRowContext(ctx, counter.pragma).Scan(&observed); err != nil || observed != counter.want {
					t.Fatal("page measurement differs from native pragma", counter.pragma, observed, err)
				}
			}
			for i, suffix := range []string{"", "-wal", "-shm", ".lock"} {
				info, err := os.Lstat(tc.path + suffix)
				f := got.Files[i]
				if errors.Is(err, os.ErrNotExist) {
					if f.State != "absent" || f.Bytes != nil || f.AllocatedBytes != nil {
						t.Fatal("absent sidecar reported as zero", f)
					}
					continue
				}
				if err != nil || f.State != "present" || f.Bytes == nil || *f.Bytes != info.Size() ||
					f.AllocatedBytes == nil || *f.AllocatedBytes != info.Sys().(*syscall.Stat_t).Blocks*512 {
					t.Fatal("file usage differs from native stat", f, err)
				}
			}
			raw, err := json.Marshal(got)
			if err != nil || strings.Contains(string(raw), path) {
				t.Fatal("private path leaked", err)
			}
		})
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("operation evidence changed", err)
	}
	afterStats, err := s.Stats(ctx)
	if err != nil || afterStats != stats {
		t.Fatal("spool progress changed", err)
	}
	afterHead, ok, err := s.Peek(ctx)
	if err != nil || !ok || !reflect.DeepEqual(head, afterHead) {
		t.Fatal("pending observation changed", err)
	}
	// Cancellation must leave unavailable rather than invented zero bytes.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	got, err := s.InspectStorage(canceled)
	if !errors.Is(err, context.Canceled) || got.Pages != nil || len(got.Files) != 4 {
		t.Fatal("cancellation", got, err)
	}
	for _, f := range got.Files {
		if f.State != "unavailable" || f.Bytes != nil || f.AllocatedBytes != nil {
			t.Fatal("canceled file observation", f)
		}
	}
}

func TestSQLiteStorageFileObservation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "private-file")
	if got, err := observeSQLiteStorageFile(ctx, path, "wal"); err != nil || got.State != "absent" || got.Bytes != nil || got.AllocatedBytes != nil {
		t.Fatal("absent", got, err)
	}
	foreign := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(foreign, []byte("private-content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, path); err != nil {
		t.Fatal(err)
	}
	got, err := observeSQLiteStorageFile(ctx, path, "wal")
	if err == nil || got.State != "nonregular" || got.Bytes != nil || got.AllocatedBytes != nil || strings.Contains(err.Error(), dir) {
		t.Fatal("followed symlink or leaked path", got, err)
	}
}

// A real spool ACK may leave reusable pages without reducing the logical
// database size. Inspection reports both; it does not initiate reclamation.
func TestSQLiteStorageReusablePages(t *testing.T) {
	ctx := context.Background()
	s := openSpool(t, filepath.Join(t.TempDir(), "journal.db"), 1<<20)
	defer s.Close()
	sample := fixtureObservation()
	sample.Reason = strings.Repeat("fixture", 8192)
	stats, lost, err := s.Append(ctx, sample)
	if err != nil || lost {
		t.Fatal("large fixture append", err, lost)
	}
	head, ok, err := s.Peek(ctx)
	if err != nil || !ok {
		t.Fatal("fixture pending head", err)
	}
	before, err := s.InspectStorage(ctx)
	if err != nil || before.Pages == nil {
		t.Fatal("before ACK", err)
	}
	if err := s.Ack(ctx, stats.Stream, head.Sequence); err != nil {
		t.Fatal(err)
	}
	after, err := s.InspectStorage(ctx)
	if err != nil || after.Pages == nil || after.Pages.ReusableBytes <= before.Pages.ReusableBytes ||
		after.Pages.LogicalBytes != before.Pages.LogicalBytes {
		t.Fatal("logical size and reusable pages conflated", before.Pages, after.Pages, err)
	}
	end, err := s.Stats(ctx)
	if err != nil || end.LastSequence != stats.LastSequence || end.QueuedBytes != 0 || end.Stream != stats.Stream || end.Dropped != stats.Dropped {
		t.Fatal("inspection altered durable spool progress", end, err)
	}
}
