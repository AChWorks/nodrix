package agent

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

type SQLitePageStorage struct {
	PageSize      int64 `json:"page_size"`
	PageCount     int64 `json:"page_count"`
	FreelistPages int64 `json:"freelist_pages"`
	LogicalBytes  int64 `json:"logical_bytes"`
	ReusableBytes int64 `json:"reusable_bytes"`
}

type SQLiteFileStorage struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	// Apparent file length and actual allocated blocks are different.
	// Absent or unobservable files have nil sizes, never synthetic zero.
	Bytes          *int64 `json:"bytes,omitempty"`
	AllocatedBytes *int64 `json:"allocated_bytes,omitempty"`
}

type SQLiteStorageUsage struct {
	StartedAt  time.Time           `json:"started_at"`
	FinishedAt time.Time           `json:"finished_at"`
	Category   string              `json:"category"`
	Pages      *SQLitePageStorage  `json:"pages,omitempty"`
	Files      []SQLiteFileStorage `json:"files"`
}

// InspectStorage observes the already-open owned journal, without a new
// SQLite connection or path, checkpoint, vacuum or modification.
func (j *Journal) InspectStorage(ctx context.Context) (SQLiteStorageUsage, error) {
	return inspectSQLiteStorage(ctx, j.db, j.lock, "operational_data")
}

// InspectStorage observes the independent owned telemetry spool. The
// result is storage, not the existing queued-payload byte budget.
func (s *TelemetrySpool) InspectStorage(ctx context.Context) (SQLiteStorageUsage, error) {
	return inspectSQLiteStorage(ctx, s.db, s.lock, "telemetry_history")
}

func inspectSQLiteStorage(ctx context.Context, db *sql.DB, lock *os.File, category string) (out SQLiteStorageUsage, err error) {
	out.StartedAt = time.Now().UTC()
	out.Category = category
	defer func() { out.FinishedAt = time.Now().UTC() }()
	var pages SQLitePageStorage
	// Observe all page counters in one statement on the existing SQLite
	// connection. The logical DB includes reusable pages; neither this
	// nor freelist size predicts actual space reclaimed on disk.
	if e := db.QueryRowContext(ctx, `SELECT page_size,page_count,freelist_count
FROM pragma_page_size(),pragma_page_count(),pragma_freelist_count()`).Scan(&pages.PageSize, &pages.PageCount, &pages.FreelistPages); e != nil {
		err = sqliteFailure("storage.agent.pages", e)
	} else {
		pages.LogicalBytes = pages.PageSize * pages.PageCount
		pages.ReusableBytes = pages.PageSize * pages.FreelistPages
		out.Pages = &pages
	}
	// Only the existing private owned database path and its SQLite
	// sidecars. Never follow a substituted symlink or open arbitrary
	// files. File metadata can change independently of the page read.
	path := strings.TrimSuffix(lock.Name(), ".lock")
	out.Files = []SQLiteFileStorage{}
	for _, member := range []struct{ kind, suffix string }{
		{"database", ""}, {"wal", "-wal"}, {"shm", "-shm"}, {"lock", ".lock"},
	} {
		file, e := observeSQLiteStorageFile(ctx, path+member.suffix, member.kind)
		out.Files = append(out.Files, file)
		err = errors.Join(err, e)
	}
	return out, err
}

func observeSQLiteStorageFile(ctx context.Context, path, kind string) (out SQLiteFileStorage, err error) {
	out.Kind = kind
	out.State = "unavailable"
	if e := ctx.Err(); e != nil {
		return out, diagnostic.Wrap("storage.agent.file", e)
	}
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		out.State = "absent"
		return out, nil
	}
	if e != nil {
		return out, diagnostic.Wrap("storage.agent.stat_file", e)
	}
	if !info.Mode().IsRegular() {
		out.State = "nonregular"
		return out, diagnostic.Known("storage.agent.stat_file", "validation", errors.New("SQLite storage member is not a regular file"))
	}
	bytes := info.Size()
	out.State = "present"
	out.Bytes = &bytes
	// Linux reports st_blocks in units of 512 bytes, not st_blksize.
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		allocated := st.Blocks * 512
		out.AllocatedBytes = &allocated
	}
	return out, nil
}
