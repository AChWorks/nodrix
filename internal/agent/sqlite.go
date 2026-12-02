package agent

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"modernc.org/sqlite"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// lockOwnedSQLite shares the existing owned-path and exclusive process lock
// contract between runtime startup and offline native recovery.
func lockOwnedSQLite(path, kind string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute SQLite path required")
	}
	// The database and lock are in a private daemon-owned directory; no
	// untrusted process can replace the DB or lock during acquisition.
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil {
		return nil, e
	}
	if !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("%s directory is not private and owned", kind)
	}
	for _, p := range []string{path, path + ".lock", path + "-wal", path + "-shm"} {
		if st, e := os.Lstat(p); e == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return nil, fmt.Errorf("foreign %s path", kind)
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, e
		}
	}
	fd, e := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		if kind == "journal" {
			return nil, fmt.Errorf("node executor already active: %w", e)
		}
		return nil, fmt.Errorf("%s already active: %w", kind, e)
	}
	return lock, nil
}

// Each runtime database has its own connection, durability and schema ownership.
func openOwnedSQLite(path, kind string) (*sql.DB, *os.File, error) {
	lock, e := lockOwnedSQLite(path, kind)
	if e != nil {
		return nil, nil, e
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Add("_pragma", "busy_timeout(5000)")
	// For a telemetry path, do not change an existing database's journal
	// mode before its telemetry schema and identity have been verified.
	if kind == "journal" {
		q.Add("_pragma", "journal_mode(WAL)")
	}
	q.Add("_pragma", "synchronous(FULL)")
	q.Add("_pragma", "foreign_keys(ON)")
	u.RawQuery = q.Encode()
	db, e := sql.Open("sqlite", u.String())
	if e != nil {
		lock.Close()
		return nil, nil, e
	}
	db.SetMaxOpenConns(1)
	return db, lock, nil
}

// sqliteFailure retains the driver's typed cause and its documented result
// code, without copying potentially value-bearing SQL error text to logs.
func sqliteFailure(stage string, err error) error {
	if err == nil {
		return nil
	}
	var dbErr *sqlite.Error
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && errors.As(err, &dbErr) {
		code := dbErr.Code()
		reason := sqlite.ErrorCodeString[code]
		if reason == "" {
			reason = sqlite.ErrorCodeString[code&0xff] // primary SQLite result code
		}
		if reason == "" {
			reason = "SQLite operation failed"
		}
		return diagnostic.WithDetail(stage, "sqlite", fmt.Sprintf("%s (SQLite result code %d)", reason, code), err)
	}
	return diagnostic.Wrap(stage, err)
}
