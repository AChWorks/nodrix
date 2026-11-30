package agent

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// openOwnedSQLite applies the same private path, exclusive process lock and
// durability contract to the critical journal and the independent telemetry
// spool. Each has its own connection, transactions and schema ownership.
func openOwnedSQLite(path, kind string) (*sql.DB, *os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, nil, errors.New("absolute SQLite path required")
	}
	// The database and lock are in a private daemon-owned directory; no
	// untrusted process can replace the DB or lock during acquisition.
	dir, e := os.Lstat(filepath.Dir(path))
	if e != nil {
		return nil, nil, e
	}
	if !dir.IsDir() || dir.Mode().Perm()&0022 != 0 || dir.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, nil, fmt.Errorf("%s directory is not private and owned", kind)
	}
	for _, p := range []string{path, path + ".lock", path + "-wal", path + "-shm"} {
		if st, e := os.Lstat(p); e == nil {
			if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
				return nil, nil, fmt.Errorf("foreign %s path", kind)
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, nil, e
		}
	}
	fd, e := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, nil, e
	}
	lock := os.NewFile(uintptr(fd), path+".lock")
	if e = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		if kind == "journal" {
			return nil, nil, fmt.Errorf("node executor already active: %w", e)
		}
		return nil, nil, fmt.Errorf("%s already active: %w", kind, e)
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
