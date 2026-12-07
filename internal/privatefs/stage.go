// Package privatefs owns the shared private no-replace staging transaction.
// It does not define the contents, authority or verification policy.
package privatefs

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"golang.org/x/sys/unix"
)

// Publish owns only the directory it creates. All files
// and child directories must be synced by prepare before it returns.
// The final directory is never visible with partially prepared content.
// Keep the published flag on uncertain parent durability.
func Publish(ctx context.Context, destination, scope, prefix string, prepare func(*os.Root, string) error) (published bool, err error) {
	if destination == "" {
		return false, diagnostic.Known(scope, "validation", errors.New("explicit staging destination required"))
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap(scope, err)
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return false, diagnostic.Wrap(scope+"_path", err)
	}
	parent, err := os.OpenRoot(filepath.Dir(destination))
	if err != nil {
		return false, diagnostic.Wrap(scope+"_parent", err)
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return false, diagnostic.Wrap(scope+"_parent_directory", err)
	}
	defer directory.Close()
	final := filepath.Base(destination)
	if _, err := parent.Lstat(final); err == nil {
		return false, diagnostic.Wrap(scope+"_exists", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, diagnostic.Wrap(scope+"_destination", err)
	}
	tmp := prefix + diagnostic.NewRequestID() + ".partial"
	if err := parent.Mkdir(tmp, 0700); err != nil {
		return false, diagnostic.Wrap(scope+"_create", err)
	}
	defer func() {
		if !published {
			if cleanup := parent.RemoveAll(tmp); cleanup != nil {
				err = errors.Join(err, diagnostic.Wrap(scope+"_cleanup", cleanup))
			}
		}
	}()
	stage, err := parent.OpenRoot(tmp)
	if err != nil {
		return false, diagnostic.Wrap(scope+"_open", err)
	}
	defer stage.Close()
	if err := prepare(stage, destination); err != nil {
		return false, err
	}
	if err := SyncDirectory(stage, "."); err != nil {
		return false, diagnostic.Wrap(scope+"_sync_directory", err)
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap(scope+"_before_publication", err)
	}
	fd := int(directory.Fd())
	if err := unix.Renameat2(fd, tmp, fd, final, unix.RENAME_NOREPLACE); err != nil {
		return false, diagnostic.Wrap(scope+"_publish", err)
	}
	published = true
	if err := directory.Sync(); err != nil {
		return true, diagnostic.WithDetail(scope+"_sync_parent", "publication_uncertain", "staging directory published; parent durability unconfirmed; inspect before retrying", err)
	}
	return true, nil
}

// Staged members use exclusive private files,
// and are synced and closed before a staged directory can be published.
func WriteFile(root *os.Root, name string, mode os.FileMode, write func(io.Writer) error) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func SyncDirectory(root *os.Root, name string) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
