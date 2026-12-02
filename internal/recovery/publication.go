package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// publishRecoveryFile owns one same-directory private staging file.
// The writer may verify using the same opened descriptor. The final
// file is published atomically without replacement only after write,
// sync, close and cancellation checks. A post-publication error retains
// the artifact and reports the uncertain durability/cleanup boundary.
func publishRecoveryFile(ctx context.Context, destination string, write func(*os.File) error) (published bool, err error) {
	if destination == "" {
		return false, invalid("destination", "explicit recovery destination required")
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap("recovery.create", err)
	}
	dir := filepath.Dir(destination)
	// Use the actual opened directory for publication and sync. Root-relative
	// paths keep staging and the final name in the same directory.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false, diagnostic.Wrap("recovery.open_destination", err)
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return false, diagnostic.Wrap("recovery.open_destination_directory", err)
	}
	defer directory.Close()
	final := filepath.Base(destination)
	if _, err := root.Lstat(final); err == nil {
		return false, diagnostic.Wrap("recovery.destination_exists", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, diagnostic.Wrap("recovery.inspect_destination", err)
	}
	tmp := ".nodrix-recovery-" + diagnostic.NewRequestID() + ".partial"
	f, err := root.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false, diagnostic.Wrap("recovery.create_staging", err)
	}
	defer func() {
		f.Close()
		if cleanup := root.Remove(tmp); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, diagnostic.Wrap("recovery.remove_staging", cleanup))
		}
	}()
	if err := write(f); err != nil {
		return false, err
	}
	if err := f.Sync(); err != nil {
		return false, diagnostic.Wrap("recovery.sync_archive", err)
	}
	if err := f.Close(); err != nil {
		return false, diagnostic.Wrap("recovery.close_archive", err)
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap("recovery.before_publication", err)
	}
	// A hard link in the same directory atomically publishes without
	// replacing an existing backup, even under concurrent creation.
	if err := root.Link(tmp, final); err != nil {
		return false, diagnostic.Wrap("recovery.publish", err)
	}
	if err := root.Remove(tmp); err != nil {
		return true, diagnostic.WithDetail("recovery.remove_published_staging", "publication_uncertain", "backup name published; staging cleanup failed; inspect before retrying", err)
	}
	if err := directory.Sync(); err != nil {
		return true, diagnostic.WithDetail("recovery.sync_destination", "publication_uncertain", "backup name published; directory durability unconfirmed; inspect before retrying", err)
	}
	return true, nil
}
