package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"golang.org/x/sys/unix"
)

// CandidateConfigMember is not an original bundle member. It is a private
// proposed deployment configuration, not an installed or activated one.
const CandidateConfigMember = "controller.candidate.json"

// ConfigPreparation is owned by the caller's configuration schema. It
// receives verified original configuration and the explicit final local
// staging path, and may produce a separate proposed configuration. It must
// not install or start a service, access a database, or alter original files.
type ConfigPreparation func(original []byte, directory string) ([]byte, error)

// Stage verifies a trusted local bundle and copies its exact known payload
// members to a private directory, plus a semantically identical manifest.
// Optional preparation runs only after all bytes and material are verified.
// No source member path or archived deployment path selects an output
// location. The caller selects a trusted destination parent. No existing
// destination is replaced, and no Controller/restore is executed.
//
// Publication is a single no-replace rename. Failed verification or
// preparation removes the unpublished staging directory. A crash may leave
// a private .partial directory; a parent-sync failure after rename retains
// the published directory and returns publication_uncertain.
func Stage(ctx context.Context, archive, destination string, prepare ConfigPreparation) (manifest Manifest, err error) {
	var m Manifest
	published, err := publishPrivateStage(ctx, destination, func(stage *os.Root, final string) error {
		if err := stage.Mkdir("tls", 0700); err != nil {
			return diagnostic.Wrap("recovery.stage_tls_directory", err)
		}
		verified, material, err := verifyArchive(ctx, archive, stage)
		if err != nil {
			return err
		}
		m = verified
		if err := writeStageFile(stage, ManifestMember, func(w io.Writer) error {
			return json.NewEncoder(&ctxWriter{ctx: ctx, w: w}).Encode(m)
		}); err != nil {
			return diagnostic.Wrap("recovery.stage_manifest", err)
		}
		if prepare != nil {
			if err := ctx.Err(); err != nil {
				return diagnostic.Wrap("recovery.stage_prepare", err)
			}
			candidate, err := prepare(material.Config, final)
			if err != nil {
				return diagnostic.Wrap("recovery.stage_prepare", err)
			}
			if len(candidate) == 0 {
				return invalid("stage_prepare", "empty proposed configuration")
			}
			if err := writeStageFile(stage, CandidateConfigMember, func(w io.Writer) error {
				_, err := (&ctxWriter{ctx: ctx, w: w}).Write(candidate)
				return err
			}); err != nil {
				return diagnostic.Wrap("recovery.stage_candidate", err)
			}
		}
		if err := syncStageDirectory(stage, "tls"); err != nil {
			return diagnostic.Wrap("recovery.stage_sync_directory", err)
		}
		return nil
	})
	if !published {
		return Manifest{}, err
	}
	return m, err
}

// publishPrivateStage owns only the directory it creates. All files
// and child directories must be synced by prepare before it returns.
// The final directory is never visible with partially prepared content.
// Keep the published flag on uncertain parent durability.
func publishPrivateStage(ctx context.Context, destination string, prepare func(*os.Root, string) error) (published bool, err error) {
	if destination == "" {
		return false, invalid("stage", "explicit staging destination required")
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap("recovery.stage", err)
	}
	destination, err = filepath.Abs(destination)
	if err != nil {
		return false, diagnostic.Wrap("recovery.stage_path", err)
	}
	parent, err := os.OpenRoot(filepath.Dir(destination))
	if err != nil {
		return false, diagnostic.Wrap("recovery.stage_parent", err)
	}
	defer parent.Close()
	directory, err := parent.Open(".")
	if err != nil {
		return false, diagnostic.Wrap("recovery.stage_parent_directory", err)
	}
	defer directory.Close()
	final := filepath.Base(destination)
	if _, err := parent.Lstat(final); err == nil {
		return false, diagnostic.Wrap("recovery.stage_exists", os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, diagnostic.Wrap("recovery.stage_destination", err)
	}
	tmp := ".nodrix-restore-" + diagnostic.NewRequestID() + ".partial"
	if err := parent.Mkdir(tmp, 0700); err != nil {
		return false, diagnostic.Wrap("recovery.stage_create", err)
	}
	defer func() {
		if !published {
			if cleanup := parent.RemoveAll(tmp); cleanup != nil {
				err = errors.Join(err, diagnostic.Wrap("recovery.stage_cleanup", cleanup))
			}
		}
	}()
	stage, err := parent.OpenRoot(tmp)
	if err != nil {
		return false, diagnostic.Wrap("recovery.stage_open", err)
	}
	defer stage.Close()
	if err := prepare(stage, destination); err != nil {
		return false, err
	}
	if err := syncStageDirectory(stage, "."); err != nil {
		return false, diagnostic.Wrap("recovery.stage_sync_directory", err)
	}
	if err := ctx.Err(); err != nil {
		return false, diagnostic.Wrap("recovery.stage_before_publication", err)
	}
	fd := int(directory.Fd())
	if err := unix.Renameat2(fd, tmp, fd, final, unix.RENAME_NOREPLACE); err != nil {
		return false, diagnostic.Wrap("recovery.stage_publish", err)
	}
	published = true
	if err := directory.Sync(); err != nil {
		return true, diagnostic.WithDetail("recovery.stage_sync_parent", "publication_uncertain", "staging directory published; parent durability unconfirmed; inspect before retrying", err)
	}
	return true, nil
}

// Both the database stream and small members use exclusive private files,
// and are synced and closed before a staged directory can be published.
func writeStageFile(root *os.Root, name string, write func(io.Writer) error) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := write(f); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func syncStageDirectory(root *os.Root, name string) error {
	d, err := root.Open(name)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
