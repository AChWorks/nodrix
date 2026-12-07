package recovery

import (
	"context"
	"encoding/json"
	"io"
	"os"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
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

func publishPrivateStage(ctx context.Context, destination string, prepare func(*os.Root, string) error) (bool, error) {
	return privatefs.Publish(ctx, destination, "recovery.stage", ".nodrix-restore-", prepare)
}
func writeStageFile(root *os.Root, name string, write func(io.Writer) error) error {
	return privatefs.WriteFile(root, name, 0600, write)
}
func syncStageDirectory(root *os.Root, name string) error {
	return privatefs.SyncDirectory(root, name)
}
