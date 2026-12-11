package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
)

// A process-private input cache, never a runtime adapter, installation
// receipt or authority to activate a Link. Both preview and admitted native
// installation reuse exactly the same authenticated release bytes.
type managedSTLInput struct {
	work, archiveName string
	release           deployment.ReleaseExecutable
	input, preview    deployment.Staged
}

func (i *managedSTLInput) archivePath() string {
	return filepath.Join(i.input.Directory, i.archiveName)
}

func (i *managedSTLInput) verify(ctx context.Context) error {
	if err := deployment.InspectStage(ctx, i.input.Directory, i.input.Selection); err != nil {
		return err
	}
	return deployment.InspectStage(ctx, i.preview.Directory, i.preview.Selection)
}

func stageManagedSTLInput(ctx context.Context, parent string, src managedEngineSource) (out *managedSTLInput, err error) {
	if err = ensureManagedDirectory(parent, 0700); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(parent, ".stl-input-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(work))
		}
	}()
	name := nativeSTLArchiveName(src.Release.Version, src.Release.OS, src.Release.Arch)
	binary := "stl_" + src.Release.Version + "_" + src.Release.OS + "_" + src.Release.Arch
	r, input, err := deployment.StageReleaseArchiveInput(ctx, filepath.Join(work, "input"), name, deployment.ReleaseArchivePlan{
		Release: &src.Release, Sources: src.Sources, Members: []deployment.ArchiveMemberSelection{{Name: binary}},
	}, nil)
	if err != nil {
		return nil, err
	}
	if !input.Durable || r.Archive == nil || *r.Archive != src.Release || len(r.Members) != 1 {
		return nil, errors.New("selected STL release input not durably verified")
	}
	preview, err := deployment.Stage(ctx, filepath.Join(work, "preview"), deployment.Selection{
		Component: "stl", Version: src.Release.Version, Members: []deployment.Member{{Name: "stl", Identity: r.Members[0].Identity, Executable: true}},
	}, map[string]string{"stl": filepath.Join(input.Directory, "member-0")})
	if err != nil {
		return nil, err
	}
	if !preview.Durable {
		return nil, errors.New("selected STL preview executable not durably staged")
	}
	return &managedSTLInput{work: work, archiveName: name, release: src.Release, input: input, preview: preview}, nil
}

// Only one local verified bundle selection is needed. The lock covers its
// actual consumer lifetime, not just publication, so it cannot be removed
// while preview or native preparation reads it.
func (m *managedEngineRuntime) withSTLInput(ctx context.Context, use func(*managedSTLInput) error) error {
	m.stlMu.Lock()
	defer m.stlMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := m.source("stl")
	if err != nil {
		return err
	}
	if m.stlInput != nil && m.stlInput.release != src.Release {
		if err = os.RemoveAll(m.stlInput.work); err != nil {
			return err
		}
		m.stlInput = nil
	}
	if m.stlInput == nil {
		m.stlInput, err = stageManagedSTLInput(ctx, filepath.Dir(m.dir), src)
		if err != nil {
			return err
		}
	}
	if err = m.stlInput.verify(ctx); err != nil {
		return err
	}
	return use(m.stlInput)
}

// First install and legacy helper preparation share the same verified
// input lifetime. An installed digest only selects the previous default
// when no explicit source overrides it; it never changes the Core.
func (m *managedEngineRuntime) withSTLInstallSource(ctx context.Context, installedDigest string, use func(managedEngineSource) error) error {
	m.stlMu.Lock()
	defer m.stlMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	src, err := m.stlInstallSource(installedDigest)
	if err != nil {
		return err
	}
	if m.stlInput != nil && m.stlInput.release == src.Release {
		if err = deployment.InspectStage(ctx, m.stlInput.input.Directory, m.stlInput.input.Selection); err != nil {
			return err
		}
		src.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: m.stlInput.archivePath()}}
	}
	return use(src)
}

func (m *managedEngineRuntime) closeSTLInput() {
	m.stlMu.Lock()
	defer m.stlMu.Unlock()
	if m.stlInput != nil {
		// Only the invocation-owned staging directory is disposable.
		if err := os.RemoveAll(m.stlInput.work); err != nil {
			// The private stage remains available to the local operator.
			return
		}
		m.stlInput = nil
	}
}

// Receiver-only preview never calls an installer, package manager, native
// unit, import or Ensure. The same existing typed native parser validates
// the authenticated original. A later ordinary ensure independently
// admits and verifies native import with its configured provider.
func (m *managedEngineRuntime) previewHandoff(ctx context.Context, mode, id string, data []byte) error {
	path, identity, err := managedExecutable(ctx, "stl")
	if err == nil {
		return (engine.STL{Binary: path, Digest: identity.SHA256}).ValidateProtectedHandoff(ctx, mode, id, data)
	}
	if !errors.Is(err, exec.ErrNotFound) {
		return err
	}
	return m.withSTLInput(ctx, func(input *managedSTLInput) error {
		member := input.preview.Selection.Members[0]
		return (engine.STL{Binary: filepath.Join(input.preview.Directory, member.Name), Digest: member.SHA256}).ValidateProtectedHandoff(ctx, mode, id, data)
	})
}
