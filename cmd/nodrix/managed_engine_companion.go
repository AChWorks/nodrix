package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Only the two optional provider-native companions have this contract.
// No user-supplied command, installer path, or source enters from a resource.
type stlCompanionSelection struct {
	component, action, binary, record string
}

func selectedSTLCompanion(mode string) (stlCompanionSelection, bool) {
	switch mode {
	case protocol.STLModeWSS:
		return stlCompanionSelection{"stl-wss", "companion-wss", "wstunnel", "wss-companion-record"}, true
	case protocol.STLModeQUIC:
		return stlCompanionSelection{"stl-quic", "companion-quic", "hysteria", "quic-companion-record"}, true
	default:
		return stlCompanionSelection{}, false
	}
}

func (s stlCompanionSelection) assetName(release deployment.ReleaseExecutable) (string, error) {
	if release.Component != s.component || release.OS != runtime.GOOS || release.Arch != runtime.GOARCH {
		return "", errors.New("companion source differs from selected native component or platform")
	}
	switch s.component {
	case "stl-wss":
		version := strings.TrimPrefix(release.Version, "v")
		if version == "" || strings.ContainsAny(version, "/\\\x00") {
			return "", errors.New("invalid selected WSS asset version")
		}
		return "wstunnel_" + version + "_linux_" + release.Arch + ".tar.gz", nil
	case "stl-quic":
		return "hysteria-linux-" + release.Arch, nil
	}
	return "", errors.New("unknown selected native companion")
}

// Absence, not an unsuccessful compatibility check, permits acquisition.
// Existing/partial/foreign files are not changed here. The selected native
// provider still owns compatibility and runtime admission.
func (s stlCompanionSelection) absent(prefix string) (bool, error) {
	for _, path := range []string{filepath.Join(prefix, "libexec/stl", s.binary), filepath.Join(prefix, "lib/simple-tun-link", s.record)} {
		if _, err := os.Lstat(path); err == nil {
			return false, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("observe selected STL companion: %w", err)
		}
	}
	return true, nil
}

func (m *managedEngineRuntime) withNativeSTLBundle(ctx context.Context, use func(deployment.Staged) error) error {
	return m.withSTLInstallSource(ctx, func(src managedEngineSource) error {
		return m.withSelectedSTLBundle(ctx, src, use)
	})
}

func (m *managedEngineRuntime) withSelectedSTLBundle(ctx context.Context, src managedEngineSource, use func(deployment.Staged) error) error {
	parent := filepath.Dir(m.dir)
	if err := ensureManagedDirectory(parent, 0700); err != nil {
		return err
	}
	work, err := os.MkdirTemp(parent, ".stl-native-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	bundle, err := prepareSTLRelease(ctx, localSTLReleasePlan{
		Directory: filepath.Join(work, "input"), BundleDirectory: filepath.Join(work, "bundle"),
		ArchiveName: nativeSTLArchiveName(src.Release.Version, src.Release.OS, src.Release.Arch), Release: &src.Release, Sources: src.Sources,
	}, io.Discard)
	if err != nil {
		return err
	}
	return use(bundle.Bundle)
}

// The exact installer bundle must match the installed core. Never upgrade
// or replace an existing core solely because a companion is missing.
func (m *managedEngineRuntime) prepareSTLCompanionFromBundle(ctx context.Context, mode, prefix string, bundle deployment.Staged) error {
	s, ok := selectedSTLCompanion(mode)
	if !ok {
		return nil
	}
	absent, err := s.absent(prefix)
	if err != nil || !absent {
		return err
	}
	if err = inspectNativeSTLBundle(ctx, bundle.Directory, bundle.Selection); err != nil {
		return err
	}
	core, err := observeNativeSTLCore(ctx, filepath.Join(prefix, "bin", "stl"))
	if err != nil {
		return err
	}
	name := "stl_" + bundle.Selection.Version + "_" + runtime.GOOS + "_" + runtime.GOARCH
	if core != memberIdentity(bundle.Selection, name) {
		return errors.New("selected STL companion installer does not match the installed core; select the exact existing core release source without upgrading it")
	}
	src, err := m.source(s.component)
	if err != nil {
		return err
	}
	asset, err := s.assetName(src.Release)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(filepath.Dir(bundle.Directory), ".stl-companion-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	staged, _, err := deployment.StageReleaseInput(ctx, filepath.Join(work, "input"), asset, src.Release, src.Sources, nil)
	if err != nil {
		return fmt.Errorf("acquire selected STL companion: %w", err)
	}
	if !staged.Durable {
		return errors.New("native companion input publication unconfirmed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	_, err = applyLocalSTLNative(context.WithoutCancel(ctx), localSTLNativePlan{
		Directory: bundle.Directory, Selection: bundle.Selection, Operation: s.action, Prefix: prefix,
		Companion: &localSTLCompanion{Path: filepath.Join(staged.Directory, asset), Identity: src.Release.Identity},
	}, io.Discard)
	return err
}

// A protected local/mirror override supplies the exact native-pinned asset
// through STL's canonical local input. Stage using the existing acquisition
// contract, publish without replacement, and let STL verify the retained
// source and perform the only installation. The public asset may be reused
// by either native surface; never delete or overwrite another owner's input.
func stageSTLLocalCompanion(ctx context.Context, directory string, input engine.STLCompanionInput, src managedEngineSource) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if input.Asset == "" || input.Asset == "." || input.Asset == ".." || strings.ContainsAny(input.Asset, "/\\\x00") ||
		src.Release.Identity.Bytes <= 0 || src.Release.Identity.SHA256 != input.SHA256 || !protocol.ValidDigest(input.SHA256) {
		return errors.New("configured companion source does not match the selected native asset identity")
	}
	if err := ensureManagedDirectory(directory, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0700 {
		return errors.New("STL local input directory must use the native 0700 mode")
	}
	destination := filepath.Join(directory, input.Asset)
	if _, err = os.Lstat(destination); err == nil {
		// STL owns exact source verification, including ownership/mode,
		// link count and digest. Preserve an existing canonical input.
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	work, err := os.MkdirTemp(directory, ".nodrix-companion-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	staged, _, err := deployment.StageReleaseInput(ctx, filepath.Join(work, "input"), input.Asset, src.Release, src.Sources, nil)
	if err != nil {
		return err
	}
	if !staged.Durable {
		return errors.New("native companion input publication unconfirmed")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, filepath.Join(staged.Directory, input.Asset), unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); errors.Is(err, os.ErrExist) {
		return nil // concurrent publication; STL rechecks the exact input
	} else if err != nil {
		return err
	}
	d, err := os.Open(directory)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

func (m *managedEngineRuntime) prepareSTLMode(ctx context.Context, s engine.STL, mode string) error {
	selection, companion := selectedSTLCompanion(mode)
	var local func(context.Context, engine.STLCompanionInput) error
	if companion {
		src, selected, sourceErr := m.selectedSource(selection.component)
		if selected || sourceErr != nil {
			// A source is needed only for a missing helper. An invalid
			// acquisition selection must not prevent reuse of an already
			// admitted native helper or silently switch to online.
			local = func(ctx context.Context, input engine.STLCompanionInput) error {
				if sourceErr != nil {
					return sourceErr
				}
				return stageSTLLocalCompanion(ctx, "/root/stl", input, src)
			}
		}
	}
	unified, err := s.PrepareProviderMode(ctx, mode, local)
	if err != nil || unified || !companion {
		return err
	}
	// Only older installed providers without the shared preparation
	// capability use the existing exact-core installer contract.
	const prefix = "/usr/local"
	absent, err := selection.absent(prefix)
	if err != nil || !absent {
		return err
	}
	if s.Binary != filepath.Join(prefix, "bin", "stl") {
		return errors.New("selected STL installation lacks the companion; use its own compatible native installation source")
	}
	src, selected, err := m.selectedSource("stl")
	if err != nil {
		return err
	}
	if !selected {
		if previous, ok := previousManagedSTLSource(runtime.GOOS, runtime.GOARCH, s.Digest); ok {
			src = previous
		} else {
			src, err = initialManagedEngineSource("stl", runtime.GOOS, runtime.GOARCH)
			if err != nil {
				return err
			}
		}
	}
	return m.withSelectedSTLBundle(ctx, src, func(bundle deployment.Staged) error {
		return m.prepareSTLCompanionFromBundle(ctx, mode, prefix, bundle)
	})
}
