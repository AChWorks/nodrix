package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The selected archive is verified once by the shared acquisition path.
// The authenticated provider script, not NODRIX, owns its native bundle
// format, installation record, maintenance lock, package/companion rules
// and native compatibility decisions.
type localSTLReleasePlan struct {
	Directory       string                         `json:"directory"`
	BundleDirectory string                         `json:"bundle_directory"`
	ArchiveName     string                         `json:"archive_name"`
	Release         *deployment.ReleaseExecutable  `json:"release,omitempty"`
	Sources         []deployment.ArtifactSource    `json:"sources,omitempty"`
	ReleaseInstall  *deployment.ReleaseInstallPlan `json:"release_install,omitempty"`
	SourceTimeout   duration                       `json:"source_timeout,omitempty"`
}

type localSTLReleaseResult struct {
	Archive deployment.ReleaseArchiveResult `json:"archive"`
	Input   deployment.Staged               `json:"input"`
	Bundle  deployment.Staged               `json:"bundle"`
}

func stlDeploymentError(class, detail string) error {
	return diagnostic.Known("deployment.native_stl", class, errors.New(detail))
}

// The native CLI is invoked with the exact fixed operation and literal
// operands. No arbitrary command, shell source expression, network
// management request, Agent restart or automatic retry is accepted here.
func runSTLInstaller(ctx context.Context, script string, stdout, stderr io.Writer, args ...string) error {
	cmd := exec.CommandContext(ctx, "/bin/bash", append([]string{script}, args...)...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	// Preserve operator-native environment (including package proxy settings).
	// The provider installer owns its own PATH and native transaction.
	if err := cmd.Run(); err != nil {
		return diagnostic.WithDetail("deployment.native_stl_installer", "native_failure", "native STL operation did not complete successfully; inspect its diagnostic and reconcile before retry", err)
	}
	return ctx.Err()
}

func nativeSTLArchiveName(version, osName, arch string) string {
	return "stl_" + version + "_" + osName + "_" + arch + "_local-install.tar.gz"
}

func prepareSTLRelease(ctx context.Context, p localSTLReleasePlan, nativeLog io.Writer) (out localSTLReleaseResult, err error) {
	if (p.Release == nil) == (p.ReleaseInstall == nil) || p.SourceTimeout < 0 {
		return out, stlDeploymentError("validation", "select one exact STL release source")
	}
	var component, version, osName, arch string
	if p.Release != nil {
		component, version, osName, arch = p.Release.Component, p.Release.Version, p.Release.OS, p.Release.Arch
	} else {
		r := p.ReleaseInstall.Request
		component, version, osName, arch = r.Component, r.Version, r.OS, r.Arch
	}
	if component != "stl" || version == "" || osName != runtime.GOOS || arch != runtime.GOARCH ||
		p.ArchiveName != nativeSTLArchiveName(version, osName, arch) || filepath.Base(p.ArchiveName) != p.ArchiveName {
		return out, stlDeploymentError("validation", "select the native STL local-install asset for this release and host platform")
	}
	// Reject an occupied/invalid destination before acquiring input.
	// Both publications have independent exact, no-replace identities.
	if !filepath.IsAbs(p.BundleDirectory) || filepath.Clean(p.BundleDirectory) != p.BundleDirectory ||
		p.BundleDirectory == "/" || p.BundleDirectory == p.Directory {
		return out, stlDeploymentError("validation", "select a distinct new absolute bundle directory")
	}
	if err = deployment.TrustedInstallDirectory(filepath.Dir(p.BundleDirectory)); err != nil {
		return out, err
	}
	if _, err = os.Lstat(p.BundleDirectory); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			err = os.ErrExist
		}
		return out, diagnostic.Wrap("deployment.stl_bundle_destination", err)
	}
	var client *http.Client
	if p.SourceTimeout > 0 {
		client = &http.Client{Timeout: time.Duration(p.SourceTimeout)}
	}
	out.Archive, out.Input, err = deployment.StageReleaseArchiveInput(ctx, p.Directory, p.ArchiveName, deployment.ReleaseArchivePlan{
		Release: p.Release, Sources: p.Sources, ReleaseInstall: p.ReleaseInstall,
		Members: []deployment.ArchiveMemberSelection{{Name: "install.sh"}},
	}, client)
	if err != nil {
		return out, err
	}
	if err = deployment.InspectStage(ctx, out.Input.Directory, out.Input.Selection); err != nil {
		return out, err
	}
	// Call native unpack inside a private no-replace publication. Native
	// unpack makes and verifies its own fresh destination; it handles the
	// complete format and native checksums, not our member extractor.
	var selection deployment.Selection
	published, err := privatefs.Publish(ctx, p.BundleDirectory, "deployment.stl_bundle", ".nodrix-stl-bundle-", func(root *os.Root, _ string) error {
		dir := filepath.Join(root.Name(), "native")
		if err := runSTLInstaller(ctx, filepath.Join(p.Directory, "member-0"), nativeLog, nativeLog, "unpack",
			"--archive", filepath.Join(p.Directory, p.ArchiveName), "--destination", dir, "--sha256", out.Archive.Archive.Identity.SHA256); err != nil {
			return err
		}
		var err error
		selection, err = observeNativeSTLBundle(ctx, dir, version)
		if err != nil {
			return err
		}
		// A verified member from the same exact archive must agree with
		// the native extraction. Do not infer another installer identity.
		if memberIdentity(selection, "install.sh") != out.Archive.Members[0].Identity {
			return stlDeploymentError("integrity", "native unpack installer identity differs from selected archive member")
		}
		// Move only the files enumerated by the native unpack result
		// into the outer publication, retaining native names and modes.
		for _, m := range selection.Members {
			if err = root.Rename(filepath.Join("native", m.Name), m.Name); err != nil {
				return err
			}
			f, e := root.Open(m.Name)
			if e != nil {
				return e
			}
			if e = errors.Join(f.Sync(), f.Close()); e != nil {
				return e
			}
		}
		return root.Remove("native")
	})
	if published {
		out.Bundle = deployment.Staged{Directory: p.BundleDirectory, Selection: selection, Published: true, Durable: err == nil}
	}
	return out, err
}

func memberIdentity(s deployment.Selection, name string) artifact.Identity {
	for _, m := range s.Members {
		if m.Name == name {
			return m.Identity
		}
	}
	return artifact.Identity{}
}

func observeNativeSTLBundle(ctx context.Context, directory, version string) (deployment.Selection, error) {
	s := deployment.Selection{Component: "stl", Version: version}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return s, err
	}
	for _, e := range entries {
		f, err := openConfig(filepath.Join(directory, e.Name()))
		if err != nil {
			return s, err
		}
		st, err := f.Stat()
		var id artifact.Identity
		if err == nil {
			id, err = artifact.Hash(ctx, f)
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return s, err
		}
		s.Members = append(s.Members, deployment.Member{Name: e.Name(), Identity: id, Executable: st.Mode().Perm()&0100 != 0})
	}
	if err = inspectNativeSTLBundle(ctx, directory, s); err != nil {
		return s, err
	}
	return s, nil
}

func inspectNativeSTLBundle(ctx context.Context, directory string, s deployment.Selection) error {
	binary := "stl_" + s.Version + "_" + runtime.GOOS + "_" + runtime.GOARCH
	if s.Component != "stl" || s.Version == "" || memberIdentity(s, "install.sh").Bytes <= 0 || memberIdentity(s, binary).Bytes <= 0 {
		return stlDeploymentError("validation", "select the exact native STL bundle and its installer/executable identities")
	}
	if err := deployment.TrustedInstallDirectory(directory); err != nil {
		return err
	}
	return deployment.InspectStage(ctx, directory, s)
}

// This local operator plan does not grant network authority. A selected
// native install/update must be coordinated with all shared State readers
// and writers and their recovery before apply, through the existing
// Agent deployment workflow. No implicit Agent or Link effect follows.
type localSTLNativePlan struct {
	Directory             string               `json:"directory"`
	Selection             deployment.Selection `json:"selection"`
	Operation             string               `json:"operation"`
	Prefix                string               `json:"prefix,omitempty"`
	Backends              string               `json:"backends,omitempty"`
	ExpectedMissing       *string              `json:"expected_missing,omitempty"`
	ExpectedAPTPlanSHA256 string               `json:"expected_apt_plan_sha256,omitempty"`
	Companion             *localSTLCompanion   `json:"companion,omitempty"`
}

type localSTLCompanion struct {
	Path     string            `json:"path"`
	Identity artifact.Identity `json:"identity"`
}

type localSTLNativeResult struct {
	Operation    string            `json:"operation"`
	State        string            `json:"state"`
	Requirements string            `json:"requirements,omitempty"`
	Binary       string            `json:"binary,omitempty"`
	Identity     artifact.Identity `json:"identity,omitzero"`
}

func nativeSTLArguments(p localSTLNativePlan) ([]string, error) {
	if strings.ContainsRune(p.Backends, 0) || p.ExpectedMissing != nil && strings.ContainsRune(*p.ExpectedMissing, 0) {
		return nil, stlDeploymentError("validation", "invalid native backend selection")
	}
	other := p.ExpectedMissing != nil || p.ExpectedAPTPlanSHA256 != ""
	if p.Operation == "requirements" {
		if p.Prefix != "" || other || p.Companion != nil {
			return nil, stlDeploymentError("validation", "requirements observes only the native backend selection")
		}
		args := []string{"requirements"}
		if p.Backends != "" {
			args = append(args, "--backends", p.Backends)
		}
		return args, nil
	}
	if !filepath.IsAbs(p.Prefix) || filepath.Clean(p.Prefix) != p.Prefix || p.Prefix == "/" {
		return nil, stlDeploymentError("validation", "select the exact native installation prefix")
	}
	args := []string{p.Operation, "--prefix", p.Prefix}
	switch p.Operation {
	case "install", "update":
		if other || p.Companion != nil {
			return nil, stlDeploymentError("validation", "installation selects a native release bundle")
		}
		args = append(args, "--bundle", p.Directory)
	case "prepare":
		if p.Backends == "" || p.ExpectedMissing == nil || !protocol.ValidDigest(p.ExpectedAPTPlanSHA256) || p.Companion != nil {
			return nil, stlDeploymentError("validation", "select native requirements and exact accepted package plan")
		}
		args = append(args, "--expected-missing", *p.ExpectedMissing, "--expected-apt-plan-sha256", p.ExpectedAPTPlanSHA256)
	case "companion-wss", "companion-quic":
		if p.Backends != "" || other || p.Companion == nil || !filepath.IsAbs(p.Companion.Path) ||
			p.Companion.Identity.Bytes <= 0 || !protocol.ValidDigest(p.Companion.Identity.SHA256) {
			return nil, stlDeploymentError("validation", "select exact native companion bytes")
		}
		// Native companion syntax requires the source first. The caller
		// supplies a private verified snapshot at invocation.
		return []string{p.Operation}, nil
	default:
		return nil, stlDeploymentError("validation", "select a supported native STL maintenance operation")
	}
	if p.Backends != "" {
		args = append(args, "--backends", p.Backends)
	}
	return args, nil
}

func applyLocalSTLNative(ctx context.Context, p localSTLNativePlan, nativeLog io.Writer) (out localSTLNativeResult, err error) {
	out.Operation, out.State = p.Operation, "not_started"
	args, err := nativeSTLArguments(p)
	if err != nil {
		return out, err
	}
	if err = inspectNativeSTLBundle(ctx, p.Directory, p.Selection); err != nil {
		return out, err
	}
	if p.Operation == "requirements" {
		var report bytes.Buffer
		if err = runSTLInstaller(ctx, filepath.Join(p.Directory, "install.sh"), &report, nativeLog, args...); err != nil {
			out.State = "native_failed"
			return out, err
		}
		out.State, out.Requirements = "requirements_observed", report.String()
		return out, nil
	}
	if err = deployment.TrustedInstallDirectory(p.Prefix); err != nil {
		return out, err
	}
	if p.Companion != nil {
		// Stage the exact independently selected source, preserving its
		// native basename. The provider still checks its own release pin.
		dir, e := os.MkdirTemp(filepath.Dir(p.Directory), ".nodrix-stl-companion-")
		if e != nil {
			return out, e
		}
		defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
		name := filepath.Base(p.Companion.Path)
		staged, e := deployment.Stage(ctx, filepath.Join(dir, "input"), deployment.Selection{Component: p.Operation, Version: p.Selection.Version,
			Members: []deployment.Member{{Name: name, Identity: p.Companion.Identity}}}, map[string]string{name: p.Companion.Path})
		if e != nil {
			return out, e
		}
		flag := "--archive"
		if p.Operation == "companion-quic" {
			flag = "--binary"
		}
		args = append(args, flag, filepath.Join(staged.Directory, name), "--prefix", p.Prefix)
	}
	out.Binary = filepath.Join(p.Prefix, "bin", "stl")
	var prior artifact.Identity
	if p.Operation == "prepare" || p.Companion != nil {
		prior, err = observeNativeSTLCore(ctx, out.Binary)
		if err != nil {
			return out, err
		}
	}
	out.State = "native_outcome_unverified"
	if err = runSTLInstaller(ctx, filepath.Join(p.Directory, "install.sh"), nativeLog, nativeLog, args...); err != nil {
		return out, err
	}
	// Record only actual observed core bytes; the provider owns its
	// record, alias, companion and prerequisite transaction verification.
	out.Identity, err = observeNativeSTLCore(ctx, out.Binary)
	if err != nil {
		return out, err
	}
	if prior != (artifact.Identity{}) && prior != out.Identity {
		return out, stlDeploymentError("observation", "installed core identity changed during prerequisite or companion operation")
	}
	if p.Operation == "install" || p.Operation == "update" {
		name := "stl_" + p.Selection.Version + "_" + runtime.GOOS + "_" + runtime.GOARCH
		if out.Identity != memberIdentity(p.Selection, name) {
			return out, stlDeploymentError("observation", "native completion did not retain the selected installed executable")
		}
	}
	out.State = "native_completed"
	return out, nil
}

func observeNativeSTLCore(ctx context.Context, path string) (artifact.Identity, error) {
	f, err := openConfig(path)
	if err != nil {
		return artifact.Identity{}, err
	}
	st, err := f.Stat()
	if err == nil && st.Mode().Perm()&0111 == 0 {
		err = stlDeploymentError("observation", "native installed core is not executable")
	}
	var id artifact.Identity
	if err == nil {
		id, err = artifact.Hash(ctx, f)
	}
	return id, errors.Join(err, f.Close())
}
