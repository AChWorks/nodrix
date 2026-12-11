package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
)

func stlFixtureArchive(t *testing.T, dir, version, script string, core ...string) (string, artifact.Identity) {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	w := tar.NewWriter(gz)
	if err := w.WriteHeader(&tar.Header{Name: "install.sh", Mode: 0600, Size: int64(len(script))}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, script); err != nil {
		t.Fatal(err)
	}
	if len(core) != 0 {
		name := "stl_" + version + "_" + runtime.GOOS + "_" + runtime.GOARCH
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0700, Size: int64(len(core[0]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, core[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, nativeSTLArchiveName(version, runtime.GOOS, runtime.GOARCH))
	if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	id, err := artifact.Hash(context.Background(), bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return path, id
}

func TestSTLNativeComposition(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	version := "v123.4.5"
	name := "stl_" + version + "_" + runtime.GOOS + "_" + runtime.GOARCH
	script := `#!/bin/bash
set -eu
umask 077
case "$1" in
unpack)
  test "$2" = --archive
  test "$4" = --destination
  test "$6" = --sha256
  test "$(sha256sum "$3" | cut -d' ' -f1)" = "$7"
  mkdir -m 700 "$5"
  cp "$0" "$5/install.sh"
  printf '%s' 'fixture core' > "$5/` + name + `"
  chmod 700 "$5/` + name + `"
  ;;
requirements)
  test "$2" = --backends
  test "$3" = native
  printf 'missing_packages=\napt_install_sha256=empty\n'
  ;;
install|update)
  test "$2" = --prefix
  test "$4" = --bundle
  test "$6" = --backends
  test "$7" = native
  cp "$5/` + name + `" "$3/bin/stl"
  chmod 700 "$3/bin/stl"
  ;;
companion-wss)
  test "$2" = --archive
  test "$(basename "$3")" = selected.tar.gz
  test "$(cat "$3")" = companion
  test "$4" = --prefix
  ;;
prepare)
  test "$2" = --prefix
  test "$4" = --expected-missing
  test "$5" = ""
  test "$6" = --expected-apt-plan-sha256
  test "$8" = --backends
  test "$9" = native
  ;;
*) exit 2 ;;
esac
`
	path, id := stlFixtureArchive(t, dir, version, script)
	p := localSTLReleasePlan{
		Directory: filepath.Join(dir, "input"), BundleDirectory: filepath.Join(dir, "bundle"),
		ArchiveName: filepath.Base(path),
		Release:     &deployment.ReleaseExecutable{Component: "stl", Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: id},
		Sources:     []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(dir, "absent")}, {Kind: deployment.LocalSource, Locator: path}},
	}
	var log bytes.Buffer
	out, err := prepareSTLRelease(ctx, p, &log)
	if err != nil || !out.Bundle.Durable || !out.Input.Durable || len(out.Archive.Attempts) != 2 {
		t.Fatal(out, err, log.String())
	}
	if err = inspectNativeSTLBundle(ctx, out.Bundle.Directory, out.Bundle.Selection); err != nil {
		t.Fatal(err)
	}
	if _, err = prepareSTLRelease(ctx, p, &log); err == nil {
		t.Fatal("replaced existing bundle")
	}
	plan := localSTLNativePlan{Directory: out.Bundle.Directory, Selection: out.Bundle.Selection, Operation: "requirements", Backends: "native"}
	got, err := applyLocalSTLNative(ctx, plan, &log)
	if err != nil || got.State != "requirements_observed" || !strings.Contains(got.Requirements, "missing_packages=\n") {
		t.Fatal(got, err, log.String())
	}
	prefix := filepath.Join(dir, "prefix")
	if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	plan.Prefix = prefix
	for _, operation := range []string{"install", "update"} {
		plan.Operation = operation
		got, err = applyLocalSTLNative(ctx, plan, &log)
		if err != nil || got.State != "native_completed" || got.Identity != memberIdentity(out.Bundle.Selection, name) {
			t.Fatal(got, err, log.String())
		}
	}
	plan.Operation = "prepare"
	empty := ""
	plan.ExpectedMissing, plan.ExpectedAPTPlanSHA256 = &empty, strings.Repeat("a", 64)
	if got, err = applyLocalSTLNative(ctx, plan, &log); err != nil || got.State != "native_completed" {
		t.Fatal(got, err, log.String())
	}
	plan.Operation, plan.Backends, plan.ExpectedMissing, plan.ExpectedAPTPlanSHA256 = "companion-wss", "", nil, ""
	companion := filepath.Join(dir, "selected.tar.gz")
	if err = os.WriteFile(companion, []byte("companion"), 0600); err != nil {
		t.Fatal(err)
	}
	companionID, _ := artifact.Hash(ctx, strings.NewReader("companion"))
	plan.Companion = &localSTLCompanion{Path: companion, Identity: companionID}
	if got, err = applyLocalSTLNative(ctx, plan, &log); err != nil || got.State != "native_completed" {
		t.Fatal(got, err, log.String())
	}
	if err = os.WriteFile(filepath.Join(out.Bundle.Directory, "install.sh"), []byte("exit 0"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err = applyLocalSTLNative(ctx, plan, &log); err == nil || got.State != "not_started" {
		t.Fatal("invoked changed installer", got, err)
	}
}

func TestSTLNativeFailedPublicationRetainsExactInput(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	version := "v123.4.5"
	path, id := stlFixtureArchive(t, dir, version, "exit 17\n")
	p := localSTLReleasePlan{
		Directory: filepath.Join(dir, "input"), BundleDirectory: filepath.Join(dir, "bundle"),
		ArchiveName: filepath.Base(path), Release: &deployment.ReleaseExecutable{Component: "stl", Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: id},
		Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: path}},
	}
	out, err := prepareSTLRelease(ctx, p, io.Discard)
	if err == nil || !out.Input.Durable || out.Bundle.Published {
		t.Fatal(out, err)
	}
	if err := deployment.InspectStage(ctx, out.Input.Directory, out.Input.Selection); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.BundleDirectory); !os.IsNotExist(err) {
		t.Fatal("failed native unpack published bundle", err)
	}
}

func TestSTLNativeArgumentSelection(t *testing.T) {
	for _, operation := range []string{"uninstall", "arbitrary", "prepare"} {
		if _, err := nativeSTLArguments(localSTLNativePlan{Operation: operation, Prefix: "/usr/local"}); err == nil {
			t.Fatal("accepted unselected effect", operation)
		}
	}
}
