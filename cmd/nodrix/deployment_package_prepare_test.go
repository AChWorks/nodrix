package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type nativePackageFixture struct {
	f                              *installFixture
	plan                           localNativePackagePlan
	executable, version, log, mode string
}

func newNativePackageFixture(t *testing.T) nativePackageFixture {
	t.Helper()
	f := newInstallFixture(t)
	x := nativePackageFixture{f: f, executable: filepath.Join(f.dir, "fixture-missing-workload"), version: filepath.Join(f.dir, "version"), log: filepath.Join(f.dir, "native-apply"), mode: filepath.Join(f.dir, "mode")}
	var raw map[string]any
	if json.Unmarshal(f.rawConfig, &raw) != nil {
		t.Fatal("fixture config")
	}
	raw["path_workload"] = map[string]string{"iperf3": x.executable}
	b, _ := json.Marshal(raw)
	f.write(f.config, b, 0600)
	f.write(x.version, []byte("1.0-1"), 0600)
	f.write(x.mode, []byte("complete"), 0600)
	// This fixture owns both executable and effect log; no system package
	// changes are possible through either fixture executable.
	f.write(filepath.Join(f.dir, "apt-cache"), []byte(fmt.Sprintf(`#!/bin/sh
version=$(cat %q)
printf 'Package: fixture-native\nVersion: %%s\nArchitecture: amd64\n\n' "$version"
`, x.version)), 0700)
	f.write(filepath.Join(f.dir, "apt-get"), []byte(fmt.Sprintf(`#!/bin/sh
version=$(cat %q)
if [ "$1" = "--simulate" ]; then
 printf 'Inst fixture-native (%%s fixture [amd64])\nConf fixture-native (%%s fixture [amd64])\n' "$version" "$version"
 exit 0
fi
[ "$1" = "-o" ] && [ "$2" = "APT::Get::Assume-Yes=false" ] && [ "$3" = "install" ] && [ "$4" = "--" ] && [ "$5" = "fixture-native=$version" ] || exit 95
printf 'invoked\n' >> %q
case "$(cat %q)" in
 complete) printf '#!/bin/sh\nexit 0\n' > %q; chmod 700 %q ;;
 unconfirmed) exit 0 ;;
 fail) exit 13 ;;
 *) exit 96 ;;
esac
`, x.version, x.log, x.mode, x.executable, x.executable)), 0700)
	t.Setenv("PATH", f.dir+":"+os.Getenv("PATH"))
	x.plan = localNativePackagePlan{Role: deployment.AgentRole, Config: f.config, Component: "path_iperf3", Packages: []string{"fixture-native"}}
	return x
}
func TestNativePackagePreparationReuseDriftAndApply(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{"complete", "unconfirmed", "fail"} {
		t.Run(mode, func(t *testing.T) {
			f := newNativePackageFixture(t)
			p := f.plan
			preview, err := previewNativePackage(ctx, p)
			if err != nil || preview.State != "native_effects_previewed" || len(preview.Effects) != 2 || len(preview.ResolvedPackages) != 1 || preview.ResolvedPackages[0] != "fixture-native=1.0-1" {
				t.Fatal("native preview", preview, err)
			}
			f.f.absent(f.log, f.executable)
			p.ExpectedPreview = preview.PreviewSHA256
			f.f.write(f.version, []byte("1.0-2"), 0600)
			if _, e := applyNativePackage(ctx, p, strings.NewReader(""), &bytes.Buffer{}); e == nil {
				t.Fatal("changed native preview applied")
			}
			f.f.absent(f.log, f.executable)
			f.f.write(f.version, []byte("1.0-1"), 0600)
			f.f.write(f.mode, []byte(mode), 0600)
			result, e := applyNativePackage(ctx, p, strings.NewReader(""), &bytes.Buffer{})
			switch mode {
			case "complete":
				if e != nil || result.State != "native_completed" || result.Observation == nil || result.Observation.State != "present" {
					t.Fatal("native completion not observed", result, e)
				}
				again, e := previewNativePackage(ctx, p)
				if e != nil || again.State != "reuse_candidate" || again.Manager != "" {
					t.Fatal("existing executable not reused", again, e)
				}
				if _, e = applyNativePackage(ctx, p, strings.NewReader(""), &bytes.Buffer{}); e == nil {
					t.Fatal("stale old selection replayed after completion")
				}
			case "unconfirmed":
				if e != nil || result.State != "native_completed_component_unconfirmed" {
					t.Fatal("missing readback became ready", result, e)
				}
			case "fail":
				if e == nil || result.State != "native_outcome_unconfirmed" || result.Failure == nil {
					t.Fatal("native failure lost", result, e)
				}
			}
			log, e := os.ReadFile(f.log)
			if e != nil || string(log) != "invoked\n" {
				t.Fatal("native manager was retried", e)
			}
		})
	}
}
func TestNativePackageSelectionsAndArchiveIntegrity(t *testing.T) {
	ctx := context.Background()
	f := newNativePackageFixture(t)
	if !aptExactSpec("7zip:amd64=1:24.09+dfsg-1") {
		t.Fatal("native digit-leading package rejected")
	}
	for _, bad := range []string{"-y", "name*", "name?", "name/unstable", "name=1 --yes", "name=1=2", "name:amd64:other"} {
		if aptExactSpec(bad) {
			t.Fatal("invalid native selection", bad)
		}
	}
	// A pattern that resolves to a different native package must not pass
	// exact resolution even when its characters are legal package syntax.
	p := f.plan
	p.Packages = []string{"different.name"}
	if _, err := previewNativePackage(ctx, p); err == nil {
		t.Fatal("different native name accepted")
	}
	p = f.plan
	p.Component = "journal"
	if _, err := previewNativePackage(ctx, p); err == nil {
		t.Fatal("non-executable accepted")
	}
	p = f.plan
	p.Packages = nil
	v, err := previewNativePackage(ctx, p)
	if err != nil || v.State != "missing_selected_executable" {
		t.Fatal("missing detection", v, err)
	}
	path := filepath.Join(f.f.dir, "selected.deb")
	content := []byte("synthetic native archive identity")
	f.f.write(path, content, 0600)
	p.Archives = []localNativePackageArchive{{Path: path, Identity: installIdentity(content)}}
	if _, err := nativeArchiveArgs(ctx, p.Archives); err != nil {
		t.Fatal(err)
	}
	f.f.write(path, []byte("changed"), 0600)
	if _, err := nativeArchiveArgs(ctx, p.Archives); err == nil {
		t.Fatal("changed archive accepted")
	}
	f.f.absent(f.log, f.executable)
	raw := `Inst fixture-native [1.0-1] (1.0-2 origin [amd64])
Remv unrelated [2.0]
Conf fixture-native (1.0-2 origin [amd64])
`
	effects, e := aptSimulationEffects(raw)
	if e != nil || len(effects) != 3 || effects[0].Previous != "1.0-1" || effects[0].Selected != "1.0-2" || effects[1].Action != "Remv" {
		t.Fatal("native effect parse", effects, e)
	}
	if _, e = aptSimulationEffects("Inst malformed\n"); e == nil {
		t.Fatal("unrecognized effect accepted")
	}
}

func TestNativePackageAlternativeCandidate(t *testing.T) {
	f := newNativePackageFixture(t)
	alt := filepath.Join(f.f.dir, "other", "fixture-missing-workload")
	if e := os.Mkdir(filepath.Dir(alt), 0700); e != nil {
		t.Fatal(e)
	}
	f.f.write(alt, []byte("#!/bin/sh\nexit 0\n"), 0700)
	t.Setenv("PATH", filepath.Dir(alt)+":"+os.Getenv("PATH"))
	p := f.plan
	p.Packages = nil
	v, e := previewNativePackage(context.Background(), p)
	if e != nil || v.State != "alternate_reuse_candidate" || v.Alternative == nil || v.Alternative.Path != alt {
		t.Fatal("alternative was not observed", v, e)
	}
	f.f.absent(f.log, f.executable)
}

// Real native APT metadata and simulation on an explicitly selected test
// package. No host package mutation; the selected package need not be a
// direct NODRIX prerequisite in this adapter-only qualification.
func TestNativeAPTSelectedPackage(t *testing.T) {
	selected := os.Getenv("NODRIX_TEST_APT_PACKAGE")
	if selected == "" {
		t.Skip("requires independently selected native test package")
	}
	ctx := context.Background()
	apt, err := exec.LookPath("apt-get")
	if err != nil {
		t.Fatal(err)
	}
	cache, err := exec.LookPath("apt-cache")
	if err != nil {
		t.Fatal(err)
	}
	exact, err := resolveNativePackage(ctx, cache, selected)
	if err != nil {
		t.Fatal(err)
	}
	effects, digest, err := nativeAPTSimulation(ctx, apt, []string{exact})
	if err != nil || !protocol.ValidDigest(digest) {
		t.Fatal("native simulation", err)
	}
	t.Logf("NATIVE_APT_SIMULATION_PASS selected=%s effects=%d digest=%s", exact, len(effects), digest)
	// A download is native acquisition only, not installation or a full
	// dependency closure. Retain independently measured archive identity.
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, apt, "download", "--", exact)
	cmd.Dir = dir
	if _, err = cmd.Output(); err != nil {
		t.Fatal("native APT download failed", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".deb" {
			continue
		}
		file, err := os.Open(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		id, err := artifact.Hash(ctx, file)
		file.Close()
		if err != nil || id.Bytes <= 0 {
			t.Fatal("archive identity", err)
		}
		// Compare the actual bytes with selected native metadata, not
		// merely the same download's reported name.
		meta, err := exec.CommandContext(ctx, cache, "show", "--no-all-versions", "--", exact).Output()
		if err != nil || !bytes.Contains(meta, []byte("SHA256: "+id.SHA256+"\n")) {
			t.Fatal("native metadata digest mismatch", err)
		}
		t.Logf("NATIVE_APT_ACQUISITION_PASS bytes=%d sha256=%s", id.Bytes, id.SHA256)
		n++
	}
	if n != 1 {
		t.Fatal("native exact archive count", n)
	}
	if _, err = resolveNativePackage(ctx, cache, "fixture-nonexistent-package.notreal"); err == nil {
		t.Fatal("native nonexistent selection accepted")
	}
}
