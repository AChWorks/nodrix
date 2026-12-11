package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagedCompanionAbsencePreservesExistingEvidence(t *testing.T) {
	for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC} {
		t.Run(mode, func(t *testing.T) {
			s, ok := selectedSTLCompanion(mode)
			if !ok {
				t.Fatal("selected provider mode missing")
			}
			prefix := t.TempDir()
			if absent, err := s.absent(prefix); err != nil || !absent {
				t.Fatal("empty prefix", absent, err)
			}
			record := filepath.Join(prefix, "lib/simple-tun-link", s.record)
			if err := os.MkdirAll(filepath.Dir(record), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(record, []byte("retained partial native evidence"), 0600); err != nil {
				t.Fatal(err)
			}
			if absent, err := s.absent(prefix); err != nil || absent {
				t.Fatal("partial record treated as missing")
			}
			if err := os.Remove(record); err != nil {
				t.Fatal(err)
			}
			binary := filepath.Join(prefix, "libexec/stl", s.binary)
			if err := os.MkdirAll(filepath.Dir(binary), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(prefix, "other"), binary); err != nil {
				t.Fatal(err)
			}
			if absent, err := s.absent(prefix); err != nil || absent {
				t.Fatal("foreign pathname treated as missing")
			}
		})
	}
	if _, ok := selectedSTLCompanion(protocol.STLModeWireGuard); ok {
		t.Fatal("native WireGuard unnecessarily selects a companion")
	}
}

func TestManagedSTLIPsecCoreInstallUsesSeparateNativePreparation(t *testing.T) {
	for _, mode := range []string{protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT} {
		if got := managedSTLBackends(mode, engine.STLPreparationRuntime); got != "native" {
			t.Fatal("fresh core install must not attempt unconfirmed IPsec package setup", mode, got)
		}
	}
	if managedSTLBackends(protocol.STLModeWireGuard, engine.STLPreparationLegacy) != "wireguard" || managedSTLBackends(protocol.STLModeWSS, engine.STLPreparationRuntime) != "native" || managedSTLBackends(protocol.STLModeQUIC, engine.STLPreparationRuntime) != "native" {
		t.Fatal("unrelated provider preparation changed")
	}
}

func TestManagedSTLNativeLocalSourcePublication(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dir := filepath.Join(root, "stl")
	source := filepath.Join(root, "mirror-file")
	data := []byte("exact public native fixture bytes")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	id := artifact.Identity{Bytes: int64(len(data)), SHA256: protocol.Digest(data)}
	src := managedEngineSource{Release: deployment.ReleaseExecutable{Component: "stl-wss", Version: "fixture", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: id},
		Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: source}}}
	input := engine.STLCompanionInput{Asset: "pinned-helper.tar.gz", SHA256: id.SHA256}
	destination := filepath.Join(dir, input.Asset)
	assert := func(want []byte) {
		t.Helper()
		got, err := os.ReadFile(destination)
		st, e := os.Lstat(destination)
		entries, dirErr := os.ReadDir(dir)
		if err != nil || e != nil || dirErr != nil || !bytes.Equal(got, want) || st.Mode().Perm() != 0600 || len(entries) != 1 {
			t.Fatal("native source bytes/mode or staging cleanup differ", err, e, dirErr, entries)
		}
	}
	bad := src
	bad.Release.Identity.SHA256 = protocol.Digest([]byte("other"))
	if err := stageSTLLocalCompanion(ctx, dir, input, bad); err == nil {
		t.Fatal("different selected source accepted")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid source changed local directory", err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal(err)
	}
	assert(data)
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal("exact local reuse required an acquisition", err)
	}
	assert(data)
	// Never overwrite an existing conflicting native source. The provider
	// will reject its identity on the subsequent exact confirmed apply.
	other := []byte("pre-existing other source")
	if err := os.WriteFile(destination, other, 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err != nil {
		t.Fatal(err)
	}
	assert(other)
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := stageSTLLocalCompanion(ctx, dir, input, src); err == nil {
		t.Fatal("missing source reported staged")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("failed acquisition retained partial input", entries, err)
	}
	op, cancel := context.WithCancel(ctx)
	cancel()
	if err := stageSTLLocalCompanion(op, dir, input, src); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// The synthetic installer models the legacy selected prerequisite group
// with initially missing packages. All effects are confined to the test
// prefix; the production archive/bundle, native invocation, helper source
// verification and retained input reuse paths are exercised unchanged.
func TestManagedSTLFreshCarrierPreparationContracts(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        string
		preparation engine.STLPreparation
		preview     bool
		wantBackend string
	}{
		{"legacy-quic-direct", protocol.STLModeQUIC, engine.STLPreparationLegacy, false, "quic"},
		{"legacy-quic-retained", protocol.STLModeQUIC, engine.STLPreparationLegacy, true, "quic"},
		{"legacy-wss-retained", protocol.STLModeWSS, engine.STLPreparationLegacy, true, "quic"},
		{"package-only-quic", protocol.STLModeQUIC, engine.STLPreparationPackages, true, "native"},
		{"package-only-wss", protocol.STLModeWSS, engine.STLPreparationPackages, false, "native"},
		{"unified-quic", protocol.STLModeQUIC, engine.STLPreparationRuntime, true, "native"},
		{"unified-wss", protocol.STLModeWSS, engine.STLPreparationRuntime, false, "native"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			path, c, _ := managedRuntimeFixture(t, "")
			m, _, err := newManagedEngineRuntime(ctx, path, c)
			if err != nil {
				t.Fatal(err)
			}
			defer m.closeSTLInput()
			dir := filepath.Dir(path)
			prefix := filepath.Join(dir, "prefix")
			if err := os.MkdirAll(filepath.Join(prefix, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			selection, _ := selectedSTLCompanion(tc.mode)
			backend, encap := (protocol.Link{Backend: tc.mode}).STLNativeMode()
			// Deliberately use the same synthetic release version for
			// every preparation kind: capability, not version, selects it.
			const version = "v99.1.1"
			coreName := "stl_" + version + "_" + runtime.GOOS + "_" + runtime.GOARCH
			mode := map[string]any{"backend": backend, "encapsulation": encap, "implementation": "supported"}
			command := "stl link prerequisites --backend " + backend + " --encapsulation " + encap
			if tc.preparation != engine.STLPreparationLegacy {
				mode["prerequisite_plan_command"] = command + " --json"
			}
			if tc.preparation == engine.STLPreparationRuntime {
				mode["runtime_preparation_plan_command"] = command + " --runtime --json"
			}
			// A different carrier's advertisement must not choose the
			// unified path for an older selected mode.
			other := protocol.STLModeQUIC
			if tc.mode == other {
				other = protocol.STLModeWSS
			}
			ob, oe := (protocol.Link{Backend: other}).STLNativeMode()
			caps, _ := json.Marshal(map[string]any{"schema_version": 1, "modes": []any{mode, map[string]any{"backend": ob, "encapsulation": oe, "implementation": "supported", "runtime_preparation_plan_command": "stl link prerequisites --backend " + ob + " --encapsulation " + oe + " --runtime --json"}}, "conditional_operations": []string{}, "expected_absent_operations": []string{}, "expected_dependent_operations": []string{}})
			core := `#!/bin/sh
set -eu
test "$*" = 'link capabilities --json'
cat <<'CAPS'
` + string(caps) + `
CAPS
`
			coreID, _ := artifact.Hash(ctx, strings.NewReader(core))
			script := `#!/bin/bash
set -eu
umask 077
case "$1" in
unpack)
  test "$2" = --archive; test "$4" = --destination; test "$6" = --sha256
  test "$(sha256sum "$3" | cut -d' ' -f1)" = "$7"
  mkdir -m 700 "$5"
  tar -xOf "$3" install.sh > "$5/install.sh"
  tar -xOf "$3" ` + coreName + ` > "$5/` + coreName + `"
  chmod 700 "$5/` + coreName + `"
  ;;
install)
  test "$2" = --prefix; test "$4" = --bundle; test "$6" = --backends
  test "$7" = ` + tc.wantBackend + `
  test ! -e "$3/bin/stl"; test ! -e "$3/selected-dependencies"
  printf '%s\n' "install:$7" >> "$3/operations"
  if test "$7" = quic; then printf '%s\n' wireguard-tools nftables > "$3/selected-dependencies"; fi
  cp "$5/` + coreName + `" "$3/bin/stl"
  chmod 700 "$3/bin/stl"
  ;;
` + selection.action + `)
  test "$4" = --prefix
  test -f "$5/bin/stl"
  test "$(cat "$3")" = fixture-companion
  ` + map[bool]string{true: `test "$(cat "$5/selected-dependencies")" = "$(printf '%s\n' wireguard-tools nftables)"`, false: `test ! -e "$5/selected-dependencies"`}[tc.preparation == engine.STLPreparationLegacy] + `
  printf '%s\n' companion >> "$5/operations"
  mkdir -p "$5/libexec/stl" "$5/lib/simple-tun-link"
  cp "$3" "$5/libexec/stl/` + selection.binary + `"
  chmod 700 "$5/libexec/stl/` + selection.binary + `"
  printf '%s' fixture > "$5/lib/simple-tun-link/` + selection.record + `"
  ;;
*) exit 2 ;;
esac
`
			archive, id := stlFixtureArchive(t, dir, version, script, core)
			companionRelease := deployment.ReleaseExecutable{Component: selection.component, Version: "v99.1.1", OS: runtime.GOOS, Arch: runtime.GOARCH}
			companionData := "fixture-companion"
			companionRelease.Identity, _ = artifact.Hash(ctx, strings.NewReader(companionData))
			companionName, err := selection.assetName(companionRelease)
			if err != nil {
				t.Fatal(err)
			}
			companionPath := filepath.Join(dir, companionName)
			if err = os.WriteFile(companionPath, []byte(companionData), 0600); err != nil {
				t.Fatal(err)
			}
			src := managedEngineSource{Release: deployment.ReleaseExecutable{Component: "stl", Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: id}, Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: archive}}}
			sources := map[string]managedEngineSource{"stl": src, selection.component: {Release: companionRelease, Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: companionPath}}}}
			raw, err := json.Marshal(sources)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path+".engine-sources.json", raw, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.preview {
				if err = m.withSTLInput(ctx, func(i *managedSTLInput) error { return i.verify(ctx) }); err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(archive); err != nil {
					t.Fatal(err)
				}
			}
			var nativeLog bytes.Buffer
			err = m.withNativeSTLBundle(ctx, "", func(bundle deployment.Staged) error {
				if !tc.preview {
					// The initial verified bundle is the last available
					// source. A second external acquisition must fail.
					if err = os.Remove(archive); err != nil {
						return err
					}
				}
				out, err := m.prepareFreshSTLBundle(ctx, tc.mode, prefix, bundle, &nativeLog)
				if err != nil {
					return err
				}
				if out.Identity != coreID || out.State != "native_completed" {
					return fmt.Errorf("unexpected core identity: %v", out)
				}
				if tc.preparation != engine.STLPreparationRuntime {
					if err = m.prepareSTLCompanionFromBundle(ctx, tc.mode, prefix, bundle); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err, nativeLog.String())
			}
			opsPath := filepath.Join(prefix, "operations")
			want := "install:" + tc.wantBackend + "\n"
			if tc.preparation != engine.STLPreparationRuntime {
				want += "companion\n"
			}
			assert := func(want string) {
				t.Helper()
				ops, err := os.ReadFile(opsPath)
				if err != nil || string(ops) != want {
					t.Fatal("duplicate or incorrect native effects", string(ops), want, err)
				}
				observed, err := observeNativeSTLCore(ctx, filepath.Join(prefix, "bin/stl"))
				if err != nil || observed != coreID {
					t.Fatal("core replaced", observed, err)
				}
			}
			assert(want)
			absent, err := selection.absent(prefix)
			if err != nil || absent != (tc.preparation == engine.STLPreparationRuntime) {
				t.Fatal("unexpected helper effect", absent, err)
			}
			if tc.preview && tc.preparation != engine.STLPreparationRuntime {
				// A retained missing-helper retry must reuse the exact
				// staged archive, not consult the vanished original.
				if err = os.Remove(filepath.Join(prefix, "libexec/stl", selection.binary)); err != nil {
					t.Fatal(err)
				}
				if err = os.Remove(filepath.Join(prefix, "lib/simple-tun-link", selection.record)); err != nil {
					t.Fatal(err)
				}
				err = m.withNativeSTLBundle(ctx, coreID.SHA256, func(bundle deployment.Staged) error {
					return m.prepareSTLCompanionFromBundle(ctx, tc.mode, prefix, bundle)
				})
				if err != nil {
					t.Fatal("retained verified archive not reused", err)
				}
				assert(want + "companion\n")
			}
		})
	}
}
