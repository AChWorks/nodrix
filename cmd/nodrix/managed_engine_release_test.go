package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Optional private fixture with actual release archives; no unit/account,
// package manager, tunnel, host state or remote operation is changed.
func TestManagedEngineSelectedReleaseArchives(t *testing.T) {
	sourceDir := os.Getenv("NODRIX_TEST_MANAGED_ENGINE_ASSETS")
	if sourceDir == "" {
		t.Skip("select verified release archives in private fixture directory")
	}
	ctx := context.Background()
	dir := t.TempDir()
	store, _, err := openOrCreateLocalStore(ctx, filepath.Join(dir, "versions"))
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{"stl", "backhaul", "frps", "frpc"} {
		t.Run(component, func(t *testing.T) {
			src, err := initialManagedEngineSource(component, runtime.GOOS, runtime.GOARCH)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Base(src.Sources[0].Locator)
			local := []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(sourceDir, name)}}
			if component == "stl" {
				r, err := prepareSTLRelease(ctx, localSTLReleasePlan{Directory: filepath.Join(dir, "stl-input"), BundleDirectory: filepath.Join(dir, "stl-bundle"), ArchiveName: name, Release: &src.Release, Sources: local}, io.Discard)
				if err != nil || !r.Bundle.Published || !r.Bundle.Durable || r.Archive.Archive == nil || r.Archive.Archive.Identity != src.Release.Identity {
					t.Fatal("native bundle preparation not verified", err)
				}
				t.Log("STL native unpack and exact bundle identity verified")
				src.Sources = local
				input, err := stageManagedSTLInput(ctx, dir, src)
				if err != nil {
					t.Fatal("read-only preview input", err)
				}
				t.Cleanup(func() {
					if err := os.RemoveAll(input.work); err != nil {
						t.Error(err)
					}
				})
				if err = input.verify(ctx); err != nil {
					t.Fatal("preview input verification", err)
				}
				member := input.preview.Selection.Members[0]
				nativeName := "stl_" + src.Release.Version + "_" + src.Release.OS + "_" + src.Release.Arch
				if member.Identity != memberIdentity(r.Bundle.Selection, nativeName) {
					t.Fatal("preview executable differs from verified native bundle")
				}
				// This unprivileged fixture checks the published executable,
				// not root-owned runtime admission or actual native import.
				if err := exec.CommandContext(ctx, filepath.Join(input.preview.Directory, member.Name), "version", "--json").Run(); err != nil {
					t.Fatal("staged read-only native version query", err)
				}
				t.Log("STL staged preview executable matches native bundle and runs read-only version query")
				return
			}
			p := deployment.ReleaseArchivePlan{Release: &src.Release, Sources: local, Members: []deployment.ArchiveMemberSelection{{Name: src.Member}}}
			r, err := store.AcquireReleaseArchive(ctx, p, nil)
			if err != nil || len(r.Members) != 1 || r.Members[0].Installed == nil || !r.Members[0].Installed.Durable || r.Members[0].Identity.Bytes <= 0 {
				t.Fatal("exact native member not published", err)
			}
			again, err := store.AcquireReleaseArchive(ctx, p, nil)
			if err != nil || again.Members[0].Installed == nil || !again.Members[0].Installed.Reused || again.Members[0].Identity != r.Members[0].Identity {
				t.Fatal("exact artifact replay not reused", err)
			}
			t.Logf("%s verified native member %s", component, r.Members[0].Identity.SHA256)
		})
	}
}

// Qualify the provider's actual installer and exact optional helper
// selections in a disposable non-system prefix. No system package,
// native unit, Link, network or host configuration is installed/changed.
func TestManagedSTLCompanionNativeInstaller(t *testing.T) {
	sourceDir := os.Getenv("NODRIX_TEST_STL_COMPANION_ASSETS")
	if sourceDir == "" {
		t.Skip("select actual verified release and companion assets")
	}
	if os.Geteuid() == 0 {
		t.Skip("isolated non-system prefix test is unprivileged")
	}
	ctx := context.Background()
	path, c, _ := managedRuntimeFixture(t, "")
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]managedEngineSource{}
	for _, component := range []string{"stl", "stl-wss", "stl-quic"} {
		s, e := initialManagedEngineSource(component, runtime.GOOS, runtime.GOARCH)
		if e != nil {
			t.Fatal(e)
		}
		s.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(sourceDir, filepath.Base(s.Sources[0].Locator))}}
		sources[component] = s
	}
	raw, err := json.Marshal(sources)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path+".engine-sources.json", raw, 0600); err != nil {
		t.Fatal(err)
	}
	prefix := filepath.Join(filepath.Dir(path), "prefix")
	// The canonical upstream installer requires an existing prefix with
	// bin and lib directories. Only this test-owned prefix is initialized.
	for _, directory := range []string{"bin", "lib"} {
		if err = os.MkdirAll(filepath.Join(prefix, directory), 0700); err != nil {
			t.Fatal(err)
		}
	}
	err = m.withNativeSTLBundle(ctx, "", func(bundle deployment.Staged) error {
		var nativeLog bytes.Buffer
		out, err := applyLocalSTLNative(ctx, localSTLNativePlan{Directory: bundle.Directory, Selection: bundle.Selection, Operation: "install", Prefix: prefix, Backends: "native"}, &nativeLog)
		if err != nil || out.State != "native_completed" {
			// Only the isolated public-release fixture can print this
			// diagnostic; no real credentials or host state are involved.
			t.Log(nativeLog.String())
			return fmt.Errorf("private native core install: %s %w", out.State, err)
		}
		for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC} {
			selected, _ := selectedSTLCompanion(mode)
			absent, err := selected.absent(prefix)
			if err != nil || !absent {
				return fmt.Errorf("unexpected initial companion state: %s %w", mode, err)
			}
			if err = m.prepareSTLCompanionFromBundle(ctx, mode, prefix, bundle); err != nil {
				return fmt.Errorf("private selected companion %s: %w", mode, err)
			}
			binary := filepath.Join(prefix, "libexec/stl", selected.binary)
			record := filepath.Join(prefix, "lib/simple-tun-link", selected.record)
			before, err := observeNativeSTLCore(ctx, binary)
			if err != nil {
				return err
			}
			beforeRecord, err := os.ReadFile(record)
			if err != nil {
				return err
			}
			// A repeated preparation reuses existing files without an
			// acquisition source or native replacement.
			old := sources[selected.component]
			bad := old
			bad.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(prefix, "missing")}}
			sources[selected.component] = bad
			raw, _ := json.Marshal(sources)
			if err = os.WriteFile(path+".engine-sources.json", raw, 0600); err != nil {
				return err
			}
			if err = m.prepareSTLCompanionFromBundle(ctx, mode, prefix, bundle); err != nil {
				return err
			}
			after, err := observeNativeSTLCore(ctx, binary)
			if err != nil || after != before {
				return fmt.Errorf("existing companion changed: %s %w", mode, err)
			}
			afterRecord, err := os.ReadFile(record)
			if err != nil || !bytes.Equal(beforeRecord, afterRecord) {
				return fmt.Errorf("existing native ownership record changed: %s %w", mode, err)
			}
			t.Log("NATIVE_COMPANION_ISOLATED_INSTALL_AND_REUSE_PASS", mode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Qualify the actual selected release archive and its native installation
// contract, without APT or host mutation. The legacy package inventory is
// the provider's own read-only OS fixture; missing-package effects are
// exercised separately by TestManagedSTLFreshCarrierPreparationContracts.
func TestManagedSTLReleasedFreshCarrierPreparation(t *testing.T) {
	assets := os.Getenv("NODRIX_TEST_STL_COMPANION_ASSETS")
	if assets == "" || os.Geteuid() == 0 || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("select exact public Linux amd64 archives in an unprivileged fixture")
	}
	ctx := context.Background()
	for _, tc := range []struct {
		version, hash, core string
		size                int64
		preparation         engine.STLPreparation
	}{
		{"v0.1.41", "37e206c020c4f71c8940db536758367809d1bc9fa4c665feaa714a9fdcf9ae45", "08be597ceab81ef76306a9fb1bd59745f18d3feaf59e050bdc07ba74e40d3172", 7177446, engine.STLPreparationLegacy},
		{"v0.1.43", "b8f769fcb951da8c168b629b3713242598911bf3031c7afe86bc5ca501a31bce", "edc165780cee44f95e254e2a7bbb2223ba2c83e5c231ac37f369b5414cb94fd0", 7406229, engine.STLPreparationPackages},
		{"v0.1.47", "276402dfb5ea07f6a14269bd52181e8eb98e3c189a89256bb66b373cce0bc7e9", "cca286b6c5df369d0485634b87de698a8407ef9a5258e05926f82a7b6dabae17", 7560149, engine.STLPreparationRuntime},
		{"v0.1.45", "870ffbcf40217ea4994c919d2ecb1545e908c22e54dc27df961b29247b6fdb91", "248b32c021398e2a50db8343864b5c7ce9d8e824960180c85049248fa6cbc5a5", 7492031, engine.STLPreparationRuntime},
	} {
		t.Run(tc.version, func(t *testing.T) {
			path, c, _ := managedRuntimeFixture(t, "")
			m, _, err := newManagedEngineRuntime(ctx, path, c)
			if err != nil {
				t.Fatal(err)
			}
			defer m.closeSTLInput()
			dir := filepath.Dir(path)
			name := nativeSTLArchiveName(tc.version, runtime.GOOS, runtime.GOARCH)
			archive := filepath.Join(dir, name)
			data, err := os.ReadFile(filepath.Join(assets, name))
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(archive, data, 0600); err != nil {
				t.Fatal(err)
			}
			src := managedEngineSource{Release: deployment.ReleaseExecutable{Component: "stl", Version: tc.version, OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: artifact.Identity{Bytes: tc.size, SHA256: tc.hash}}, Sources: []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: archive}}}
			sources := map[string]managedEngineSource{"stl": src}
			for _, component := range []string{"stl-wss", "stl-quic"} {
				s, err := initialManagedEngineSource(component, runtime.GOOS, runtime.GOARCH)
				if err != nil {
					t.Fatal(err)
				}
				s.Sources = []deployment.ArtifactSource{{Kind: deployment.LocalSource, Locator: filepath.Join(assets, filepath.Base(s.Sources[0].Locator))}}
				sources[component] = s
			}
			saveSources := func() {
				t.Helper()
				raw, err := json.Marshal(sources)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path+".engine-sources.json", raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			saveSources()
			if err = m.withSTLInput(ctx, func(i *managedSTLInput) error {
				if i.preview.Selection.Members[0].SHA256 != tc.core {
					return fmt.Errorf("unexpected staged Core identity")
				}
				return i.verify(ctx)
			}); err != nil {
				t.Fatal(err)
			}
			// A previously verified input remains available, but its
			// configured original source now does not exist.
			if err = os.Remove(archive); err != nil {
				t.Fatal(err)
			}
			osFixture := filepath.Join(dir, "os-release")
			if err = os.WriteFile(osFixture, []byte("ID=debian\nVERSION_ID=13\n"), 0600); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC} {
				t.Run(mode, func(t *testing.T) {
					prefix := filepath.Join(dir, mode)
					for _, d := range []string{"bin", "lib"} {
						if err := os.MkdirAll(filepath.Join(prefix, d), 0700); err != nil {
							t.Fatal(err)
						}
					}
					selection, _ := selectedSTLCompanion(mode)
					var nativeLog bytes.Buffer
					err := m.withNativeSTLBundle(ctx, "", func(bundle deployment.Staged) error {
						got, err := stagedSTLPreparation(ctx, mode, bundle)
						if err != nil || got != tc.preparation {
							return fmt.Errorf("selected preparation: %v, %w", got, err)
						}
						if got == engine.STLPreparationLegacy {
							// Ask the actual authenticated old installer
							// which packages its selected backend owns.
							// Its fixture mode does not consult APT or dpkg.
							packages := func(backend string) ([]string, error) {
								var report bytes.Buffer
								err := runSTLInstaller(ctx, filepath.Join(bundle.Directory, "install.sh"), &report, &nativeLog, "requirements", "--backends", backend, "--os-release-file", osFixture)
								for _, line := range strings.Split(report.String(), "\n") {
									if value, ok := strings.CutPrefix(line, "packages="); ok {
										return strings.Fields(value), err
									}
								}
								return nil, errors.Join(err, fmt.Errorf("native package inventory missing"))
							}
							base, err := packages("native")
							if err != nil {
								return err
							}
							selected, err := packages(managedSTLBackends(mode, got))
							if err != nil {
								return err
							}
							for _, pkg := range []string{"wireguard-tools", "nftables"} {
								if slices.Contains(base, pkg) || !slices.Contains(selected, pkg) {
									return fmt.Errorf("legacy carrier prerequisite not selected: %s", pkg)
								}
							}
							t.Log("LEGACY_NATIVE_PACKAGE_INVENTORY_PASS", mode, selected)
						}
						out, err := m.prepareFreshSTLBundle(ctx, mode, prefix, bundle, &nativeLog)
						if err != nil {
							return err
						}
						if out.State != "native_completed" || out.Identity.SHA256 != tc.core {
							return fmt.Errorf("wrong installed Core identity")
						}
						return nil
					})
					if err != nil {
						t.Fatal(err, nativeLog.String())
					}
					absent, err := selection.absent(prefix)
					if err != nil || absent != (tc.preparation == engine.STLPreparationRuntime) {
						t.Fatal("wrong helper installation decision", absent, err)
					}
					assertCore := func() {
						t.Helper()
						id, err := observeNativeSTLCore(ctx, filepath.Join(prefix, "bin/stl"))
						if err != nil || id.SHA256 != tc.core {
							t.Fatal("Core identity changed", id, err)
						}
					}
					assertCore()
					if tc.preparation != engine.STLPreparationRuntime {
						helper := filepath.Join(prefix, "libexec/stl", selection.binary)
						record := filepath.Join(prefix, "lib/simple-tun-link", selection.record)
						before, err := observeNativeSTLCore(ctx, helper)
						if err != nil {
							t.Fatal(err)
						}
						beforeRecord, err := os.ReadFile(record)
						if err != nil {
							t.Fatal(err)
						}
						// Only the fixture-owned helper and record are
						// removed. Retry via the matching retained archive.
						if err = os.Remove(helper); err != nil {
							t.Fatal(err)
						}
						if err = os.Remove(record); err != nil {
							t.Fatal(err)
						}
						if tc.version == "v0.1.43" {
							// The prior default is still usable even without
							// an explicit override (matching Core digest).
							delete(sources, "stl")
							saveSources()
							defer func() { sources["stl"] = src; saveSources() }()
						}
						err = m.withNativeSTLBundle(ctx, tc.core, func(bundle deployment.Staged) error {
							return m.prepareSTLCompanionFromBundle(ctx, mode, prefix, bundle)
						})
						if err != nil {
							t.Fatal("matching retained archive not reused", err)
						}
						after, err := observeNativeSTLCore(ctx, helper)
						if err != nil || before != after {
							t.Fatal("helper identity changed", err)
						}
						afterRecord, err := os.ReadFile(record)
						if err != nil || !bytes.Equal(beforeRecord, afterRecord) {
							t.Fatal("helper record changed", err)
						}
						assertCore()
					}
					t.Log("RELEASED_FRESH_CARRIER_CONTRACT_PASS", tc.version, mode, tc.preparation)
				})
			}
		})
	}
}
