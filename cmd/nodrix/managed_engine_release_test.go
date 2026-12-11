package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AChWorks/nodrix/internal/deployment"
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
	err = m.withNativeSTLBundle(ctx, func(bundle deployment.Staged) error {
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
