package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/AChWorks/nodrix/internal/deployment"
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
