package deployment

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResolveReleaseMetadataAndAcquire(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	payload := []byte("independently selected release executable")
	request := ReleaseRequest{"nodrix", "v1.0-preview.2", runtime.GOOS, runtime.GOARCH, "nodrix-selected"}
	identity := versionBytes(payload)
	var metadataCalls, assetCalls atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata":
			metadataCalls.Add(1)
			if r.Header.Get("Accept") != "application/vnd.github+json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, `{"id":21,"tag_name":%q,"draft":false,"prerelease":true,"assets":[{"id":32,"name":"unrelated"},{"id":33,"name":%q,"state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":%q}],"extra":"ignored"}`,
				request.Version, request.Asset, identity.Bytes, identity.SHA256, server.URL+"/payload?credential=secret-fixture")
		case "/payload":
			assetCalls.Add(1)
			w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	got, err := ResolveGitHubRelease(ctx, request, ArtifactSource{MirrorSource, server.URL + "/metadata?credential=secret-fixture"}, server.Client())
	if err != nil || got.Release.Identity != identity || got.Release.Component != request.Component || got.Release.Version != request.Version || got.Release.OS != request.OS || got.Release.Arch != request.Arch || got.Asset != request.Asset || got.Channel != "preview" || got.ReleaseID != 21 || got.AssetID != 33 || got.Metadata.State != "resolved_metadata" || got.Metadata.Origin != server.URL || got.Metadata.Kind != MirrorSource {
		t.Fatal(got, err)
	}
	if assetCalls.Load() != 0 || metadataCalls.Load() != 1 {
		t.Fatal("metadata read contacted unselected payload", assetCalls.Load(), metadataCalls.Load())
	}
	b, err := json.Marshal(got)
	if err != nil || strings.Contains(string(b), "secret-fixture") || strings.Contains(string(b), "/payload") {
		t.Fatal("URL leaked in evidence", string(b), err)
	}
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := store.InstallRelease(ctx, got.Release, []ArtifactSource{{MirrorSource, got.DownloadURL}}, server.Client())
	if err != nil || !out.Installed.Durable || assetCalls.Load() != 1 {
		t.Fatal(out, err)
	}
	// The resolved identity is reusable without requiring metadata source
	// freshness, network access, or the original payload location.
	server.Close()
	out, err = store.InstallRelease(ctx, got.Release, nil, nil)
	if err != nil || !out.Installed.Reused || len(out.Attempts) != 0 {
		t.Fatal(out, err)
	}
}

func TestResolveLocalReleaseMetadata(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	request := ReleaseRequest{"nodrix", "selected-tag", "linux", "arm64", "selected-asset"}
	digest := versionBytes([]byte("abc")).SHA256
	asset := fmt.Sprintf(`{"name":"selected-asset","state":"uploaded","size":3,"digest":"sha256:%s"}`, digest)
	makeMetadata := func(tag, channel, assets string) string {
		return fmt.Sprintf(`{"tag_name":%q,%s"assets":[%s]}`, tag, channel, assets)
	}
	for _, tc := range []struct {
		name, metadata, channel string
	}{
		{"stable", makeMetadata(request.Version, `"draft":false,"prerelease":false,`, asset), "stable"},
		{"draft", makeMetadata(request.Version, `"draft":true,"prerelease":false,`, asset), "draft"},
		{"unknown", makeMetadata(request.Version, "", asset), "unknown"},
		{"wrong_tag", makeMetadata("different", "", asset), ""},
		{"duplicate", makeMetadata(request.Version, "", asset+","+asset), ""},
		{"missing", makeMetadata(request.Version, "", `{"name":"other"}`), ""},
		{"missing_digest", makeMetadata(request.Version, "", `{"name":"selected-asset","state":"uploaded","size":3}`), ""},
		{"missing_size", makeMetadata(request.Version, "", strings.Replace(asset, `"size":3,`, "", 1)), ""},
		{"not_uploaded", makeMetadata(request.Version, "", strings.Replace(asset, "uploaded", "new", 1)), ""},
		{"bad_digest", makeMetadata(request.Version, "", strings.Replace(asset, digest, "bad", 1)), ""},
		{"trailing", makeMetadata(request.Version, "", asset) + "{}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name)
			file(t, p, []byte(tc.metadata))
			got, err := ResolveGitHubRelease(ctx, request, ArtifactSource{LocalSource, p}, nil)
			if tc.channel == "" {
				if err == nil || got.Release != (ReleaseExecutable{}) || got.DownloadURL != "" || got.Metadata.State != "failed" {
					t.Fatal(got, err)
				}
				return
			}
			if err != nil || got.Channel != tc.channel || got.Release.Identity.SHA256 != digest || got.Release.Identity.Bytes != 3 || got.Metadata.State != "resolved_metadata" {
				t.Fatal(got, err)
			}
		})
	}
}

func TestDiscoverReleaseInventoryAndResolveSelectedArtifact(t *testing.T) {
	ctx := context.Background()
	payload := []byte("a new version outside any reference matrix")
	id := versionBytes(payload)
	var discoveryCalls, exactCalls, assetCalls atomic.Int32
	var server *httptest.Server
	metadata := func(tag string, prerelease bool) string {
		// Report the whole document inventory, even assets that need
		// independent integrity evidence or selection disambiguation.
		return fmt.Sprintf(`{"id":456,"tag_name":%q,"draft":false,"prerelease":%t,"assets":[{"id":789,"name":"native-%s-linux-amd64","state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":%q},{"id":790,"name":"other-architecture.tar.gz","state":"uploaded","size":99},{"id":791,"name":"pending","state":"new","size":%d,"digest":"sha256:%s"}]}`,
			tag, prerelease, tag, id.Bytes, id.SHA256, server.URL+"/asset?credential=secret-fixture", id.Bytes, id.SHA256)
	}
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			discoveryCalls.Add(1)
			fmt.Fprint(w, metadata("arbitrary-future-release", false))
		case "/tag":
			exactCalls.Add(1)
			fmt.Fprint(w, metadata("arbitrary-future-release", false))
		case "/asset":
			assetCalls.Add(1)
			w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	got, err := DiscoverGitHubRelease(ctx, ArtifactSource{OfficialSource, server.URL + "/latest?token=secret-fixture"}, server.Client())
	if err != nil || got.Version != "arbitrary-future-release" || got.Channel != "stable" || got.ReleaseID != 456 ||
		got.Metadata.State != "discovered_metadata" || got.Metadata.Origin != server.URL || len(got.Assets) != 3 {
		t.Fatal(got, err)
	}
	a := got.Assets[0]
	if a.ID != 789 || a.Identity == nil || *a.Identity != id || a.Bytes != id.Bytes ||
		got.Assets[1].Identity != nil || got.Assets[1].Bytes != 99 || got.Assets[2].Identity != nil {
		t.Fatal(got.Assets)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "secret-fixture") || strings.Contains(string(raw), "browser_download_url") {
		t.Fatal("locator leaked", string(raw), err)
	}
	if discoveryCalls.Load() != 1 || exactCalls.Load() != 0 || assetCalls.Load() != 0 {
		t.Fatal("discovery made unintended requests")
	}
	// The existing exact acquisition transaction consumes the dynamic
	// selection with its expected identity. Never execute the asset.
	store, err := CreateVersionStore(ctx, filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	p := ReleaseInstallPlan{
		Request: ReleaseRequest{"native-fixture", got.Version, "linux", "amd64", a.Name},
		Channel: got.Channel, ExpectedIdentity: *a.Identity,
		MetadataSources: []ArtifactSource{{OfficialSource, server.URL + "/tag"}},
		Sources:         []ReleaseAssetSource{{ArtifactSource: ArtifactSource{Kind: OfficialSource}, Advertised: true}},
	}
	installed, err := store.ResolveAndInstallRelease(ctx, p, server.Client())
	if err != nil || installed.Acquisition == nil || !installed.Acquisition.Installed.Durable ||
		installed.Acquisition.Installed.Identity != id || discoveryCalls.Load() != 1 || exactCalls.Load() != 1 || assetCalls.Load() != 1 {
		t.Fatal(installed, err)
	}
	// A later conflicting immutable identity does not silently substitute.
	p.ExpectedIdentity = versionBytes([]byte("different artifact"))
	if _, err = store.ResolveAndInstallRelease(ctx, p, server.Client()); err == nil || assetCalls.Load() != 1 {
		t.Fatal("conflicting selection downloaded", err)
	}
}

func TestDiscoverReleaseDocuments(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	for _, tc := range []struct{ name, doc, channel string }{
		{"stable", `{"tag_name":"v999.4","draft":false,"prerelease":false,"assets":[]}`, "stable"},
		{"preview", `{"tag_name":"new","draft":false,"prerelease":true,"assets":[]}`, "preview"},
		{"draft", `{"tag_name":"draft","draft":true,"assets":[]}`, "draft"},
		{"unknown", `{"tag_name":"non-semver-release","assets":[{"name":"same"},{"name":"same"}]}`, "unknown"},
		{"invalid", `{"assets":[]}`, ""},
		{"null", `null`, ""},
		{"extra", `{"tag_name":"tag"}{}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			file(t, path, []byte(tc.doc))
			got, err := DiscoverGitHubRelease(ctx, ArtifactSource{LocalSource, path}, nil)
			if tc.channel == "" {
				if err == nil || got.Version != "" || got.Metadata.State != "failed" {
					t.Fatal(got, err)
				}
				return
			}
			if err != nil || got.Version == "" || got.Channel != tc.channel || got.Metadata.State != "discovered_metadata" || got.Assets == nil {
				t.Fatal(got, err)
			}
			if tc.name == "unknown" && (len(got.Assets) != 2 || got.Assets[0].Name != got.Assets[1].Name) {
				t.Fatal("ambiguous inventory hidden", got)
			}
		})
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := DiscoverGitHubRelease(cancelled, ArtifactSource{OfficialSource, "https://example.invalid"}, nil); err == nil {
		t.Fatal("cancellation ignored")
	}
}
