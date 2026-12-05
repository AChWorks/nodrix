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
