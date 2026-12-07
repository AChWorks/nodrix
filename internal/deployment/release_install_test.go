package deployment

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestResolveAndInstallReleaseFallbackAndReuse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	bytes := []byte("verified selected release")
	expected := versionBytes(bytes)
	var originCalls, metadataCalls, assetCalls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		w.WriteHeader(http.StatusUnavailableForLegalReasons)
	}))
	defer origin.Close()
	var mirror *httptest.Server
	mirror = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata":
			metadataCalls.Add(1)
			fmt.Fprintf(w, `{"tag_name":"v1","draft":false,"prerelease":false,"assets":[{"name":"selected","state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":%q}]}`, expected.Bytes, expected.SHA256, origin.URL+"/asset?secret=fixture")
		case "/wrong":
			assetCalls.Add(1)
			w.Write([]byte(strings.Repeat("x", len(bytes))))
		case "/right":
			assetCalls.Add(1)
			w.Write(bytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mirror.Close()
	p := ReleaseInstallPlan{Request: ReleaseRequest{"nodrix", "v1", "linux", "amd64", "selected"}, Channel: "stable",
		MetadataSources: []ArtifactSource{{OfficialSource, origin.URL + "/metadata?secret=fixture"}, {MirrorSource, mirror.URL + "/metadata"}},
		Sources: []ReleaseAssetSource{{ArtifactSource: ArtifactSource{Kind: OfficialSource}, Advertised: true},
			{ArtifactSource: ArtifactSource{MirrorSource, mirror.URL + "/wrong"}},
			{ArtifactSource: ArtifactSource{MirrorSource, mirror.URL + "/right"}}}}
	out, err := store.ResolveAndInstallRelease(ctx, p, mirror.Client())
	if err != nil || out.Resolution == nil || out.Resolution.Release.Identity != expected || out.Acquisition == nil || !out.Acquisition.Installed.Durable || len(out.MetadataAttempts) != 2 || len(out.Acquisition.Attempts) != 3 {
		t.Fatal(out, err)
	}
	if originCalls.Load() != 2 || metadataCalls.Load() != 1 || assetCalls.Load() != 2 || out.MetadataAttempts[0].Failure != "source_http" || out.MetadataAttempts[1].State != "resolved_metadata" || out.Acquisition.Attempts[1].Failure != "integrity" {
		t.Fatal(out, originCalls.Load(), metadataCalls.Load(), assetCalls.Load())
	}
	raw, err := json.Marshal(out)
	if err != nil || strings.Contains(string(raw), "secret=fixture") || strings.Contains(string(raw), "/asset") {
		t.Fatal("source locator leaked", err)
	}
	// Metadata can be selected from a retained file while every network
	// asset source is unavailable. The verified artifact is reused.
	retained := filepath.Join(dir, "metadata.json")
	file(t, retained, []byte(fmt.Sprintf(`{"tag_name":"v1","draft":false,"prerelease":false,"assets":[{"name":"selected","state":"uploaded","size":%d,"digest":"sha256:%s"}]}`, expected.Bytes, expected.SHA256)))
	p.MetadataSources = []ArtifactSource{{LocalSource, retained}}
	out, err = store.ResolveAndInstallRelease(ctx, p, nil)
	if err != nil || out.Acquisition == nil || !out.Acquisition.Installed.Reused || len(out.Acquisition.Attempts) != 0 || originCalls.Load() != 2 || assetCalls.Load() != 2 {
		t.Fatal(out, err)
	}
	p.Channel = "preview"
	out, err = store.ResolveAndInstallRelease(ctx, p, nil)
	if err == nil || out.Acquisition != nil || out.Resolution != nil || out.MetadataAttempts[0].Failure != "conflict" {
		t.Fatal("channel silently reinterpreted", out, err)
	}
}

func TestResolveAndInstallReleaseNoImplicitAssetContact(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("selected exact bytes")
	expected := versionBytes(payload)
	var contacted atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacted.Add(1); w.Write(payload) }))
	defer remote.Close()
	metadata := filepath.Join(dir, "meta")
	file(t, metadata, []byte(fmt.Sprintf(`{"tag_name":"tag","draft":false,"prerelease":true,"assets":[{"name":"asset","state":"uploaded","size":%d,"digest":"sha256:%s","browser_download_url":%q}]}`, expected.Bytes, expected.SHA256, remote.URL)))
	local := filepath.Join(dir, "local")
	file(t, local, payload)
	p := ReleaseInstallPlan{Request: ReleaseRequest{"component", "tag", "linux", "amd64", "asset"}, Channel: "preview", MetadataSources: []ArtifactSource{{LocalSource, metadata}}, Sources: []ReleaseAssetSource{{ArtifactSource: ArtifactSource{LocalSource, local}}}}
	p.ExpectedIdentity = versionBytes([]byte("independently selected different bytes"))
	p.Sources = []ReleaseAssetSource{{ArtifactSource: ArtifactSource{Kind: MirrorSource}, Advertised: true}}
	conflict, err := s.ResolveAndInstallRelease(ctx, p, nil)
	if err == nil || conflict.Acquisition != nil || conflict.Resolution != nil || contacted.Load() != 0 ||
		len(conflict.MetadataAttempts) != 1 || conflict.MetadataAttempts[0].Failure != "conflict" {
		t.Fatal("conflicting accepted metadata contacted asset or acquired bytes", conflict, err)
	}
	p.ExpectedIdentity = expected
	p.Sources = []ReleaseAssetSource{{ArtifactSource: ArtifactSource{LocalSource, local}}}
	out, err := s.ResolveAndInstallRelease(ctx, p, nil)
	if err != nil || out.Acquisition == nil || !out.Acquisition.Installed.Durable || contacted.Load() != 0 {
		t.Fatal(out, err)
	}
	p.MetadataSources = []ArtifactSource{{LocalSource, filepath.Join(dir, "missing")}}
	out, err = s.ResolveAndInstallRelease(ctx, p, nil)
	if err == nil || out.Acquisition != nil || contacted.Load() != 0 {
		t.Fatal("unresolved metadata selected bytes", out, err)
	}
}
