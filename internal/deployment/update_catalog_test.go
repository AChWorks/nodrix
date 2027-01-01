package deployment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
)

func candidateFixture(payload []byte) updateManifest {
	name := "nodrix-linux-amd64"
	id := versionBytes(payload)
	return updateManifest{
		Channel: "preview", Generation: UpdateGeneration(), Asset: name,
		Release: ReleaseExecutable{"nodrix", "v1.0.0-dev.10", "linux", "amd64", id},
		Notes:   "Short release\nیادداشت\u001b\u202e", Artifacts: map[string]artifact.Identity{name: id},
	}
}

func TestUpdateCatalogLocal(t *testing.T) {
	source := ArtifactSource{LocalSource, t.TempDir()}
	binary := []byte("target")
	m := candidateFixture(binary)
	raw, _ := json.Marshal(m)
	file(t, filepath.Join(source.Locator, "candidate.json"), raw)
	file(t, filepath.Join(source.Locator, m.Asset), binary)
	ctx := t.Context()
	u, err := CheckUpdate(ctx, source, "preview", "linux", "amd64", nil)
	if err != nil || !u.Compatible || u.Release != m.Release || u.CheckedAt.IsZero() || u.Notes != "Short release\nیادداشت" {
		t.Fatal(u, err)
	}
	other := versionBytes([]byte("old bytes"))
	for version, state := range map[string]string{"v1.0.0-dev.2": "available", "opaque": "available", "v1.0.0-dev.10": "unsupported", "v1.0.0": "newer", "v1.0.0-dev.11": "newer"} {
		if got := u.State(version, other); got != state {
			t.Errorf("current %s: %s, want %s", version, got, state)
		}
	}
	if u.State("", m.Release.Identity) != "current" {
		t.Fatal("matching bytes not current")
	}
	for _, tc := range []struct{ channel, arch, reason string }{{"stable", "amd64", "channel"}, {"preview", "arm64", "platform"}} {
		obs, e := CheckUpdate(ctx, source, tc.channel, "linux", tc.arch, nil)
		if e != nil || obs.Compatible || obs.Reason != tc.reason || obs.State("", other) != "unsupported" {
			t.Fatal(obs, e)
		}
	}
	second := ArtifactSource{LocalSource, t.TempDir()}
	file(t, filepath.Join(second.Locator, "candidate.json"), raw)
	file(t, filepath.Join(second.Locator, m.Asset), binary)
	if _, err = ResolveUpdate(ctx, second, u, nil); err == nil {
		t.Fatal("accepted replaced local source")
	}
	for _, mutate := range []func(*UpdateRelease){
		func(r *UpdateRelease) { r.Release.Version = "changed" },
		func(r *UpdateRelease) { r.Generation = "other" },
		func(r *UpdateRelease) { r.Channel = "stable" },
		func(r *UpdateRelease) { r.Release.Identity = other },
	} {
		reviewed := u
		mutate(&reviewed)
		if _, err = ResolveUpdate(ctx, source, reviewed, nil); err == nil {
			t.Fatal("accepted changed review", reviewed)
		}
	}
	sources, err := ResolveUpdate(ctx, source, u, nil)
	if err != nil || len(sources) != 1 || sources[0].Locator != filepath.Join(source.Locator, m.Asset) {
		t.Fatal(sources, err)
	}
	store, err := CreateVersionStore(ctx, filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	file(t, sources[0].Locator, []byte("forged"))
	if _, err = store.InstallRelease(ctx, u.Release, sources, nil); err == nil {
		t.Fatal("accepted tampered bytes")
	}
	file(t, sources[0].Locator, binary)
	if _, err = store.InstallRelease(ctx, u.Release, sources, nil); err != nil {
		t.Fatal(err)
	}
	if selected, err := store.Selected(ctx, ControllerRole); err != nil || selected != "" {
		t.Fatal("unexpected selection", selected, err)
	}
}

func TestUpdateCatalogRejectedLocal(t *testing.T) {
	ctx := t.Context()
	source := ArtifactSource{LocalSource, t.TempDir()}
	manifest := filepath.Join(source.Locator, "candidate.json")
	payload := []byte("candidate")
	file(t, filepath.Join(source.Locator, "nodrix-linux-amd64"), payload)
	for _, tc := range []struct {
		name, reason string
		change       func(*updateManifest)
	}{
		{"legacy", "fresh_install", func(m *updateManifest) { m.Generation = "" }},
		{"incompatible", "generation", func(m *updateManifest) { m.Generation += "-other" }},
		{"untrusted_member", "", func(m *updateManifest) { m.Asset = "../elsewhere"; m.Artifacts[m.Asset] = m.Release.Identity }},
		{"unbound", "", func(m *updateManifest) { m.Artifacts = nil }},
		{"conflict", "", func(m *updateManifest) { m.Release.Identity.Bytes++ }},
		{"version", "", func(m *updateManifest) { m.Release.Version = "bad\nlabel" }},
		{"wrong_component", "", func(m *updateManifest) { m.Release.Component = "engine" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := candidateFixture(payload)
			tc.change(&m)
			raw, _ := json.Marshal(m)
			file(t, manifest, raw)
			obs, err := CheckUpdate(ctx, source, "preview", "linux", "amd64", nil)
			if obs.Compatible || (err != nil) != (tc.reason == "") || obs.Reason != tc.reason {
				t.Fatal(obs, err)
			}
		})
	}
	m := candidateFixture(payload)
	raw, _ := json.Marshal(m)
	file(t, manifest, raw)
	reject := func() {
		t.Helper()
		if _, err := CheckUpdate(ctx, source, "preview", "linux", "amd64", nil); err == nil || strings.Contains(err.Error(), source.Locator) {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(manifest, 0666); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Chmod(manifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(manifest, manifest+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(manifest+".other", manifest); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	reject()
	file(t, manifest, append(raw, []byte("{}")...))
	reject()
	file(t, manifest, raw)
	file(t, filepath.Join(source.Locator, "INCOMPLETE"), nil)
	reject()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := CheckUpdate(canceled, source, "preview", "linux", "amd64", nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestUpdateCatalogMirror(t *testing.T) {
	payload := []byte("trusted binary")
	m := candidateFixture(payload)
	var downloads, escaped atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		escaped.Add(1)
	}))
	defer foreign.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mirror/candidate.json":
			json.NewEncoder(w).Encode(m)
		case "/mirror/" + m.Asset:
			downloads.Add(1)
			w.Write(payload)
		case "/unsafe/candidate.json":
			http.Redirect(w, r, foreign.URL+"/candidate.json", http.StatusFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	ctx := t.Context()
	client := server.Client()
	source := ArtifactSource{MirrorSource, server.URL + "/mirror?token=fixture-secret"}
	got, err := CheckUpdate(ctx, source, "preview", "linux", "amd64", client)
	if err != nil || !got.Compatible {
		t.Fatal(got, err)
	}
	raw, _ := json.Marshal(got)
	if bytes.Contains(raw, []byte("fixture-secret")) {
		t.Fatal("mirror locator in release")
	}
	routes, err := ResolveUpdate(ctx, source, got, client)
	if err != nil || downloads.Load() != 0 {
		t.Fatal("binary fetched during review", err, downloads.Load())
	}
	store, err := CreateVersionStore(ctx, filepath.Join(t.TempDir(), "store"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.InstallRelease(ctx, got.Release, routes, UpdateClient(client)); err != nil || downloads.Load() != 1 {
		t.Fatal(err, downloads.Load())
	}
	for _, s := range []ArtifactSource{
		{MirrorSource, server.URL + "/missing?token=fixture-secret"},
		{MirrorSource, server.URL + "/unsafe?token=fixture-secret"},
		{OfficialSource, server.URL + "/mirror"},
		{MirrorSource, "http://mirror.invalid/fixture-secret"},
	} {
		if _, err = CheckUpdate(ctx, s, "preview", "linux", "amd64", client); err == nil || strings.Contains(err.Error(), "fixture-secret") {
			t.Fatal("unsafe or unavailable source", err)
		}
	}
	if escaped.Load() != 0 {
		t.Fatal("cross-origin redirect followed")
	}
}

type catalogTransport func(*http.Request) (*http.Response, error)

func (f catalogTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUpdateCatalogGitHub(t *testing.T) {
	payload := []byte("exact binary")
	m := candidateFixture(payload)
	m.Channel = "stable"
	m.Release.Version = "v1.0.0"
	candidate, _ := json.Marshal(m)
	asset := func(name string, raw []byte) releaseMetadataAsset {
		id := versionBytes(raw)
		return releaseMetadataAsset{Name: name, State: "uploaded", Size: id.Bytes, Digest: "sha256:" + id.SHA256, URL: "https://untrusted.invalid"}
	}
	yes, no := true, false
	stable := catalogRelease{releaseMetadata{Tag: m.Release.Version, Draft: &no, Prerelease: &no, Assets: []releaseMetadataAsset{asset(m.Asset, payload), asset("candidate.json", candidate)}}, "stable notes"}
	preview := stable
	preview.Tag, preview.Prerelease, preview.Body = "v1.0.0-preview.6", &yes, "preview notes"
	draft := preview
	draft.Draft = &yes
	second := []catalogRelease{stable}
	client := &http.Client{Timeout: time.Second, Transport: catalogTransport(func(r *http.Request) (*http.Response, error) {
		headers := make(http.Header)
		var data []byte
		switch r.URL.String() {
		case "https://api.github.com/repos/AChWorks/nodrix/releases?per_page=100&page=1":
			data, _ = json.Marshal([]catalogRelease{draft, preview})
			headers.Set("Link", `<https://untrusted.invalid/page2>; rel="next"`)
		case "https://api.github.com/repos/AChWorks/nodrix/releases?per_page=100&page=2":
			data, _ = json.Marshal(second)
		case "https://github.com/AChWorks/nodrix/releases/download/v1.0.0/candidate.json":
			data = candidate
		default:
			t.Errorf("unexpected request %s", r.URL)
			return nil, errors.New("unexpected request")
		}
		return &http.Response{StatusCode: http.StatusOK, Header: headers, Request: r, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}
	ctx := t.Context()
	source := ArtifactSource{Kind: OfficialSource}
	got, err := CheckUpdate(ctx, source, "stable", "linux", "amd64", client)
	if err != nil || !got.Compatible || got.Release != m.Release || got.Notes != "stable notes" {
		t.Fatal(got, err)
	}
	routes, err := ResolveUpdate(ctx, source, got, client)
	if err != nil || len(routes) != 1 || routes[0].Locator != "https://github.com/AChWorks/nodrix/releases/download/v1.0.0/nodrix-linux-amd64" {
		t.Fatal(routes, err)
	}
	p, err := CheckUpdate(ctx, source, "preview", "linux", "amd64", client)
	if err != nil || p.Compatible || p.Reason != "fresh_install" || p.Notes != "preview notes" {
		t.Fatal(p, err)
	}
	if _, err = ResolveUpdate(ctx, source, p, client); err == nil {
		t.Fatal("Preview admitted")
	}
	p, err = CheckUpdate(ctx, source, "preview", "linux", "arm64", client)
	if err != nil || p.Compatible || p.Reason != "platform" {
		t.Fatal(p, err)
	}
	candidate = append(candidate, ' ')
	if _, err = CheckUpdate(ctx, source, "stable", "linux", "amd64", client); err == nil {
		t.Fatal("changed candidate accepted")
	}
	second[0].Assets = append(second[0].Assets, second[0].Assets[0])
	if _, err = CheckUpdate(ctx, source, "stable", "linux", "amd64", client); err == nil {
		t.Fatal("duplicate asset accepted")
	}
	second = []catalogRelease{}
	p, err = CheckUpdate(ctx, source, "stable", "linux", "amd64", client)
	if err != nil || p.Compatible || p.Reason != "no_release" || p.State("", artifact.Identity{}) != "unavailable" {
		t.Fatal(p, err)
	}
}
