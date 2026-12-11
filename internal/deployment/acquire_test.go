package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func releaseFixture(b []byte) ReleaseExecutable {
	return ReleaseExecutable{Component: "nodrix", Version: "fixture-2", OS: runtime.GOOS, Arch: runtime.GOARCH, Identity: versionBytes(b)}
}

func TestReleaseAcquisitionRestrictedOrigin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("selected release bytes")
	release := releaseFixture(payload)
	old := []byte("previous compatible release")
	oldFile := filepath.Join(dir, "known-good")
	file(t, oldFile, old)
	if _, err = s.Install(ctx, versionBytes(old), oldFile); err != nil {
		t.Fatal(err)
	}
	for _, role := range []Role{AgentRole, ControllerRole} {
		if _, err = s.Select(ctx, role, "", versionBytes(old)); err != nil {
			t.Fatal(err)
		}
	}
	var originCalls, mirrorCalls atomic.Int32
	// Simulate international origin blocking without making any external
	// request or modifying host networking. A domestic/configured source
	// remains reachable. The same independently selected digest is used.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalls.Add(1)
		http.Error(w, "private upstream body", http.StatusUnavailableForLegalReasons)
	}))
	defer origin.Close()
	mirror := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mirrorCalls.Add(1)
		switch r.URL.Path {
		case "/wrong":
			w.Write([]byte(strings.Repeat("x", len(payload))))
		case "/extra":
			w.(http.Flusher).Flush() // unknown Content-Length, real chunked body
			w.Write(append(append([]byte(nil), payload...), 'x'))
		case "/short":
			w.(http.Flusher).Flush()
			w.Write(payload[:len(payload)-1])
		case "/redirect":
			http.Redirect(w, r, "/right?secret=fixture-secret", http.StatusFound)
		case "/right":
			w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mirror.Close()
	local := filepath.Join(dir, "local")
	file(t, local, payload)
	sources := []ArtifactSource{
		{OfficialSource, origin.URL + "/hidden?key=fixture-secret"},
		{MirrorSource, mirror.URL + "/wrong"},
		{MirrorSource, mirror.URL + "/extra"},
		{MirrorSource, mirror.URL + "/short"},
		{MirrorSource, mirror.URL + "/redirect"},
		{LocalSource, local},
	}
	out, err := s.InstallRelease(ctx, release, sources, mirror.Client())
	if err != nil || !out.Installed.Published || !out.Installed.Durable || out.Installed.Reused || len(out.Attempts) != 5 {
		t.Fatal(out, err)
	}
	if out.Release != release || originCalls.Load() != 1 || mirrorCalls.Load() != 5 {
		t.Fatal(out, originCalls.Load(), mirrorCalls.Load())
	}
	for i, want := range []string{"source_http", "integrity", "integrity", "integrity", ""} {
		a := out.Attempts[i]
		if a.Index != i || a.Failure != want || a.Origin != []string{origin.URL, mirror.URL, mirror.URL, mirror.URL, mirror.URL}[i] {
			t.Fatal(a, want)
		}
		if i == 4 && a.State != "verified_bytes" || i != 4 && a.State != "failed" {
			t.Fatal(a)
		}
	}
	encoded, err := json.Marshal(out)
	if err != nil || strings.Contains(string(encoded), "fixture-secret") || strings.Contains(string(encoded), "private upstream body") {
		t.Fatal("source secret/body leaked", err)
	}
	if b, err := os.ReadFile(out.Installed.Path); err != nil || string(b) != string(payload) {
		t.Fatal("unexpected installed bytes", err)
	}
	for _, role := range []Role{AgentRole, ControllerRole} {
		if got, err := s.Selected(ctx, role); err != nil || got != versionBytes(old).SHA256 {
			t.Fatal("role selector changed during acquisition", role, got, err)
		}
	}
	// Verified installed bytes require neither an origin nor a local file.
	reused, err := s.InstallRelease(ctx, release, nil, nil)
	if err != nil || !reused.Installed.Reused || !reused.Installed.Durable || len(reused.Attempts) != 0 {
		t.Fatal(reused, err)
	}
	if originCalls.Load() != 1 || mirrorCalls.Load() != 5 {
		t.Fatal("unnecessary repeat acquisition")
	}
	if _, err = s.Select(ctx, AgentRole, versionBytes(old).SHA256, release.Identity); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Select(ctx, AgentRole, release.Identity.SHA256, versionBytes(old)); err != nil {
		t.Fatal("known-good local rollback did not survive", err)
	}
	if got, err := s.Selected(ctx, ControllerRole); err != nil || got != versionBytes(old).SHA256 {
		t.Fatal("controller selection changed", got, err)
	}
}

func TestReleaseAcquisitionLocalFallbackAndNoPartial(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("verified local release")
	release := releaseFixture(payload)
	// A closed listener is a real connection failure, not a mocked
	// successful response. No external destination is involved.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	unreachable := server.URL
	server.Close()
	local := filepath.Join(dir, "local")
	file(t, local, []byte(strings.Repeat("x", len(payload))))
	sources := []ArtifactSource{{OfficialSource, unreachable}, {LocalSource, filepath.Join(dir, "absent")}, {LocalSource, local}}
	out, err := s.InstallRelease(ctx, release, sources, &http.Client{Timeout: time.Second})
	if err == nil || out.Installed.Published || len(out.Attempts) != 3 || out.Attempts[2].Failure != "integrity" {
		t.Fatal(out, err)
	}
	entries, err := os.ReadDir(filepath.Join(dir, "store", versionsDirectory))
	if err != nil || len(entries) != 0 {
		t.Fatal("partial publication or scratch retained", entries, err)
	}
	file(t, local, payload)
	out, err = s.InstallRelease(ctx, release, sources, &http.Client{Timeout: time.Second})
	if err != nil || !out.Installed.Durable || len(out.Attempts) != 3 || out.Attempts[2].State != "verified_bytes" {
		t.Fatal(out, err)
	}
	entries, err = os.ReadDir(filepath.Join(dir, "store", versionsDirectory))
	if err != nil || len(entries) != 1 || entries[0].Name() != release.Identity.SHA256 {
		t.Fatal("unexpected publication inventory", entries, err)
	}
}

func TestReleaseAcquisitionCancellationAndInvalidInstalledBytes(t *testing.T) {
	dir := t.TempDir()
	s, err := CreateVersionStore(context.Background(), filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	release := releaseFixture([]byte("artifact"))
	local := filepath.Join(dir, "local")
	file(t, local, []byte("artifact"))
	ctx, cancel := context.WithCancel(context.Background())
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.(http.Flusher).Flush()
		cancel()
		<-r.Context().Done()
	}))
	defer server.Close()
	out, err := s.InstallRelease(ctx, release, []ArtifactSource{{OfficialSource, server.URL}, {LocalSource, local}}, server.Client())
	if !errors.Is(err, context.Canceled) || out.Installed.Published || len(out.Attempts) != 1 || calls.Load() != 1 {
		t.Fatal(out, err, calls.Load())
	}
	entries, err := os.ReadDir(filepath.Join(dir, "store", versionsDirectory))
	if err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	// A corrupt or foreign existing destination is not an acquisition
	// failure. Never contact a source or overwrite the existing entry.
	foreign := filepath.Dir(s.versionPath(release.Identity.SHA256))
	if err = os.Mkdir(foreign, 0755); err != nil {
		t.Fatal(err)
	}
	out, err = s.InstallRelease(context.Background(), release, []ArtifactSource{{LocalSource, local}}, nil)
	if err == nil || out.Installed.Published || len(out.Attempts) != 0 {
		t.Fatal(out, err)
	}
	entries, err = os.ReadDir(foreign)
	if err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestSourceFailureClassification(t *testing.T) {
	source := sourceFailure{fmt.Errorf("read: %w", os.ErrNotExist)}
	destination := errors.New("write failure")
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{source, true},
		{fmt.Errorf("wrapped: %w", source), true},
		{errors.Join(source, source), true},
		{errors.Join(source, destination), false},
		{destination, false},
	} {
		if got := sourceOnly(tc.err); got != tc.want {
			t.Fatal(tc.err, got, tc.want)
		}
	}
}

func TestStageReleaseInputRetainsNonExecutableVerifiedBytes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	data := []byte("selected private native installer input")
	release := releaseFixture(data)
	bad := filepath.Join(dir, "bad")
	good := filepath.Join(dir, "good")
	file(t, bad, []byte("incorrect"))
	file(t, good, data)
	dst := filepath.Join(dir, "input")
	s, attempts, err := StageReleaseInput(ctx, dst, "asset.tar.gz", release, []ArtifactSource{{Kind: LocalSource, Locator: bad}, {Kind: LocalSource, Locator: good}}, nil)
	if err != nil || !s.Durable || len(attempts) != 2 || s.Selection.Members[0].Executable {
		t.Fatal(s, attempts, err)
	}
	if err = InspectStage(ctx, dst, s.Selection); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dst, "asset.tar.gz"))
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	if _, _, err = StageReleaseInput(ctx, dst, "asset.tar.gz", release, []ArtifactSource{{Kind: LocalSource, Locator: good}}, nil); err == nil {
		t.Fatal("existing asset replaced")
	}
	fail := filepath.Join(dir, "fail")
	if _, _, err = StageReleaseInput(ctx, fail, "asset.tar.gz", release, []ArtifactSource{{Kind: LocalSource, Locator: bad}}, nil); err == nil {
		t.Fatal("bad input accepted")
	}
	if _, err = os.Stat(fail); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unverified stage published", err)
	}
}
