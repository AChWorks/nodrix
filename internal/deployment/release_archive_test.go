package deployment

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

type archiveFixtureMember struct {
	name, payload string
	kind          byte
}

func archiveTar(t *testing.T, members ...archiveFixtureMember) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, m := range members {
		h := &tar.Header{Name: m.name, Mode: 0755, Typeflag: m.kind, Size: int64(len(m.payload))}
		if m.kind == tar.TypeSymlink || m.kind == tar.TypeLink {
			h.Linkname = m.payload
			h.Size = 0
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size != 0 {
			if _, err := w.Write([]byte(m.payload)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveGzip(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func archiveFixture(t *testing.T, raw []byte, members ...ArchiveMemberSelection) (VersionStore, ReleaseArchivePlan) {
	t.Helper()
	dir := t.TempDir()
	s, err := CreateVersionStore(context.Background(), filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "archive.tar.gz")
	file(t, source, raw)
	r := ReleaseExecutable{Component: "native", Version: "arbitrary-new-tag", OS: "linux", Arch: "amd64", Identity: versionBytes(raw)}
	return s, ReleaseArchivePlan{Release: &r, Sources: []ArtifactSource{{LocalSource, source}}, Members: members}
}

func assertArchiveClean(t *testing.T, s VersionStore, versions int) {
	t.Helper()
	staging, err := filepath.Glob(filepath.Join(s.directory, ".nodrix-archive-*"))
	if err != nil || len(staging) != 0 {
		t.Fatal("staging retained", staging, err)
	}
	entries, err := os.ReadDir(filepath.Join(s.directory, versionsDirectory))
	if err != nil || len(entries) != versions {
		t.Fatal("unexpected publication", entries, err)
	}
	for _, role := range []Role{AgentRole, ControllerRole, CLIRole} {
		v, err := s.Selected(context.Background(), role)
		if err != nil || v != "" {
			t.Fatal("acquisition changed a selector", role, v, err)
		}
	}
}

func TestArchiveAcquisitionMultipleMembersFallbackAndReuse(t *testing.T) {
	ctx := context.Background()
	a, b := versionBytes([]byte("server")), versionBytes([]byte("client"))
	raw := archiveGzip(t, append(archiveTar(t,
		archiveFixtureMember{"./release/client", "client", tar.TypeReg},
		archiveFixtureMember{"../../outside", "not materialized", tar.TypeReg},
		archiveFixtureMember{"release/alias", "../../outside", tar.TypeSymlink},
		archiveFixtureMember{"release/server", "server", tar.TypeReg},
	), make([]byte, 1024)...))
	s, p := archiveFixture(t, raw, ArchiveMemberSelection{Name: "release/server", ExpectedIdentity: a}, ArchiveMemberSelection{Name: "release/client"})
	unavailable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer unavailable.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(raw) }))
	defer mirror.Close()
	p.Sources = append([]ArtifactSource{{OfficialSource, unavailable.URL}, {MirrorSource, mirror.URL}}, p.Sources...)
	out, err := s.AcquireReleaseArchive(ctx, p, nil)
	if err != nil || len(out.Members) != 2 || len(out.Attempts) != 2 || out.Attempts[0].Failure != "source_http" || out.Attempts[1].State != "verified_bytes" {
		t.Fatal(out, err)
	}
	for i, want := range []artifact.Identity{a, b} {
		m := out.Members[i]
		if m.Name != p.Members[i].Name || m.Identity != want || m.Installed == nil || !m.Installed.Durable || m.Installed.Reused {
			t.Fatal(m)
		}
		path, err := s.VerifiedExecutable(ctx, want)
		if err != nil || path != m.Installed.Path {
			t.Fatal(path, err)
		}
	}
	assertArchiveClean(t, s, 2)
	p.Sources = p.Sources[2:]
	out, err = s.AcquireReleaseArchive(ctx, p, nil)
	if err != nil || !out.Members[0].Installed.Reused || !out.Members[1].Installed.Reused {
		t.Fatal(out, err)
	}
	assertArchiveClean(t, s, 2)
}

func TestArchiveAcquisitionRejectsInvalidBeforePublication(t *testing.T) {
	good := archiveTar(t, archiveFixtureMember{"server", "server", tar.TypeReg}, archiveFixtureMember{"client", "client", tar.TypeReg})
	wrapped := archiveGzip(t, good)
	corrupt := bytes.Clone(wrapped)
	corrupt[len(corrupt)-8] ^= 1
	for _, tc := range []struct {
		name    string
		raw     []byte
		members []ArchiveMemberSelection
		class   string
	}{
		{"bad gzip", []byte("not gzip"), nil, "integrity"},
		{"bad tar", archiveGzip(t, bytes.Repeat([]byte("x"), 512)), nil, "integrity"},
		{"truncated gzip", wrapped[:len(wrapped)-4], nil, "integrity"},
		{"corrupt footer", corrupt, nil, "integrity"},
		{"truncated tar member", archiveGzip(t, good[:515]), nil, "integrity"},
		{"concatenated tar", archiveGzip(t, append(bytes.Clone(good), good...)), nil, "integrity"},
		{"concatenated gzip tar", append(bytes.Clone(wrapped), wrapped...), nil, "integrity"},
		{"duplicate selected", archiveGzip(t, archiveTar(t, archiveFixtureMember{"server", "server", tar.TypeReg}, archiveFixtureMember{"./server", "again", tar.TypeReg})), nil, "integrity"},
		{"symlink", archiveGzip(t, archiveTar(t, archiveFixtureMember{"server", "client", tar.TypeSymlink})), nil, "integrity"},
		{"hardlink", archiveGzip(t, archiveTar(t, archiveFixtureMember{"server", "client", tar.TypeLink})), nil, "integrity"},
		{"traversal alias", archiveGzip(t, archiveTar(t, archiveFixtureMember{"a/../server", "server", tar.TypeReg})), nil, "not_found"},
		{"missing second", wrapped, []ArchiveMemberSelection{{Name: "server"}, {Name: "absent"}}, "not_found"},
		{"wrong member digest", wrapped, []ArchiveMemberSelection{{Name: "server"}, {Name: "client", ExpectedIdentity: versionBytes([]byte("wrong!"))}}, "integrity"},
		{"wrong member length", wrapped, []ArchiveMemberSelection{{Name: "server", ExpectedIdentity: versionBytes([]byte("wrong"))}}, "integrity"},
		{"duplicate selection", wrapped, []ArchiveMemberSelection{{Name: "server"}, {Name: "./server"}}, "validation"},
		{"unsafe selection", wrapped, []ArchiveMemberSelection{{Name: "../server"}}, "validation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			members := tc.members
			if members == nil {
				members = []ArchiveMemberSelection{{Name: "server"}}
			}
			s, p := archiveFixture(t, tc.raw, members...)
			out, err := s.AcquireReleaseArchive(context.Background(), p, nil)
			if err == nil || diagnostic.Describe(err).Class != tc.class {
				t.Fatal(out, err, diagnostic.Describe(err))
			}
			assertArchiveClean(t, s, 0)
		})
	}
}

func TestArchiveAcquisitionPartialPublicationReconcile(t *testing.T) {
	ctx := context.Background()
	raw := archiveGzip(t, archiveTar(t, archiveFixtureMember{"first", "first", tar.TypeReg}, archiveFixtureMember{"second", "second", tar.TypeReg}))
	s, p := archiveFixture(t, raw, ArchiveMemberSelection{Name: "first"}, ArchiveMemberSelection{Name: "second"})
	first, second := versionBytes([]byte("first")), versionBytes([]byte("second"))
	foreign := filepath.Join(s.directory, versionsDirectory, second.SHA256)
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	foreignFile := filepath.Join(foreign, "foreign")
	file(t, foreignFile, []byte("preserve"))
	out, err := s.AcquireReleaseArchive(ctx, p, nil)
	if err == nil || len(out.Members) != 2 || out.Members[0].Installed == nil || !out.Members[0].Installed.Durable || out.Members[1].Installed == nil || out.Members[1].Installed.Published || out.Members[1].Installed.Durable {
		t.Fatal(out, err)
	}
	got, err := os.ReadFile(foreignFile)
	if err != nil || string(got) != "preserve" {
		t.Fatal(got, err)
	}
	assertArchiveClean(t, s, 2)
	if _, err = s.VerifiedExecutable(ctx, first); err != nil {
		t.Fatal(err)
	}
	// Simulate the operator resolving the conflicting fixture. No acquisition
	// attempt may remove the foreign entry on its own.
	if err = os.Remove(foreignFile); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(foreign); err != nil {
		t.Fatal(err)
	}
	out, err = s.AcquireReleaseArchive(ctx, p, nil)
	if err != nil || !out.Members[0].Installed.Reused || !out.Members[1].Installed.Durable {
		t.Fatal(out, err)
	}
	assertArchiveClean(t, s, 2)
}

func TestArchiveAcquisitionCancellationAndIdentity(t *testing.T) {
	raw := archiveGzip(t, archiveTar(t, archiveFixtureMember{"server", "server", tar.TypeReg}))
	s, p := archiveFixture(t, raw, ArchiveMemberSelection{Name: "server"})
	ctx, cancel := context.WithCancel(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { cancel(); <-r.Context().Done() }))
	defer server.Close()
	p.Sources = append([]ArtifactSource{{OfficialSource, server.URL}}, p.Sources...)
	out, err := s.AcquireReleaseArchive(ctx, p, nil)
	if !errors.Is(err, context.Canceled) || len(out.Attempts) != 1 {
		t.Fatal(out, err)
	}
	assertArchiveClean(t, s, 0)
	p.Sources = p.Sources[1:]
	p.Release.Identity = versionBytes([]byte("other artifact"))
	out, err = s.AcquireReleaseArchive(context.Background(), p, nil)
	if err == nil || len(out.Attempts) != 1 || out.Attempts[0].Failure != "integrity" {
		t.Fatal(out, err)
	}
	assertArchiveClean(t, s, 0)
}

func TestArchiveAcquisitionMetadataWithoutDigest(t *testing.T) {
	raw := archiveGzip(t, archiveTar(t, archiveFixtureMember{"server", "server", tar.TypeReg}))
	s, p := archiveFixture(t, raw, ArchiveMemberSelection{Name: "server"})
	meta := filepath.Join(filepath.Dir(s.directory), "metadata.json")
	file(t, meta, []byte(fmt.Sprintf(`{"tag_name":"tag","draft":false,"prerelease":false,"assets":[{"name":"archive","state":"uploaded","size":%d}]}`, len(raw))))
	p.ReleaseInstall = &ReleaseInstallPlan{Request: ReleaseRequest{"native", "tag", "linux", "amd64", "archive"}, Channel: "stable", MetadataSources: []ArtifactSource{{LocalSource, meta}}, Sources: []ReleaseAssetSource{{ArtifactSource: p.Sources[0]}}, ExpectedIdentity: p.Release.Identity}
	p.Release, p.Sources = nil, nil
	out, err := s.AcquireReleaseArchive(context.Background(), p, nil)
	if err != nil || out.Resolution == nil || out.Resolution.IdentitySource != "independent_selection" || len(out.Members) != 1 || !out.Members[0].Installed.Durable {
		t.Fatal(out, err)
	}
	assertArchiveClean(t, s, 1)
}

func TestStageNativeArchiveInput(t *testing.T) {
	ctx := context.Background()
	raw := archiveGzip(t, archiveTar(t,
		archiveFixtureMember{"install.sh", "selected native script", tar.TypeReg},
		archiveFixtureMember{"other", "not extracted", tar.TypeReg},
	))
	s, p := archiveFixture(t, raw, ArchiveMemberSelection{Name: "install.sh"})
	p.Sources = append([]ArtifactSource{{LocalSource, filepath.Join(s.directory, "absent")}}, p.Sources...)
	dir := filepath.Join(filepath.Dir(s.directory), "native-input")
	out, staged, err := StageReleaseArchiveInput(ctx, dir, "original.tar.gz", p, nil)
	if err != nil || !staged.Published || !staged.Durable || len(out.Attempts) != 2 || out.Attempts[0].State != "failed" ||
		out.Attempts[1].State != "verified_bytes" || len(staged.Selection.Members) != 2 || out.Members[0].Installed != nil {
		t.Fatal(out, staged, err)
	}
	if err := InspectStage(ctx, dir, staged.Selection); err != nil {
		t.Fatal(err)
	}
	for _, m := range staged.Selection.Members {
		if m.Executable {
			t.Fatal("native source staged as an executable")
		}
	}
	if _, _, err := StageReleaseArchiveInput(ctx, dir, "original.tar.gz", p, nil); err == nil {
		t.Fatal("replaced existing input")
	}
	if err := InspectStage(ctx, dir, staged.Selection); err != nil {
		t.Fatal("overwrote existing input", err)
	}
	if _, _, err := StageReleaseArchiveInput(ctx, dir+"-bad", "member-0", p, nil); err == nil {
		t.Fatal("accepted colliding archive name")
	}
	p.Members = []ArchiveMemberSelection{{Name: "missing"}}
	if _, _, err := StageReleaseArchiveInput(ctx, dir+"-bad", "original.tar.gz", p, nil); err == nil {
		t.Fatal("accepted missing member")
	}
	if _, err := os.Stat(dir + "-bad"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published invalid stage", err)
	}
	assertArchiveClean(t, s, 0)
}

// Reader.Next, rather than our extractor, normalizes historical regular
// file headers. Preserve valid upstream archive compatibility.
func TestArchiveAcquisitionHistoricalRegularHeader(t *testing.T) {
	raw := archiveTar(t, archiveFixtureMember{"selected", "fixture bytes", tar.TypeReg})
	if len(raw) < 512 || raw[156] != tar.TypeReg {
		t.Fatal("unexpected fixture header")
	}
	raw[156] = 0
	copy(raw[148:156], "        ")
	sum := 0
	for _, b := range raw[:512] {
		sum += int(b)
	}
	copy(raw[148:156], fmt.Sprintf("%06o\x00 ", sum))
	want := versionBytes([]byte("fixture bytes"))
	s, p := archiveFixture(t, archiveGzip(t, raw), ArchiveMemberSelection{Name: "selected", ExpectedIdentity: want})
	out, err := s.AcquireReleaseArchive(context.Background(), p, nil)
	if err != nil || len(out.Members) != 1 || out.Members[0].Identity != want || out.Members[0].Installed == nil || !out.Members[0].Installed.Durable {
		t.Fatal("historical regular file not accepted", err)
	}
	assertArchiveClean(t, s, 1)
}
