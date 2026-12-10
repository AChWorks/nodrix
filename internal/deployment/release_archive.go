package deployment

import (
	"archive/tar"
	"compress/flate"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// ArchiveMemberSelection identifies one regular member in an already
// authenticated tar.gz release asset. An independent member identity is
// optional: if omitted, derive it from the exact verified archive bytes.
// The archive path is never a destination filesystem path.
type ArchiveMemberSelection struct {
	Name             string            `json:"name"`
	ExpectedIdentity artifact.Identity `json:"expected_identity,omitzero"`
}

type ReleaseArchivePlan struct {
	Release        *ReleaseExecutable       `json:"release,omitempty"`
	Sources        []ArtifactSource         `json:"sources,omitempty"`
	ReleaseInstall *ReleaseInstallPlan      `json:"release_install,omitempty"`
	Members        []ArchiveMemberSelection `json:"members"`
}

type ArchiveMemberResult struct {
	Name      string            `json:"name"`
	Identity  artifact.Identity `json:"identity"`
	Installed *InstalledVersion `json:"installed,omitempty"`
}

type ReleaseArchiveResult struct {
	Archive          *ReleaseExecutable    `json:"archive,omitempty"`
	MetadataAttempts []AcquisitionAttempt  `json:"metadata_attempts,omitempty"`
	Resolution       *ResolvedRelease      `json:"resolution,omitempty"`
	Attempts         []AcquisitionAttempt  `json:"attempts,omitempty"`
	Members          []ArchiveMemberResult `json:"members,omitempty"`
}

func archiveError(class, detail string) error {
	return diagnostic.Known("deployment.release_archive", class, errors.New(detail))
}

// Normalize the ordinary tar "./" spelling, without conflating traversal,
// aliases or absolute paths with the selected member name.
func archiveMemberName(name string) (string, bool) {
	for strings.HasPrefix(name, "./") {
		name = strings.TrimPrefix(name, "./")
	}
	return name, name != "" && name != "." && name != ".." &&
		!strings.HasPrefix(name, "../") && !strings.ContainsRune(name, 0) &&
		!path.IsAbs(name) && path.Clean(name) == name
}

type archiveContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r archiveContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

// AcquireReleaseArchive uses the same exact release resolution, ordered
// accepted sources and streaming verification as raw executable acquisition.
// Verify the whole archive first, then stage all selected regular members
// privately before publishing any executable into the existing VersionStore.
// This is not a package installer or a runtime selection/activation. Each
// published member has its own immutable identity and durability receipt;
// a retry after a partial publication can reuse the verified member.
func (s VersionStore) AcquireReleaseArchive(ctx context.Context, p ReleaseArchivePlan, client *http.Client) (out ReleaseArchiveResult, err error) {
	selected, err := selectedArchiveMembers(p)
	if err != nil {
		return out, err
	}
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	release, sources, err := resolveArchiveRelease(ctx, p, client, &out)
	if err != nil {
		return out, err
	}

	// The existing store owns this private temporary directory. It has no
	// selectors and is never executable or published as an installed version.
	dir, err := os.MkdirTemp(s.directory, ".nodrix-archive-")
	if err != nil {
		return out, diagnostic.Wrap("deployment.archive_stage", err)
	}
	defer func() {
		err = errors.Join(err, diagnostic.Wrap("deployment.archive_cleanup", os.RemoveAll(dir)))
	}()
	stage, err := os.OpenRoot(dir)
	if err != nil {
		return out, err
	}
	defer stage.Close()
	const archiveName = "release.tar.gz"
	if err = acquireSelectedMember(ctx, stage, Member{Name: archiveName, Identity: release.Identity}, sources, client, &out.Attempts); err != nil {
		return out, err
	}
	observed, err := extractArchiveMembers(ctx, stage, archiveName, p.Members, selected)
	if err != nil {
		return out, err
	}
	out.Members = observed
	for i := range out.Members {
		if err = ctx.Err(); err != nil {
			return out, err
		}
		member := &out.Members[i]
		installed, e := s.Install(ctx, member.Identity, filepath.Join(dir, archiveStageMember(i)))
		if installed.Path != "" {
			member.Installed = &installed
		}
		if e != nil {
			return out, e
		}
	}
	return out, nil
}

// Both executable publication and private native installer staging use the
// same release selection and exact archive member validation.
func selectedArchiveMembers(p ReleaseArchivePlan) (map[string]int, error) {
	if (p.Release == nil) == (p.ReleaseInstall == nil) || p.ReleaseInstall != nil && len(p.Sources) != 0 || len(p.Members) == 0 {
		return nil, archiveError("validation", "select one exact tar.gz release source plan and at least one regular member")
	}
	selected := make(map[string]int, len(p.Members))
	for i, m := range p.Members {
		name, ok := archiveMemberName(m.Name)
		if !ok || m.ExpectedIdentity != (artifact.Identity{}) && !validVersion(m.ExpectedIdentity) {
			return nil, archiveError("validation", "invalid selected archive member or expected identity")
		}
		if _, exists := selected[name]; exists {
			return nil, archiveError("validation", "duplicate selected archive member")
		}
		selected[name] = i
	}
	return selected, nil
}

func resolveArchiveRelease(ctx context.Context, p ReleaseArchivePlan, client *http.Client, out *ReleaseArchiveResult) (*ReleaseExecutable, []ArtifactSource, error) {
	release, sources := p.Release, p.Sources
	if p.ReleaseInstall != nil {
		resolution, resolvedSources, e := resolveReleaseSources(ctx, *p.ReleaseInstall, client)
		out.MetadataAttempts, out.Resolution = resolution.MetadataAttempts, resolution.Resolution
		if e != nil {
			return nil, nil, e
		}
		release, sources = &resolution.Resolution.Release, resolvedSources
	}
	if release.Component == "" || release.Version == "" || release.OS == "" || release.Arch == "" || !validVersion(release.Identity) {
		return nil, nil, archiveError("validation", "exact release/component/platform and archive identity required")
	}
	out.Archive = release

	return release, sources, nil
}

// StageReleaseArchiveInput retains the authenticated archive and selected
// regular members as private data (never installed executable versions).
// A native installer can consume the original verified archive using its
// own format, names and maintenance contract. The stage is no-replace and
// durable; partial publication is reported by the existing Staged receipt.
// Members use internal indexed names; no archive path is materialized.
func StageReleaseArchiveInput(ctx context.Context, directory, archiveName string, p ReleaseArchivePlan, client *http.Client) (out ReleaseArchiveResult, staged Staged, err error) {
	selected, err := selectedArchiveMembers(p)
	if err != nil {
		return out, staged, err
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" || !validMemberName(archiveName) {
		return out, staged, archiveError("validation", "select a new absolute private directory and archive basename")
	}
	if p.ReleaseInstall != nil && p.ReleaseInstall.Request.Asset != archiveName {
		return out, staged, archiveError("conflict", "archive name differs from selected metadata asset")
	}
	for i := range p.Members {
		if archiveName == archiveStageMember(i) {
			return out, staged, archiveError("validation", "archive name conflicts with selected staging member")
		}
	}
	if err = TrustedInstallDirectory(filepath.Dir(directory)); err != nil {
		return out, staged, err
	}
	release, sources, err := resolveArchiveRelease(ctx, p, client, &out)
	if err != nil {
		return out, staged, err
	}
	selection := Selection{Component: release.Component, Version: release.Version, Members: []Member{{Name: archiveName, Identity: release.Identity}}}
	published, err := privatefs.Publish(ctx, directory, "deployment.archive_input", ".nodrix-archive-input-", func(root *os.Root, _ string) error {
		if err := acquireSelectedMember(ctx, root, selection.Members[0], sources, client, &out.Attempts); err != nil {
			return err
		}
		observed, err := extractArchiveMembers(ctx, root, archiveName, p.Members, selected)
		if err != nil {
			return err
		}
		out.Members = observed
		for i, m := range observed {
			selection.Members = append(selection.Members, Member{Name: archiveStageMember(i), Identity: m.Identity})
		}
		return nil
	})
	if published {
		staged = Staged{Selection: selection, Directory: directory, Published: true, Durable: err == nil}
	}
	return out, staged, err
}

func archiveStageMember(i int) string { return fmt.Sprintf("member-%d", i) }

func extractArchiveMembers(ctx context.Context, stage *os.Root, archiveName string, members []ArchiveMemberSelection, selected map[string]int) ([]ArchiveMemberResult, error) {
	f, err := stage.Open(archiveName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(archiveContextReader{ctx, f})
	if err != nil {
		return nil, archiveReadError("deployment.archive_gzip", err)
	}
	defer gz.Close()
	reader := tar.NewReader(archiveContextReader{ctx, gz})
	out := make([]ArchiveMemberResult, len(members))
	seen := make(map[int]bool, len(members))
	for {
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		// Go may report an insecure path together with its header. We
		// never materialize archive paths and only match canonical names.
		if err != nil && !(h != nil && errors.Is(err, tar.ErrInsecurePath)) {
			return nil, archiveReadError("deployment.archive_tar", err)
		}
		name, valid := archiveMemberName(h.Name)
		i, match := selected[name]
		if !valid || !match {
			continue
		}
		if seen[i] {
			return nil, archiveError("integrity", "selected archive member is ambiguous")
		}
		seen[i] = true
		// tar.Reader.Next normalizes historical regular-file headers to TypeReg.
		if h.Typeflag != tar.TypeReg || h.Size <= 0 {
			return nil, archiveError("integrity", "selected archive member is not a nonempty regular file")
		}
		expected := members[i].ExpectedIdentity
		if expected != (artifact.Identity{}) && h.Size != expected.Bytes {
			return nil, archiveError("integrity", "selected archive member length differs")
		}
		var identity artifact.Identity
		if err := privatefs.WriteFile(stage, archiveStageMember(i), 0600, func(w io.Writer) error {
			var e error
			identity, e = artifact.Copy(ctx, w, reader)
			if e != nil {
				return archiveReadError("deployment.archive_member_bytes", e)
			}
			if identity.Bytes != h.Size || expected != (artifact.Identity{}) && identity != expected {
				return archiveError("integrity", "selected archive member length or digest differs")
			}
			return nil
		}); err != nil {
			return nil, diagnostic.Wrap("deployment.archive_member", err)
		}
		out[i] = ArchiveMemberResult{Name: members[i].Name, Identity: identity}
	}
	// Consume through the gzip footer to detect truncated/corrupt streams.
	// Ordinary tar block padding is permitted; another archive or nonzero
	// trailing data is not a unique interpretation of the selected archive.
	// No archive-provided filenames, permissions, links or auxiliary files
	// have been materialized.
	if _, err = io.Copy(archiveZeroPadding{}, archiveContextReader{ctx, gz}); err != nil {
		return nil, archiveReadError("deployment.archive_gzip", err)
	}
	if len(seen) != len(members) {
		return nil, archiveError("not_found", "one or more selected executable members are absent")
	}
	return out, ctx.Err()
}

// Keep parser/integrity failures distinct from cancellation and actual I/O
// failures without leaking a selected path or upstream parser payload.
func archiveReadError(stage string, err error) error {
	var corrupt flate.CorruptInputError
	if errors.Is(err, tar.ErrHeader) || errors.Is(err, gzip.ErrHeader) ||
		errors.Is(err, gzip.ErrChecksum) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.EOF) || errors.As(err, &corrupt) {
		return diagnostic.WithDetail(stage, "integrity", "invalid or truncated release archive", err)
	}
	return diagnostic.Wrap(stage, err)
}

type archiveZeroPadding struct{}

func (archiveZeroPadding) Write(p []byte) (int, error) {
	for i, b := range p {
		if b != 0 {
			return i, archiveError("integrity", "nonzero data after tar end")
		}
	}
	return len(p), nil
}
