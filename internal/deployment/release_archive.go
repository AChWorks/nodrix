package deployment

import (
	"archive/tar"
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

// ArchiveMemberSelection identifies one regular executable in an already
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
	if (p.Release == nil) == (p.ReleaseInstall == nil) || p.ReleaseInstall != nil && len(p.Sources) != 0 || len(p.Members) == 0 {
		return out, archiveError("validation", "select one exact tar.gz release source plan and at least one executable member")
	}
	selected := make(map[string]int, len(p.Members))
	for i, m := range p.Members {
		name, ok := archiveMemberName(m.Name)
		if !ok || m.ExpectedIdentity != (artifact.Identity{}) && !validVersion(m.ExpectedIdentity) {
			return out, archiveError("validation", "invalid selected archive member or expected identity")
		}
		if _, exists := selected[name]; exists {
			return out, archiveError("validation", "duplicate selected archive member")
		}
		selected[name] = i
	}
	root, err := s.open(ctx)
	if err != nil {
		return out, err
	}
	defer root.Close()
	release, sources := p.Release, p.Sources
	if p.ReleaseInstall != nil {
		resolution, resolvedSources, e := resolveReleaseSources(ctx, *p.ReleaseInstall, client)
		out.MetadataAttempts, out.Resolution = resolution.MetadataAttempts, resolution.Resolution
		if e != nil {
			return out, e
		}
		release, sources = &resolution.Resolution.Release, resolvedSources
	}
	if release.Component == "" || release.Version == "" || release.OS == "" || release.Arch == "" || !validVersion(release.Identity) {
		return out, archiveError("validation", "exact release/component/platform and archive identity required")
	}
	out.Archive = release

	// The existing store owns this private temporary directory. It has no
	// selectors and is never executable or published as an installed version.
	dir, err := os.MkdirTemp(s.directory, ".nodrix-archive-")
	if err != nil {
		return out, diagnostic.Wrap("deployment.archive_stage", err)
	}
	defer func() {
		err = errors.Join(err, os.RemoveAll(dir))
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

func archiveStageMember(i int) string { return fmt.Sprintf("member-%d", i) }

func extractArchiveMembers(ctx context.Context, stage *os.Root, archiveName string, members []ArchiveMemberSelection, selected map[string]int) ([]ArchiveMemberResult, error) {
	f, err := stage.Open(archiveName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(archiveContextReader{ctx, f})
	if err != nil {
		return nil, diagnostic.Wrap("deployment.archive_gzip", err)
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
		if err != nil {
			return nil, diagnostic.Wrap("deployment.archive_tar", err)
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
		if (h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA) || h.Size <= 0 {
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
				return e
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
	// No archive-provided filenames, permissions, links or auxiliary files
	// have been materialized. The archive itself was independently verified.
	if _, err = artifact.Copy(ctx, io.Discard, gz); err != nil {
		return nil, diagnostic.Wrap("deployment.archive_gzip", err)
	}
	if len(seen) != len(members) {
		return nil, archiveError("not_found", "one or more selected executable members are absent")
	}
	return out, ctx.Err()
}
