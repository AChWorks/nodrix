package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// ReleaseRequest selects an exact tag and asset. The component/platform
// mapping belongs to the caller's release selection, not to a guessed
// naming convention or the host's installed version.
type ReleaseRequest struct {
	Component string
	Version   string
	OS        string
	Arch      string
	Asset     string
}

type ResolvedRelease struct {
	Release   ReleaseExecutable  `json:"release"`
	Asset     string             `json:"asset"`
	ReleaseID int64              `json:"release_id,omitempty"`
	AssetID   int64              `json:"asset_id,omitempty"`
	Channel   string             `json:"channel"`
	Metadata  AcquisitionAttempt `json:"metadata"`
	// The URL is a candidate locator, not authority to contact it. It may
	// contain signed query parameters. Never include it in diagnostics.
	DownloadURL string `json:"-"`
}

type releaseMetadata struct {
	ID         int64  `json:"id"`
	Tag        string `json:"tag_name"`
	Draft      *bool  `json:"draft"`
	Prerelease *bool  `json:"prerelease"`
	Assets     []struct {
		ID     int64  `json:"id"`
		Name   string `json:"name"`
		State  string `json:"state"`
		Size   int64  `json:"size"`
		Digest string `json:"digest"`
		URL    string `json:"browser_download_url"`
	} `json:"assets"`
}

func metadataFailure(detail string) error {
	return diagnostic.Known("deployment.release_metadata", "integrity", errors.New(detail))
}

// ResolveGitHubRelease reads GitHub's release-by-tag metadata format
// (including an explicitly accepted mirror or retained local copy). The
// source is selected independently of the artifact bytes. Source trust,
// repository selection, release-channel policy and freshness remain with
// the caller; this function neither contacts the advertised binary URL
// nor performs an install. Missing metadata is not proof of incompatible
// installed software; callers can use independently selected S2 digests.
func ResolveGitHubRelease(ctx context.Context, request ReleaseRequest, source ArtifactSource, client *http.Client) (out ResolvedRelease, err error) {
	if request.Component == "" || request.Version == "" || request.OS == "" || request.Arch == "" || request.Asset == "" {
		return out, diagnostic.Known("deployment.release_request", "validation", errors.New("exact component, release, platform and asset selection required"))
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.Metadata.Kind = source.Kind
	var input io.ReadCloser
	switch source.Kind {
	case OfficialSource, MirrorSource:
		resp, e := openRemoteSource(ctx, source, client, &out.Metadata, "application/vnd.github+json")
		if e != nil {
			err = e
		} else {
			input = resp.Body
		}
	case LocalSource:
		if !filepath.IsAbs(source.Locator) {
			err = diagnostic.Known("deployment.release_metadata", "validation", errors.New("absolute local metadata path required"))
			break
		}
		f, e := os.OpenFile(source.Locator, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if e != nil {
			err = diagnostic.Wrap("deployment.release_metadata", e)
			break
		}
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() {
			f.Close()
			err = metadataFailure("selected metadata is not a regular file")
			break
		}
		input = f
	default:
		out.Metadata.Kind = ""
		err = diagnostic.Known("deployment.release_metadata", "validation", errors.New("unrecognized metadata source kind"))
	}
	if err == nil {
		defer input.Close()
		err = out.resolveMetadata(ctx, request, input)
	}
	if err != nil {
		// Never return a partially resolved executable as usable selection.
		a := out.Metadata
		d := diagnostic.Describe(err)
		a.State, a.Failure, a.Stage = "failed", d.Class, d.Stage
		return ResolvedRelease{Metadata: a}, err
	}
	out.Metadata.State = "resolved_metadata"
	return out, nil
}

func (out *ResolvedRelease) resolveMetadata(ctx context.Context, request ReleaseRequest, input io.Reader) error {
	dec := json.NewDecoder(input)
	var meta releaseMetadata
	if err := dec.Decode(&meta); err != nil {
		return diagnostic.Wrap("deployment.decode_release_metadata", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		if err != nil {
			return diagnostic.Wrap("deployment.decode_release_metadata", err)
		}
		return metadataFailure("more than one release metadata document")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if meta.Tag != request.Version {
		return metadataFailure("metadata does not identify the selected release")
	}
	channel := "unknown"
	if meta.Draft != nil && *meta.Draft {
		channel = "draft"
	} else if meta.Draft != nil && meta.Prerelease != nil {
		channel = "stable"
		if *meta.Prerelease {
			channel = "preview"
		}
	}
	found := false
	for _, a := range meta.Assets {
		if a.Name != request.Asset {
			continue
		}
		if found {
			return metadataFailure("selected asset name is ambiguous")
		}
		digest, ok := strings.CutPrefix(a.Digest, "sha256:")
		identity := artifact.Identity{Bytes: a.Size, SHA256: digest}
		if !ok || !validVersion(identity) || a.State != "uploaded" {
			return metadataFailure("selected uploaded asset has no usable exact SHA256 and length")
		}
		out.Release = ReleaseExecutable{Component: request.Component, Version: request.Version, OS: request.OS, Arch: request.Arch, Identity: identity}
		out.Asset, out.AssetID, out.ReleaseID, out.Channel = a.Name, a.ID, meta.ID, channel
		out.DownloadURL = a.URL
		found = true
	}
	if !found {
		return metadataFailure("selected release asset is absent")
	}
	return nil
}
