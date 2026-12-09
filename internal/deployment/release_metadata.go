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
	Release        ReleaseExecutable  `json:"release"`
	Asset          string             `json:"asset"`
	ReleaseID      int64              `json:"release_id,omitempty"`
	AssetID        int64              `json:"asset_id,omitempty"`
	Channel        string             `json:"channel"`
	Metadata       AcquisitionAttempt `json:"metadata"`
	IdentitySource string             `json:"identity_source"`
	// The URL is a candidate locator, not authority to contact it. It may
	// contain signed query parameters. Never include it in diagnostics.
	DownloadURL string `json:"-"`
}

// ReleaseInventory describes one caller-selected release metadata document.
// A source can be the publisher's latest endpoint, an exact tag endpoint,
// an accepted mirror, or a retained local copy. The response is evidence
// of that document, not proof that it is the globally newest release.
type ReleaseInventory struct {
	Version   string                    `json:"version"`
	ReleaseID int64                     `json:"release_id,omitempty"`
	Channel   string                    `json:"channel"`
	Assets    []ReleaseAssetObservation `json:"assets"`
	Metadata  AcquisitionAttempt        `json:"metadata"`
}

// Missing digest or upload state is still useful discovery evidence. Only
// an uploaded asset with an exact valid identity can be resolved directly
// by ResolveGitHubRelease. Do not guess from names or hide other assets.
type ReleaseAssetObservation struct {
	ID       int64              `json:"asset_id,omitempty"`
	Name     string             `json:"name"`
	State    string             `json:"state,omitempty"`
	Bytes    int64              `json:"bytes,omitempty"`
	Identity *artifact.Identity `json:"identity,omitempty"`
}

type releaseMetadataAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	URL    string `json:"browser_download_url"`
}

type releaseMetadata struct {
	ID         int64                  `json:"id"`
	Tag        string                 `json:"tag_name"`
	Draft      *bool                  `json:"draft"`
	Prerelease *bool                  `json:"prerelease"`
	Assets     []releaseMetadataAsset `json:"assets"`
}

func (m releaseMetadata) channel() string {
	if m.Draft != nil && *m.Draft {
		return "draft"
	}
	if m.Draft != nil && m.Prerelease != nil {
		if *m.Prerelease {
			return "preview"
		}
		return "stable"
	}
	return "unknown"
}

func (a releaseMetadataAsset) identity() (artifact.Identity, bool) {
	digest, ok := strings.CutPrefix(a.Digest, "sha256:")
	id := artifact.Identity{Bytes: a.Size, SHA256: digest}
	return id, ok && validVersion(id) && a.State == "uploaded"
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
	return resolveGitHubRelease(ctx, request, source, client, artifact.Identity{})
}

func resolveGitHubRelease(ctx context.Context, request ReleaseRequest, source ArtifactSource, client *http.Client, expected artifact.Identity) (out ResolvedRelease, err error) {
	if request.Component == "" || request.Version == "" || request.OS == "" || request.Arch == "" || request.Asset == "" {
		return out, diagnostic.Known("deployment.release_request", "validation", errors.New("exact component, release, platform and asset selection required"))
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	meta, evidence, err := readGitHubReleaseMetadata(ctx, source, client)
	if err == nil {
		err = out.resolveMetadata(ctx, request, meta, expected)
	}
	if err != nil {
		return ResolvedRelease{Metadata: failedMetadata(evidence, err)}, err
	}
	out.Metadata = evidence
	out.Metadata.State = "resolved_metadata"
	return out, nil
}

// DiscoverGitHubRelease shares the exact same source transport, document
// validation and diagnostics as exact release resolution. It performs no
// artifact download, installation, activation or version-policy decision.
func DiscoverGitHubRelease(ctx context.Context, source ArtifactSource, client *http.Client) (ReleaseInventory, error) {
	meta, evidence, err := readGitHubReleaseMetadata(ctx, source, client)
	if err != nil {
		return ReleaseInventory{Metadata: failedMetadata(evidence, err)}, err
	}
	out := ReleaseInventory{Version: meta.Tag, ReleaseID: meta.ID, Channel: meta.channel(),
		Assets: make([]ReleaseAssetObservation, 0, len(meta.Assets)), Metadata: evidence}
	for _, a := range meta.Assets {
		if err := ctx.Err(); err != nil {
			return ReleaseInventory{Metadata: failedMetadata(evidence, err)}, err
		}
		item := ReleaseAssetObservation{ID: a.ID, Name: a.Name, State: a.State, Bytes: a.Size}
		if id, ok := a.identity(); ok {
			item.Identity = &id
		}
		out.Assets = append(out.Assets, item)
	}
	out.Metadata.State = "discovered_metadata"
	return out, nil
}

func failedMetadata(a AcquisitionAttempt, err error) AcquisitionAttempt {
	d := diagnostic.Describe(err)
	a.State, a.Failure, a.Stage = "failed", d.Class, d.Stage
	return a
}

func readGitHubReleaseMetadata(ctx context.Context, source ArtifactSource, client *http.Client) (meta releaseMetadata, evidence AcquisitionAttempt, err error) {
	if err = ctx.Err(); err != nil {
		return meta, evidence, err
	}
	evidence.Kind = source.Kind
	var input io.ReadCloser
	switch source.Kind {
	case OfficialSource, MirrorSource:
		resp, e := openRemoteSource(ctx, source, client, &evidence, "application/vnd.github+json")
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
		evidence.Kind = ""
		err = diagnostic.Known("deployment.release_metadata", "validation", errors.New("unrecognized metadata source kind"))
	}
	if err != nil {
		return meta, evidence, err
	}
	defer input.Close()
	if err = decodeReleaseMetadata(ctx, input, &meta); err != nil {
		return releaseMetadata{}, evidence, err
	}
	return meta, evidence, nil
}

func decodeReleaseMetadata(ctx context.Context, input io.Reader, meta *releaseMetadata) error {
	dec := json.NewDecoder(input)
	if err := dec.Decode(meta); err != nil {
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
	if meta.Tag == "" {
		return metadataFailure("metadata does not identify a release")
	}
	return nil
}

func (out *ResolvedRelease) resolveMetadata(ctx context.Context, request ReleaseRequest, meta releaseMetadata, expected artifact.Identity) error {
	if meta.Tag != request.Version {
		return metadataFailure("metadata does not identify the selected release")
	}
	channel := meta.channel()
	found := false
	for _, a := range meta.Assets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if a.Name != request.Asset {
			continue
		}
		if found {
			return metadataFailure("selected asset name is ambiguous")
		}
		identity, ok := a.identity()
		identitySource := "metadata"
		if !ok {
			// Missing digest is not a compatibility or trust failure if
			// an independently authenticated exact identity was selected.
			// Never disregard a present but invalid/conflicting digest.
			if a.Digest != "" || a.State != "uploaded" || !validVersion(expected) || a.Size <= 0 {
				return metadataFailure("selected uploaded asset has no usable exact SHA256 and length")
			}
			if a.Size != expected.Bytes {
				return releaseInstallError("conflict", "accepted release metadata length differs from selected asset identity")
			}
			identity, identitySource = expected, "independent_selection"
		}
		out.IdentitySource = identitySource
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
