package deployment

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
)

const githubDownloads = "/AChWorks/nodrix/releases/download/"

func githubDownload(tag, name string) string {
	return "https://github.com" + githubDownloads + url.PathEscape(tag) + "/" + name
}

type catalogRelease struct {
	releaseMetadata
	Body string `json:"body"`
}

// Use GitHub's releases order for each channel. Only the presence of a
// next page matters: do not let a Link header select hosts or query data.
func githubChannel(ctx context.Context, channel string, client *http.Client) (*catalogRelease, error) {
	for page := 1; ; page++ {
		source := ArtifactSource{OfficialSource, "https://api.github.com/repos/AChWorks/nodrix/releases?per_page=100&page=" + strconv.Itoa(page)}
		resp, err := openRemoteSource(ctx, source, client, &AcquisitionAttempt{}, "application/vnd.github+json")
		if err != nil {
			return nil, err
		}
		var releases []catalogRelease
		err = decodeUpdateDocument(resp.Body, &releases)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if releases == nil {
			return nil, metadataFailure("expected a GitHub release list")
		}
		for _, release := range releases {
			if release.channel() == "unknown" || !validUpdateTag(release.Tag) {
				return nil, metadataFailure("missing or invalid published release metadata")
			}
			if release.channel() == channel {
				return &release, nil
			}
		}
		if len(releases) == 0 || !strings.Contains(resp.Header.Get("Link"), `rel="next"`) {
			return nil, nil
		}
	}
}

func (u *UpdateRelease) checkGitHub(ctx context.Context, client *http.Client) error {
	meta, err := githubChannel(ctx, u.Channel, client)
	if err != nil {
		return err
	}
	if meta == nil {
		u.Reason = "no_release"
		return nil
	}
	u.Notes = cleanUpdateText(meta.Body)
	u.Release.Version = meta.Tag
	found, hasManifest := false, false
	for _, a := range meta.Assets {
		found = found || a.Name == u.assetName()
		hasManifest = hasManifest || a.Name == "candidate.json"
	}
	if !found {
		u.Reason = "platform"
		return nil
	}
	request := ReleaseRequest{Component: "nodrix", Version: meta.Tag, OS: u.Release.OS, Arch: u.Release.Arch, Asset: u.assetName()}
	var executable, manifest ResolvedRelease
	if err = executable.resolveMetadata(ctx, request, meta.releaseMetadata, artifact.Identity{}); err != nil {
		return err
	}
	u.Release = executable.Release
	// Published Previews are fresh installations. Unpublished test builds
	// use a locally selected compatible candidate instead of a release tag.
	if u.Channel == "preview" || !hasManifest {
		u.Reason = "fresh_install"
		return nil
	}
	request.Asset = "candidate.json"
	if err = manifest.resolveMetadata(ctx, request, meta.releaseMetadata, artifact.Identity{}); err != nil {
		return err
	}
	source := ArtifactSource{OfficialSource, githubDownload(meta.Tag, request.Asset)}
	resp, err := openRemoteSource(ctx, source, client, &AcquisitionAttempt{}, "application/octet-stream")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if err = copyVerifiedMember(ctx, &buf, Member{Name: request.Asset, Identity: manifest.Release.Identity}, resp.Body); err != nil {
		return err
	}
	var m updateManifest
	if err = decodeUpdateDocument(&buf, &m); err != nil {
		return err
	}
	if m.Release != u.Release || m.Channel != u.Channel {
		return metadataFailure("published candidate differs from GitHub release identity")
	}
	return u.acceptManifest(m)
}
