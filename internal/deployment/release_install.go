package deployment

import (
	"context"
	"errors"
	"net/http"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
)

// ReleaseAssetSource is an explicitly accepted acquisition route. An
// advertised asset locator is used only when the operator selected it;
// metadata resolution never implicitly grants access to that location.
type ReleaseAssetSource struct {
	ArtifactSource
	Advertised bool `json:"advertised,omitempty"`
}

// ReleaseInstallPlan joins the already implemented metadata and byte
// acquisition contracts. No additional trust or release catalog is
// created. Independently retained exact digests remain usable through
// InstallRelease when no metadata source can be reached.
type ReleaseInstallPlan struct {
	Request         ReleaseRequest       `json:"request"`
	Channel         string               `json:"channel"`
	MetadataSources []ArtifactSource     `json:"metadata_sources"`
	Sources         []ReleaseAssetSource `json:"sources"`
	// Optional independently selected asset identity; compare accepted metadata before acquiring.
	// It also supplies a missing metadata digest, never an invalid or conflicting digest.
	ExpectedIdentity artifact.Identity `json:"expected_identity,omitzero"`
}

type ReleaseInstallResult struct {
	MetadataAttempts []AcquisitionAttempt `json:"metadata_attempts,omitempty"`
	Resolution       *ResolvedRelease     `json:"resolution,omitempty"`
	Acquisition      *AcquisitionResult   `json:"acquisition,omitempty"`
}

func releaseInstallError(class, detail string) error {
	return diagnostic.Known("deployment.release_install", class, errors.New(detail))
}

// ResolveAndInstallRelease resolves one exact selected stable/preview
// artifact from the first successful accepted metadata source, then
// verifies bytes through the existing ordered acquisition/store path.
// Neither channel membership nor a digest from a selected mirror claims
// signature, publisher proof or metadata freshness.
func (s VersionStore) ResolveAndInstallRelease(ctx context.Context, p ReleaseInstallPlan, client *http.Client) (out ReleaseInstallResult, err error) {
	out, sources, err := resolveReleaseSources(ctx, p, client)
	if err != nil {
		return out, err
	}
	acquired, err := s.InstallRelease(ctx, out.Resolution.Release, sources, client)
	out.Acquisition = &acquired
	return out, err
}

// Resolve once before any acquisition; raw executables and archives use
// the same exact channel/identity and explicitly accepted source rules.
func resolveReleaseSources(ctx context.Context, p ReleaseInstallPlan, client *http.Client) (out ReleaseInstallResult, sources []ArtifactSource, err error) {
	if p.Request.Component == "" || p.Request.Version == "" || p.Request.OS == "" || p.Request.Arch == "" || p.Request.Asset == "" ||
		(p.Channel != "stable" && p.Channel != "preview") {
		return out, nil, releaseInstallError("validation", "select an exact release/component/platform/asset and stable or preview channel")
	}
	if p.ExpectedIdentity != (artifact.Identity{}) && !validVersion(p.ExpectedIdentity) {
		return out, nil, releaseInstallError("validation", "invalid expected executable identity")
	}
	for _, source := range p.Sources {
		if source.Advertised && (source.Locator != "" || (source.Kind != OfficialSource && source.Kind != MirrorSource)) {
			return out, nil, releaseInstallError("validation", "advertised acquisition requires an explicitly selected remote source kind and no competing locator")
		}
	}
	for index, source := range p.MetadataSources {
		if err = ctx.Err(); err != nil {
			return out, nil, err
		}
		resolved, e := resolveGitHubRelease(ctx, p.Request, source, client, p.ExpectedIdentity)
		resolved.Metadata.Index = index
		if e == nil && resolved.Channel != p.Channel {
			// A valid document for a different channel is an explicit
			// selection conflict, not a reason to silently reinterpret it.
			a := resolved.Metadata
			a.State, a.Failure, a.Stage = "failed", "conflict", "deployment.release_channel"
			out.MetadataAttempts = append(out.MetadataAttempts, a)
			return out, nil, releaseInstallError("conflict", "resolved release channel differs from selected channel")
		}
		if e == nil && p.ExpectedIdentity != (artifact.Identity{}) && resolved.Release.Identity != p.ExpectedIdentity {
			a := resolved.Metadata
			a.State, a.Failure, a.Stage = "failed", "conflict", "deployment.release_identity"
			out.MetadataAttempts = append(out.MetadataAttempts, a)
			return out, nil, releaseInstallError("conflict", "accepted release metadata differs from selected asset identity")
		}
		out.MetadataAttempts = append(out.MetadataAttempts, resolved.Metadata)
		if e != nil {
			if ctx.Err() != nil {
				return out, nil, ctx.Err()
			}
			if diagnostic.Describe(e).Class == "conflict" {
				return out, nil, e
			}
			continue
		}
		out.Resolution = &resolved
		sources = make([]ArtifactSource, 0, len(p.Sources))
		for _, entry := range p.Sources {
			source := entry.ArtifactSource
			if entry.Advertised {
				source.Locator = resolved.DownloadURL
			}
			sources = append(sources, source)
		}
		return out, sources, nil
	}
	return out, nil, releaseInstallError("source_unavailable", "no accepted metadata source resolved the selected release; use independently retained exact selection if available")
}
