package deployment

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
)

// ReleaseExecutable binds the selected exact artifact to the caller's
// release identity. The expected identity comes from accepted release
// metadata or independently selected local evidence, not from the bytes
// returned by one of the download locations. This layer does not decide
// whether a release/mirror is trusted, current or compatible with state.
type ReleaseExecutable struct {
	Component string            `json:"component"`
	Version   string            `json:"version"`
	OS        string            `json:"os"`
	Arch      string            `json:"arch"`
	Identity  artifact.Identity `json:"identity"`
}

// SourceKind records the operator-selected acquisition route, not a trust
// score. A configured mirror can be domestic or international.
type SourceKind string

const (
	OfficialSource SourceKind = "official"
	MirrorSource   SourceKind = "mirror"
	LocalSource    SourceKind = "local"
)

type ArtifactSource struct {
	Kind    SourceKind
	Locator string // explicit URL or absolute local path; never logged
}

// AcquisitionAttempt identifies the input by its zero-based position in
// the caller's selection. Report origins without userinfo, path or query
// (which can contain signed URLs or other credentials).
type AcquisitionAttempt struct {
	Index      int        `json:"index"`
	Kind       SourceKind `json:"kind"`
	Origin     string     `json:"origin,omitempty"`
	StatusCode int        `json:"status_code,omitempty"`
	State      string     `json:"state"`
	Failure    string     `json:"failure,omitempty"`
	Stage      string     `json:"stage,omitempty"`
}

type AcquisitionResult struct {
	Release   ReleaseExecutable    `json:"release"`
	Installed InstalledVersion     `json:"installed"`
	Attempts  []AcquisitionAttempt `json:"attempts,omitempty"`
}

// InstallRelease reuses existing exact verified bytes before touching an
// acquisition source. Otherwise it tries already accepted sources in
// caller-selected order, streams directly into the existing private
// publication transaction, and never selects or executes the binary.
// The supplied HTTP client owns transport, trust, proxy, redirect and
// per-request timeout policy; ctx bounds the overall operation. No
// origin must be reachable when an accepted alternative succeeds.
func (s VersionStore) InstallRelease(ctx context.Context, release ReleaseExecutable, sources []ArtifactSource, client *http.Client) (out AcquisitionResult, err error) {
	out.Release = release
	if release.Component == "" || release.Version == "" || release.OS == "" || release.Arch == "" || !validVersion(release.Identity) {
		return out, diagnostic.Known("deployment.release_selection", "validation", errors.New("explicit release/component/platform and exact executable identity required"))
	}
	if client == nil {
		client = http.DefaultClient
	}
	out.Installed, err = s.install(ctx, release.Identity, func(stage *os.Root, member Member) error {
		return acquireSelectedMember(ctx, stage, member, sources, client, &out.Attempts)
	})
	return out, err
}

// StageReleaseInput acquires an exact selected release asset as private
// non-executable input to an existing native installer. It neither installs
// a version nor selects an active executable. The native consumer owns its
// additional format, compatibility and ownership checks.
func StageReleaseInput(ctx context.Context, directory, name string, release ReleaseExecutable, sources []ArtifactSource, client *http.Client) (out Staged, attempts []AcquisitionAttempt, err error) {
	selection := Selection{Component: release.Component, Version: release.Version, Members: []Member{{Name: name, Identity: release.Identity}}}
	if err = selection.validate(); err != nil || release.OS == "" || release.Arch == "" || !validVersion(release.Identity) || !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || directory == "/" {
		return out, nil, diagnostic.Known("deployment.release_input", "validation", errors.New("select an exact release asset and new absolute private destination"))
	}
	if err = TrustedInstallDirectory(filepath.Dir(directory)); err != nil {
		return out, nil, err
	}
	published, err := privatefs.Publish(ctx, directory, "deployment.release_input", ".nodrix-release-input-", func(root *os.Root, _ string) error {
		return acquireSelectedMember(ctx, root, selection.Members[0], sources, client, &attempts)
	})
	if published {
		out = Staged{Selection: selection, Directory: directory, Published: true, Durable: err == nil}
	}
	return out, attempts, err
}

// Share source fallback, exact byte verification, and failure diagnostics
// with native release archives. Only invocation-owned staging is changed.
func acquireSelectedMember(ctx context.Context, stage *os.Root, member Member, sources []ArtifactSource, client *http.Client, attempts *[]AcquisitionAttempt) error {
	for i, source := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempt := AcquisitionAttempt{Index: i, Kind: source.Kind}
		sourceErr := acquireMember(ctx, stage, member, source, client, &attempt)
		if sourceErr == nil {
			attempt.State = "verified_bytes"
			*attempts = append(*attempts, attempt)
			return nil
		}
		d := diagnostic.Describe(sourceErr)
		attempt.State, attempt.Failure, attempt.Stage = "failed", d.Class, d.Stage
		*attempts = append(*attempts, attempt)
		if ctx.Err() != nil || !sourceOnly(sourceErr) {
			return sourceErr
		}
		// Never proceed after a failed destination write, close, sync
		// or partial cleanup.
		if cleanup := stage.Remove(member.Name); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			return errors.Join(sourceErr, diagnostic.Wrap("deployment.acquire_cleanup", cleanup))
		}
	}
	return diagnostic.Known("deployment.acquire", "source_unavailable", errors.New("no accepted acquisition source supplied the selected verified bytes"))
}

func acquireMember(ctx context.Context, stage *os.Root, m Member, source ArtifactSource, client *http.Client, a *AcquisitionAttempt) error {
	switch source.Kind {
	case LocalSource:
		if !filepath.IsAbs(source.Locator) {
			return sourceFailure{diagnostic.Known("deployment.local_source", "validation", errors.New("absolute local source path required"))}
		}
		return stageMember(ctx, stage, m, source.Locator)
	case OfficialSource, MirrorSource:
		resp, err := openRemoteSource(ctx, source, client, a, "")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.ContentLength >= 0 && resp.ContentLength != m.Bytes {
			return sourceFailure{diagnostic.Known("deployment.acquire_length", "integrity", errors.New("source response length differs from selected executable"))}
		}
		return stageVerifiedMember(ctx, stage, m, resp.Body)
	default:
		// Do not expose unknown caller-supplied values in diagnostic output.
		a.Kind = ""
		return sourceFailure{diagnostic.Known("deployment.acquire_source", "validation", errors.New("unrecognized acquisition source kind"))}
	}
}

// Share the selected source transport and redacted diagnostics between
// executable acquisition and release metadata resolution.
func openRemoteSource(ctx context.Context, source ArtifactSource, client *http.Client, a *AcquisitionAttempt, accept string) (*http.Response, error) {
	u, err := url.Parse(source.Locator)
	if err != nil || u == nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, sourceFailure{diagnostic.Known("deployment.remote_source", "validation", errors.New("explicit HTTP or HTTPS source URL required"))}
	}
	a.Origin = u.Scheme + "://" + u.Host
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.Locator, nil)
	if err != nil {
		return nil, sourceFailure{diagnostic.Wrap("deployment.acquire_request", err)}
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, sourceFailure{diagnostic.Wrap("deployment.acquire_response", err)}
	}
	if resp.Request != nil && resp.Request.URL != nil {
		u := resp.Request.URL
		a.Origin = u.Scheme + "://" + u.Host
	}
	a.StatusCode = resp.StatusCode
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, sourceFailure{diagnostic.Known("deployment.acquire_response", "source_http", fmt.Errorf("source returned HTTP status %d", resp.StatusCode))}
	}
	return resp, nil
}
