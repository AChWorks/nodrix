package deployment

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/privatefs"
	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/mod/semver"
)

// Bump with any incompatible persistent-state or management change. This
// preflight contract does not replace native backup and reader validation.
//
//go:embed update_generation.txt
var updateGeneration string

// packaging/build-release.py binds the intended tag and channel. Ordinary
// development builds have no claimed release tag.
var updateVersion64 string
var updateChannel = "preview"

func UpdateGeneration() string { return strings.TrimSpace(updateGeneration) }
func UpdateChannel() string    { return updateChannel }
func UpdateVersion() string {
	tag, err := base64.URLEncoding.DecodeString(updateVersion64)
	if err != nil || !validUpdateTag(string(tag)) {
		return ""
	}
	return string(tag)
}

// UpdateRelease is safe for review and persistence. It contains no locator,
// credential, redirect URL, filename supplied by the publisher or native plan.
type UpdateRelease struct {
	Release    ReleaseExecutable `json:"release"`
	Channel    string            `json:"channel"`
	SourceID   string            `json:"source_id"`
	Generation string            `json:"generation,omitempty"`
	Notes      string            `json:"notes,omitempty"`
	CheckedAt  time.Time         `json:"checked_at"`
	Compatible bool              `json:"compatible"`
	Reason     string            `json:"reason,omitempty"`
}

// State compares the running artifact, never a selector. Compare ordering
// only when both labels actually encode semantic versions.
func (u UpdateRelease) State(currentVersion string, current artifact.Identity) string {
	switch {
	case u.Reason == "no_release" || u.Release.Version == "":
		return "unavailable"
	case validVersion(current) && u.Release.Identity == current:
		return "current"
	case !u.Compatible || !validVersion(u.Release.Identity) || u.Generation != UpdateGeneration() || u.Release.Version == currentVersion:
		return "unsupported"
	}
	if semver.IsValid(currentVersion) && semver.IsValid(u.Release.Version) && semver.Compare(currentVersion, u.Release.Version) > 0 {
		return "newer"
	}
	return "available"
}

// UpdateClient preserves the supplied transport and deadline. The operator
// trusts a specific origin for metadata. Only GitHub release downloads may
// redirect to GitHub's separate asset delivery origin.
func UpdateClient(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		origin := via[0].URL
		cdn := origin.Host == "github.com" && strings.HasPrefix(origin.Path, githubDownloads) && req.URL.Host == "release-assets.githubusercontent.com"
		if req.URL.Scheme != "https" || req.URL.User != nil || (!cdn && req.URL.Host != origin.Host) {
			return metadataFailure("unexpected update source redirect")
		}
		if client.CheckRedirect != nil {
			return client.CheckRedirect(req, via)
		}
		// Match net/http's default redirect policy.
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &c
}

// CheckUpdate checks only metadata. It never contacts the executable URL,
// publishes bytes, changes a selector, starts a service or admits a job.
func CheckUpdate(ctx context.Context, source ArtifactSource, channel, goos, arch string, client *http.Client) (UpdateRelease, error) {
	var u UpdateRelease
	if err := ctx.Err(); err != nil {
		return u, err
	}
	if (channel != "stable" && channel != "preview") || !protocol.ValidID(goos) || !protocol.ValidID(arch) {
		return u, releaseInstallError("validation", "select a release channel and target platform")
	}
	u.Channel = channel
	u.SourceID = protocol.Digest([]byte(string(source.Kind) + "\x00" + source.Locator))
	u.Release = ReleaseExecutable{Component: "nodrix", OS: goos, Arch: arch}
	var err error
	switch source.Kind {
	case OfficialSource:
		if source.Locator != "" {
			return UpdateRelease{}, metadataFailure("official catalog has a fixed publisher")
		}
		err = u.checkGitHub(ctx, UpdateClient(client))
	case MirrorSource, LocalSource:
		err = u.checkCandidate(ctx, source, UpdateClient(client))
	default:
		err = metadataFailure("select an accepted update source")
	}
	if err != nil {
		return UpdateRelease{}, err
	}
	if err = ctx.Err(); err != nil {
		return UpdateRelease{}, err
	}
	u.CheckedAt = time.Now().UTC()
	u.Compatible = u.Reason == ""
	return u, nil
}

// ResolveUpdate revalidates the exact selection at the trusted host. A
// cache, UI field or request from another node cannot nominate a download.
// Pass the result to VersionStore.InstallRelease with UpdateClient.
func ResolveUpdate(ctx context.Context, source ArtifactSource, reviewed UpdateRelease, client *http.Client) ([]ArtifactSource, error) {
	current, err := CheckUpdate(ctx, source, reviewed.Channel, reviewed.Release.OS, reviewed.Release.Arch, client)
	if err != nil {
		return nil, err
	}
	if !current.Compatible || !reviewed.Compatible || current.SourceID != reviewed.SourceID ||
		current.Generation != reviewed.Generation || current.Release != reviewed.Release {
		return nil, releaseInstallError("conflict", "the reviewed release or source changed or is incompatible")
	}
	if source.Kind == OfficialSource {
		source.Locator = githubDownload(current.Release.Version, current.assetName())
	} else {
		source, err = catalogMember(source, current.assetName())
		if err != nil {
			return nil, err
		}
	}
	return []ArtifactSource{source}, nil
}

func (u UpdateRelease) assetName() string { return "nodrix-" + u.Release.OS + "-" + u.Release.Arch }

func cleanUpdateText(s string) string {
	return strings.Map(func(r rune) rune {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
}

func validUpdateTag(tag string) bool {
	return tag != "" && tag != "." && tag != ".." && strings.TrimSpace(tag) == tag &&
		!strings.ContainsAny(tag, "\\/%\n\t") && cleanUpdateText(tag) == tag
}

type updateManifest struct {
	Asset      string                       `json:"asset"`
	Channel    string                       `json:"intended_channel"`
	Generation string                       `json:"update_generation"`
	Notes      string                       `json:"release_notes"`
	Release    ReleaseExecutable            `json:"release"`
	Artifacts  map[string]artifact.Identity `json:"artifacts"`
}

func (u *UpdateRelease) acceptManifest(m updateManifest) error {
	r := m.Release
	if !validUpdateTag(r.Version) || r.Component != "nodrix" || !protocol.ValidID(r.OS) || !protocol.ValidID(r.Arch) ||
		m.Asset != "nodrix-"+r.OS+"-"+r.Arch || !validVersion(r.Identity) || m.Artifacts[m.Asset] != r.Identity ||
		(m.Channel != "preview" && m.Channel != "stable") {
		return metadataFailure("candidate metadata does not identify a verified NODRIX release")
	}
	u.Release.Version = r.Version
	switch {
	case m.Channel != u.Channel:
		u.Reason = "channel"
	case r.OS != u.Release.OS || r.Arch != u.Release.Arch:
		u.Reason = "platform"
	case m.Generation == "":
		u.Reason = "fresh_install"
	case m.Generation != UpdateGeneration():
		u.Reason = "generation"
	default:
		u.Generation = m.Generation
	}
	if r.OS == u.Release.OS && r.Arch == u.Release.Arch && m.Channel == u.Channel {
		u.Release = r
	}
	return nil
}

// Both paths are rooted at an explicitly accepted local profile. Member
// names come from the platform selection, never from the candidate file.
func catalogMember(base ArtifactSource, name string) (ArtifactSource, error) {
	switch base.Kind {
	case MirrorSource:
		u, err := url.Parse(base.Locator)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Fragment != "" {
			return ArtifactSource{}, metadataFailure("select a trusted HTTPS release directory")
		}
		base.Locator = u.JoinPath(name).String()
	case LocalSource:
		if err := TrustedInstallDirectory(base.Locator); err != nil && privatefs.TrustedDirectory(base.Locator, 0) != nil {
			return ArtifactSource{}, err
		}
		base.Locator = filepath.Join(base.Locator, name)
	default:
		return ArtifactSource{}, metadataFailure("unrecognized catalog source")
	}
	return base, nil
}

func (u *UpdateRelease) checkCandidate(ctx context.Context, source ArtifactSource, client *http.Client) error {
	manifest, err := catalogMember(source, "candidate.json")
	if err != nil {
		return err
	}
	var input io.ReadCloser
	if source.Kind == LocalSource {
		if _, e := os.Lstat(filepath.Join(source.Locator, "INCOMPLETE")); !errors.Is(e, os.ErrNotExist) {
			return metadataFailure("incomplete local candidate")
		}
		f, e := os.OpenFile(manifest.Locator, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if e != nil {
			return diagnostic.Wrap("deployment.local_candidate", e)
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return diagnostic.Wrap("deployment.local_candidate", e)
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) {
			return metadataFailure("a protected regular candidate file is required")
		}
		input = f
	} else {
		response, e := openRemoteSource(ctx, manifest, client, &AcquisitionAttempt{}, "application/json")
		if e != nil {
			return e
		}
		defer response.Body.Close()
		input = response.Body
	}
	var m updateManifest
	if err = decodeUpdateDocument(input, &m); err != nil {
		return err
	}
	if err = u.acceptManifest(m); err != nil {
		return err
	}
	u.Notes = cleanUpdateText(m.Notes)
	if source.Kind == LocalSource && u.Reason == "" {
		st, e := os.Lstat(filepath.Join(source.Locator, u.assetName()))
		if e != nil {
			return diagnostic.Wrap("deployment.local_candidate", e)
		}
		if !st.Mode().IsRegular() || st.Size() != u.Release.Identity.Bytes {
			return metadataFailure("local candidate binary is missing or has unexpected size")
		}
	}
	return nil
}

func decodeUpdateDocument(input io.Reader, value any) error {
	dec := json.NewDecoder(input)
	if err := dec.Decode(value); err != nil {
		return diagnostic.Wrap("deployment.update_document", err)
	}
	if dec.Decode(new(json.RawMessage)) != io.EOF {
		return metadataFailure("expected one update document")
	}
	return nil
}
