package packaging

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/AChWorks/nodrix/internal/artifact"
)

// The public release builder and the Controller generate the same exact
// launcher from the shared template; the command pins those bytes.
//
//go:embed install-release.sh.in
var releaseLauncherTemplate string

func ShellQuote(value string) string {
	if value != "" && !strings.ContainsFunc(value, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_@%+=:,./-", c))
	}) {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func releaseSegment(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// AgentReleaseLauncher returns the exact generated release launcher and
// its source URL. The matching release must actually be published before
// using public acquisition; private/offline bundles use the same script.
func AgentReleaseLauncher(version, osName, arch string, selected artifact.Identity) ([]byte, string) {
	asset := "nodrix-" + osName + "-" + arch
	base := "https://github.com/AChWorks/nodrix/releases/download/" + releaseSegment(version) + "/"
	fields := [][2]string{
		{"role", "agent"}, {"role_label", "Agent"},
		{"example", "-config /absolute/prepared/agent.json"},
		{"version", version}, {"asset", asset}, {"official", base + releaseSegment(asset)},
		{"bytes", strconv.FormatInt(selected.Bytes, 10)}, {"digest", selected.SHA256},
	}
	var out strings.Builder
	out.WriteString("#!/bin/sh\n")
	for _, f := range fields {
		out.WriteString(f[0] + "=" + ShellQuote(f[1]) + "\n")
	}
	out.WriteString(releaseLauncherTemplate)
	return []byte(out.String()), base + releaseSegment("install-agent-"+osName+"-"+arch+".sh")
}

// ValidateAgentMirrorURL accepts the existing HTTPS distribution trust
// model. The base is a directory, not an enrollment or management endpoint.
// The empty selection retains the official release origin.
func ValidateAgentMirrorURL(base string) error {
	if base == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("select an HTTPS mirror directory URL without credentials, query or fragment")
	}
	return nil
}

// AgentReleaseSources keeps the exact official launcher bytes unchanged.
// A mirror copies the same launcher and executable under releases/<version>/;
// the explicit artifact URL prevents the launcher contacting GitHub.
func AgentReleaseSources(version, osName, arch string, selected artifact.Identity, mirror string) (launcher []byte, launcherURL, artifactURL string, err error) {
	if err = ValidateAgentMirrorURL(mirror); err != nil {
		return nil, "", "", err
	}
	launcher, launcherURL = AgentReleaseLauncher(version, osName, arch, selected)
	if mirror == "" {
		return launcher, launcherURL, "", nil
	}
	base := strings.TrimRight(mirror, "/") + "/releases/" + releaseSegment(version) + "/"
	launcherURL = base + releaseSegment("install-agent-"+osName+"-"+arch+".sh")
	artifactURL = base + releaseSegment("nodrix-"+osName+"-"+arch)
	return
}

// The shell helper is defined once in the launcher template. Extract its
// exact body using the template's named delimiters, not a second renderer.
var installProgressShell = func() string {
	_, body, ok := strings.Cut(releaseLauncherTemplate, "# BEGIN NODRIX_PROGRESS_HELPER\n")
	helper, _, end := strings.Cut(body, "# END NODRIX_PROGRESS_HELPER\n")
	if !ok || !end {
		panic("release launcher progress helper missing")
	}
	return helper
}()

func (p AgentInstallPlan) ExpectedBytes() (launcher, artifact int64) {
	return p.launcherBytes, p.artifactBytes
}

// AgentInstallPlan builds the same release-bound launcher invocation for
// the owner-copyable command and authenticated SSH installation. It has
// no invitation secret and does not accept an arbitrary command or URL
// pointing at a different executable.
type AgentInstallPlan struct {
	script        string
	localLauncher string
	launcherBytes int64
	artifactBytes int64
}

func NewAgentInstallPlan(version, osName, arch string, selected artifact.Identity, mirror string) (AgentInstallPlan, error) {
	launcher, source, artifactURL, err := AgentReleaseSources(version, osName, arch, selected, mirror)
	if err != nil {
		return AgentInstallPlan{}, err
	}
	decoded, err := hex.DecodeString(selected.SHA256)
	if version == "" || osName == "" || arch == "" || selected.Bytes <= 0 || err != nil || len(decoded) != sha256.Size || strings.ToLower(selected.SHA256) != selected.SHA256 {
		return AgentInstallPlan{}, errors.New("select the exact published Agent release and artifact identity")
	}
	artifactOption := ""
	if artifactURL != "" {
		artifactOption = " --artifact " + ShellQuote(artifactURL)
	}
	digest := sha256.Sum256(launcher)
	// Report only fixed stage names and observed byte counts, through the
	// same stderr-only protocol as the exact generated launcher. The
	// outer launcher is small; report its acquired size, not an estimate.
	script := installProgressShell + "umask 077; d=$(mktemp -d) || exit; trap 'rm -f -- \"$d/install\"; rmdir -- \"$d\"' 0; " +
		"nodrix_progress launcher_acquire 0; rc=0; curl --disable --globoff --proto '=https' --proto-redir '=https' -fsSL -o \"$d/install\" -- " + ShellQuote(source) +
		" || rc=$?; if [ -f \"$d/install\" ]; then n=$(wc -c < \"$d/install\") && nodrix_progress launcher_acquire \"$n\"; fi; [ \"$rc\" -eq 0 ] || exit \"$rc\"; " +
		"n=$(wc -c < \"$d/install\") && nodrix_progress launcher_verify \"$n\" && printf '%s  %s\\n' " + hex.EncodeToString(digest[:]) + " \"$d/install\" | sha256sum -c - && sh \"$d/install\"" + artifactOption + " -- -join \"$1\""
	return AgentInstallPlan{script: script, localLauncher: "install-agent-" + osName + "-" + arch + ".sh", launcherBytes: int64(len(launcher)), artifactBytes: selected.Bytes}, nil
}

// Commands returns the existing manual and locally verified alternatives.
// The invitation is quoted data, never shell syntax.
func (p AgentInstallPlan) Commands(invitation string) (string, string) {
	return "sh -c " + ShellQuote(p.script) + " sh " + ShellQuote(invitation), "sh " + ShellQuote(p.localLauncher) + " -- -join " + ShellQuote(invitation)
}

// SSHCommand runs precisely the same script. Read the invitation over
// authenticated SSH stdin, so it never appears in the remote exec request.
func (p AgentInstallPlan) SSHCommand() (string, error) {
	if p.script == "" {
		return "", errors.New("select a verified Agent installation plan")
	}
	return "sh -c " + ShellQuote("IFS= read -r invitation || exit 1; set -- \"$invitation\"; NODRIX_INSTALL_PROGRESS=1; export NODRIX_INSTALL_PROGRESS; "+p.script), nil
}
