package packaging

import (
	_ "embed"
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
