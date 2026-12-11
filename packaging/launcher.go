package packaging

import (
	_ "embed"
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
