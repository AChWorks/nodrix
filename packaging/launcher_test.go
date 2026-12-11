package packaging

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
)

func TestAgentReleaseLauncherParity(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, version := range []string{"v1.0.0-preview.2", "v1.2.3+fixture", "quoted ' value/%"} {
			id := artifact.Identity{Bytes: 37, SHA256: strings.Repeat("a", 64)}
			goBytes, _ := AgentReleaseLauncher(version, "linux", arch, id)
			cmd := exec.Command("python3", "-c", `import sys; from pathlib import Path; from release_installer import release_installer; sys.stdout.write(release_installer("agent",sys.argv[1],"nodrix-linux-"+sys.argv[2],{"bytes":37,"sha256":"a"*64},Path("install-release.sh.in").read_text()))`, version, arch)
			py, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(goBytes, py) {
				t.Fatalf("release launcher render differs for %q/%q", version, arch)
			}
		}
	}
}
