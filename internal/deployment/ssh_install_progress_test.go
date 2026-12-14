package deployment

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/artifact"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
)

func TestSSHInstallProgressObservation(t *testing.T) {
	plan, err := releasepackaging.NewAgentInstallPlan("v0.0.0-test", "linux", "amd64", artifact.Identity{Bytes: 2000, SHA256: strings.Repeat("a", 64)}, "")
	if err != nil {
		t.Fatal(err)
	}
	var observations []SSHInstallProgress
	o := newSSHInstallObserver(plan, func(v SSHInstallProgress) { observations = append(observations, v) })
	o.stage("connecting")
	o.stage("authenticated")
	for _, p := range []string{
		"private output ignored\n",
		"NODRIX_INSTALL_PROGRESS_V1 connecting -\n",
		"NODRIX_INSTALL_PROGRESS_V1 launcher_acq",
		"uire 0\nNODRIX_INSTALL_PROGRESS_V1 launcher_verify 100\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_acquire 0\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_acquire 1500\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_acquire 1400\n",
		"NODRIX_INSTALL_PROGRESS_V1 unknown 2000\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_acquire -1\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_acquire 9999999999999999999999999\n",
		"NODRIX_INSTALL_PROGRESS_V1 artifact_verify 2000\n",
		"NODRIX_INSTALL_PROGRESS_V1 launcher_verify 100\n",
		"NODRIX_INSTALL_PROGRESS_V1 native_setup -\n",
		"NODRIX_INSTALL_PROGRESS_V1 service_install -\n",
	} {
		if n, e := o.Write([]byte(p)); e != nil || n != len(p) {
			t.Fatal("observation interrupted stream", e)
		}
	}
	// Large untrusted lines are drained, not retained or treated as
	// protocol frames. Subsequent valid records still work.
	o.Write(bytes.Repeat([]byte("private"), 10000))
	o.Write([]byte("NODRIX_INSTALL_PROGRESS_V1 service_install -\n"))
	o.Write([]byte("NODRIX_INSTALL_PROGRESS_V1 native_setup -\n"))
	result := o.snapshot()
	if len(observations) != 9 || result.Stage != "service_install" ||
		result.LauncherBytes == nil || *result.LauncherBytes != 100 || result.ArtifactBytes == nil || *result.ArtifactBytes != 2000 ||
		result.ExpectedArtifactBytes != 2000 {
		t.Fatal("observation sequence differs", len(observations), result)
	}
	if observations[4].ArtifactBytes == nil || *observations[4].ArtifactBytes != 0 || *observations[5].ArtifactBytes != 1500 {
		t.Fatal("earlier snapshots mutated")
	}
}
