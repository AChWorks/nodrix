package deployment

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	releasepackaging "github.com/AChWorks/nodrix/packaging"
	"golang.org/x/crypto/ssh"
)

// Actual private SSH and HTTPS, executing only the selected inert shell
// fixture. The fixture accepts the two exact generated commands; neither
// command is a general remote shell API.
func TestSSHAgentInstallSourceSelection(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl unavailable for the target HTTPS fixture")
	}
	for _, tc := range []struct {
		name, failure, source                  string
		nativeExit                             int
		lost                                   bool
		sessions, runs, launcherGET, binaryGET int32
		wantSource                             string
		success                                bool
	}{
		{"mirror", "", "exact", 0, false, 1, 1, 1, 1, "mirror", true},
		{"launcher_unavailable", "launcher_unavailable", "exact", 0, false, 2, 1, 1, 0, "controller_local", true},
		{"artifact_unavailable", "artifact_unavailable", "exact", 0, false, 2, 1, 1, 1, "controller_local", true},
		{"launcher_tampered", "launcher_tampered", "exact", 0, false, 1, 0, 1, 0, "mirror", false},
		{"artifact_tampered", "artifact_tampered", "exact", 0, false, 1, 0, 1, 1, "mirror", false},
		{"artifact_oversized", "artifact_oversized", "exact", 0, false, 1, 0, 1, 1, "mirror", false},
		{"no_local_source", "artifact_unavailable", "", 0, false, 1, 0, 1, 1, "mirror", false},
		{"missing_local_source", "launcher_unavailable", "missing", 0, false, 1, 0, 1, 0, "controller_local", false},
		{"tampered_local_source", "launcher_unavailable", "tampered", 0, false, 1, 0, 1, 0, "controller_local", false},
		{"native_reserved_exit", "", "exact", 75, false, 1, 1, 1, 1, "mirror", false},
		{"native_failure", "", "exact", 7, false, 1, 1, 1, 1, "mirror", false},
		{"lost_pre_native_result", "launcher_unavailable", "exact", 0, true, 1, 0, 1, 0, "mirror", false},
		{"lost_native_result", "", "exact", 0, true, 1, 1, 1, 1, "mirror", false},
		{"fallback_native_failure", "artifact_unavailable", "exact", 7, false, 2, 1, 1, 1, "controller_local", false},
		{"native_not_yet_valid", "", "exact", 1, false, 1, 1, 1, 1, "mirror", false},
		{"fallback_native_expired", "artifact_unavailable", "exact", 1, false, 2, 1, 1, 1, "controller_local", false},
		{"lost_identity_result", "", "exact", 1, true, 1, 1, 1, 1, "mirror", false},
		{"identity_marker_success", "", "exact", 0, false, 1, 1, 1, 1, "mirror", true},
		{"identity_marker_after_stage", "", "exact", 1, false, 1, 1, 1, 1, "mirror", false},
		{"identity_marker_invalid", "", "exact", 1, false, 1, 1, 1, 1, "mirror", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			dir := t.TempDir()
			scratch := filepath.Join(dir, "scratch")
			if err := os.Mkdir(scratch, 0700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dir, "native")
			const version = "v0.0.0-fixture"
			const invitation = "fixture-invitation-not-in-command"
			var observation, wantReason string
			switch tc.name {
			case "native_not_yet_valid":
				wantReason = SSHInstallCertificateNotYetValid
				observation = "identity_prepare -\nidentity_failure " + wantReason
			case "fallback_native_expired":
				wantReason = SSHInstallCertificateExpired
				observation = "identity_prepare -\nidentity_failure " + wantReason
			case "lost_identity_result", "identity_marker_success":
				observation = "identity_prepare -\nidentity_failure " + SSHInstallCertificateNotYetValid
			case "identity_marker_after_stage":
				observation = "identity_prepare -\nidentity_failure " + SSHInstallCertificateNotYetValid + "\nservice_install -"
			case "identity_marker_invalid":
				observation = "identity_prepare -\nidentity_failure arbitrary-remote-value"
			}
			var progress string
			if observation != "" {
				for _, line := range strings.Split(observation, "\n") {
					progress += "printf '%s\n' 'NODRIX_INSTALL_PROGRESS_V1 " + line + "' >&2\n"
				}
			}
			payload := []byte("#!/bin/sh\n" + progress + "printf '%s\\n' \"$@\" >> \"$FIXTURE_NATIVE_MARKER\"\nexit \"$FIXTURE_NATIVE_EXIT\"\n#" + strings.Repeat("x", 128*1024) + "\n")
			identity, err := artifact.Hash(ctx, bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			launcher, _ := releasepackaging.AgentReleaseLauncher(version, "linux", "amd64", identity)
			var launcherGET, binaryGET, sessions atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "" || strings.Contains(r.URL.String(), invitation) {
					t.Error("invitation sent to release source")
				}
				switch filepath.Base(r.URL.Path) {
				case "install-agent-linux-amd64.sh":
					launcherGET.Add(1)
					if tc.failure == "launcher_unavailable" {
						http.Error(w, "unavailable", 503)
						return
					}
					if tc.failure == "launcher_tampered" {
						w.Write([]byte("wrong launcher"))
						return
					}
					w.Write(launcher)
				case "nodrix-linux-amd64":
					binaryGET.Add(1)
					if tc.failure == "artifact_unavailable" {
						http.Error(w, "unavailable", 503)
						return
					}
					raw := bytes.Clone(payload)
					if tc.failure == "artifact_tampered" {
						raw[len(raw)-1] ^= 1
					}
					if tc.failure == "artifact_oversized" {
						raw = append(raw, 'x')
					}
					w.Write(raw)
				default:
					t.Error("unexpected release path")
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			ca := filepath.Join(dir, "ca.pem")
			if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			plan, err := releasepackaging.NewAgentInstallPlan(version, "linux", "amd64", identity, server.URL)
			if err != nil {
				t.Fatal(err)
			}
			normal, err := plan.SSHCommand()
			if err != nil {
				t.Fatal(err)
			}
			local, err := plan.SSHLocalCommand()
			if err != nil {
				t.Fatal(err)
			}
			fixture := startSSHFixtureWithSession(t, "fixture-password", nil, "", func(ch ssh.Channel, reqs <-chan *ssh.Request) {
				for req := range reqs {
					var data struct{ Command string }
					if req.Type != "exec" || ssh.Unmarshal(req.Payload, &data) != nil || (data.Command != normal && data.Command != local) {
						req.Reply(false, nil)
						continue
					}
					sessions.Add(1)
					if strings.Contains(data.Command, invitation) {
						t.Error("invitation in SSH exec request")
					}
					req.Reply(true, nil)
					cmd := exec.CommandContext(ctx, "sh", "-c", data.Command)
					cmd.Env = append(os.Environ(), "CURL_CA_BUNDLE="+ca, "TMPDIR="+scratch, "FIXTURE_NATIVE_MARKER="+marker, "FIXTURE_NATIVE_EXIT="+strconv.Itoa(tc.nativeExit))
					cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
					status := uint32(0)
					if err := cmd.Run(); err != nil {
						var exit *exec.ExitError
						if !errors.As(err, &exit) || exit.ExitCode() < 0 {
							status = 1
						} else {
							status = uint32(exit.ExitCode())
						}
					}
					if !tc.lost {
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
					}
					return
				}
			})
			auth, err := SSHPassword("fixture-password")
			if err != nil {
				t.Fatal(err)
			}
			login, err := NewSSHLogin(fixture.peer, auth)
			if err != nil {
				t.Fatal(err)
			}
			var source string
			if tc.source != "" {
				source = filepath.Join(dir, "local-artifact")
				if tc.source != "missing" {
					raw := bytes.Clone(payload)
					if tc.source == "tampered" {
						raw[len(raw)-1] ^= 1
					}
					if err = os.WriteFile(source, raw, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			var reports []SSHInstallProgress
			got, err := RunSSHAgentInstallObserved(ctx, SSHAccess{Target: login}, plan, invitation, source, func(p SSHInstallProgress) { reports = append(reports, p) })
			if (err == nil) != tc.success || got.Source != tc.wantSource || sessions.Load() != tc.sessions || launcherGET.Load() != tc.launcherGET || binaryGET.Load() != tc.binaryGET || fixture.authAttempts.Load() != 1 {
				t.Fatalf("acquisition selection differs: err=%v report=%+v sessions=%d launcher=%d artifact=%d auth=%d", err, got, sessions.Load(), launcherGET.Load(), binaryGET.Load(), fixture.authAttempts.Load())
			}
			d := diagnostic.Describe(err)
			if reason := SSHInstallIdentityFailureReason(d.Stage, d.Class); reason != wantReason {
				t.Fatalf("terminal identity reason = %q, want %q; %v", reason, wantReason, err)
			}
			if strings.Contains(d.String(), "arbitrary-remote-value") {
				t.Fatal("remote output escaped diagnostic boundary")
			}
			if tc.lost && diagnostic.Describe(err).Class != "outcome_unknown" {
				t.Fatal("lost result not classified as uncertain", err)
			}
			raw, readErr := os.ReadFile(marker)
			if tc.runs == 0 {
				if !os.IsNotExist(readErr) {
					t.Fatal("native setup unexpectedly ran")
				}
			} else {
				expected := "setup\nagent\n-join\n" + invitation + "\n-version\n" + version + "\n-sha256\n" + identity.SHA256 + "\n"
				if readErr != nil || string(raw) != strings.Repeat(expected, int(tc.runs)) {
					t.Fatal("native setup invocation differs", readErr)
				}
			}
			if tc.sessions == 2 {
				if got.UnavailableSource != "mirror" || got.AcquisitionExit != 22 || got.SSHWrittenBytes < identity.Bytes || got.ArtifactBytes == nil || *got.ArtifactBytes != identity.Bytes || got.LauncherBytes == nil || *got.LauncherBytes != int64(len(launcher)) {
					t.Fatal("fallback evidence incomplete", got)
				}
				for i := 1; i < len(reports); i++ {
					if reports[i].SSHWrittenBytes < reports[i-1].SSHWrittenBytes {
						t.Fatal("SSH counters regressed")
					}
				}
			}
			if got.Source == "mirror" && tc.success && got.SSHWrittenBytes >= identity.Bytes {
				t.Fatal("ordinary target-side download transferred binary through SSH")
			}
			if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
				t.Fatal("invocation-owned scratch retained", entries, err)
			}
			if got.Source == "controller_local" && tc.success {
				t.Logf("CONTROLLER_SOURCE_PASS cause=%s code=%d artifact=%d target_ssh_tx=%d native_invocations=%d", got.UnavailableStage, got.AcquisitionExit, *got.ArtifactBytes, got.SSHWrittenBytes, tc.runs)
			}
		})
	}
}

// Preserve the distinction between a typed progress observation and
// a terminal source result. A native progress frame clears eligibility.
func TestSSHInstallSourceObservation(t *testing.T) {
	plan, err := releasepackaging.NewAgentInstallPlan("v0.0.0-fixture", "linux", "amd64", artifact.Identity{Bytes: 2, SHA256: strings.Repeat("a", 64)}, "")
	if err != nil {
		t.Fatal(err)
	}
	o := newSSHInstallObserver(plan, nil)
	o.stage("authenticated")
	io.WriteString(o, "NODRIX_INSTALL_PROGRESS_V1 source_unavailable 22\n")
	if o.acquisitionUnavailable {
		t.Fatal("source marker before acquisition accepted")
	}
	io.WriteString(o, "NODRIX_INSTALL_PROGRESS_V1 launcher_acquire 0\nNODRIX_INSTALL_PROGRESS_V1 source_unavailable 22\n")
	if !o.acquisitionUnavailable {
		t.Fatal("source marker missing")
	}
	io.WriteString(o, "NODRIX_INSTALL_PROGRESS_V1 native_setup -\nNODRIX_INSTALL_PROGRESS_V1 source_unavailable 22\n")
	if o.acquisitionUnavailable {
		t.Fatal("native setup remained eligible for fallback")
	}
}
