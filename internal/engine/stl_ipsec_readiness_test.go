package engine

import (
	"context"
	"errors"
	"github.com/AChWorks/nodrix/internal/artifact"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSTLIPsecReadinessProjection(t *testing.T) {
	ready := `{"schema_version":1,"backend":"ipsec","runtime_mode":"native_exclusive","activation_allowed":true,"checks":[{"name":"operational_runtime","status":"observed","reason_code":"ipsec_native_exclusive_owner_admitted"}]}`
	if known, err := stlIPsecReadiness([]byte(ready), 0); !known || err != nil {
		t.Fatal(known, err)
	}
	blocked := `{"schema_version":1,"backend":"ipsec","runtime_mode":"native_exclusive","activation_allowed":false,"checks":[{"name":"operational_runtime","status":"blocked","reason_code":"ipsec_runtime_not_registered"},{"name":"provisioning_readiness","status":"observed","reason_code":"ipsec_provisioning_prerequisites_verified","next_step":"private fixture sentinel"}]}`
	for _, tc := range []struct{ raw, want string }{
		{blocked, "not activated"},
		{strings.Replace(strings.Replace(blocked, "provisioning_readiness\",\"status\":\"observed", "provisioning_readiness\",\"status\":\"blocked", 1), "ipsec_provisioning_prerequisites_verified", "ipsec_provisioning_ports_conflict", 1), "IKE port"},
	} {
		known, err := stlIPsecReadiness([]byte(tc.raw), 4)
		if !known || err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private fixture sentinel") {
			t.Fatal(known, err)
		}
	}
	stale := `{"schema_version":1,"backend":"ipsec","runtime_mode":"native_exclusive","activation_allowed":false,"checks":[{"name":"operational_runtime","status":"blocked","reason_code":"ipsec_native_executable_stale"}]}`
	if known, err := stlIPsecReadiness([]byte(stale), 4); !known || err == nil || !strings.Contains(err.Error(), "stale strongSwan executable") {
		t.Fatal(known, err)
	}
	for _, tc := range []struct {
		raw  string
		exit int
	}{
		{blocked, 0}, {ready, 4}, {strings.Replace(ready, "ipsec", "wireguard", 1), 0},
		{strings.Replace(blocked, "provisioning_readiness", "operational_runtime", 1), 4},
		{`{"schema_version":2}`, 4}, {"not JSON", 4},
	} {
		if known, err := stlIPsecReadiness([]byte(tc.raw), tc.exit); known || err != nil {
			t.Fatal("unrecognized readiness became admission decision", known, err)
		}
	}
}

// Use actual independently pinned public release bytes as an unprivileged
// read-only fixture. This does not claim root-owned executable admission or
// a configured private strongSwan service on the fixture host.
func TestSTLIPsecPublishedDoctor(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_STL_IPSEC_DOCTOR_ASSETS")
	if dir == "" {
		t.Skip("select exact public provider binaries in a private directory")
	}
	if os.Geteuid() == 0 {
		t.Skip("doctor fixture is read-only and unprivileged")
	}
	for _, asset := range []struct{ name, digest string }{
		{"stl_v0.1.43_linux_amd64", "edc165780cee44f95e254e2a7bbb2223ba2c83e5c231ac37f369b5414cb94fd0"},
		{"stl_v0.1.44_linux_amd64", "c8547a368055f35824b4fce13e12058b164b7cab1b59b647895384a24eb6860f"},
	} {
		t.Run(asset.name, func(t *testing.T) {
			ctx := context.Background()
			binary := filepath.Join(dir, asset.name)
			f, err := os.Open(binary)
			if err != nil {
				t.Fatal(err)
			}
			id, err := artifact.Hash(ctx, f)
			f.Close()
			if err != nil || id.SHA256 != asset.digest {
				t.Fatal("selected published executable identity mismatch", err)
			}
			raw, err := exec.CommandContext(ctx, binary, "doctor", "ipsec", "--json").Output()
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != 4 {
				t.Fatal("unprivileged fixture unexpectedly admitted or unverified", err)
			}
			known, readinessErr := stlIPsecReadiness(raw, status.ExitCode())
			if !known || readinessErr == nil {
				t.Fatal("actual native NOT READY report not recognized")
			}
			t.Log("NATIVE_IPSEC_DOCTOR_NOT_READY_PROJECTION_PASS", asset.name)
		})
	}
}
