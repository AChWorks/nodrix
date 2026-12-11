package engine

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSTLNativePrerequisitePlanScope(t *testing.T) {
	raw := fmt.Sprintf(`{"schema_version":1,"backend":"gre","encapsulation":"native","kernel_scope":"running","manage_ingress":false,"package_status":"verified","kernel_artifact_status":"verified","runtime_status":"observed_available","confirmation_sha256":%q}`, strings.Repeat("a", 64))
	p, err := decodeSTLPrerequisites([]byte(raw), "gre", "native")
	if err != nil || !p.ready() {
		t.Fatal(p, err)
	}
	for _, s := range []string{strings.Replace(raw, "running", "installed", 1), strings.Replace(raw, "false", "true", 1), strings.Replace(raw, "gre", "ipip", 1), strings.Replace(raw, strings.Repeat("a", 64), "bad", 1)} {
		if _, err = decodeSTLPrerequisites([]byte(s), "gre", "native"); err == nil {
			t.Fatal("unbound plan accepted")
		}
	}
	p, err = decodeSTLPrerequisites([]byte(strings.Replace(raw, `"package_status":"verified"`, `"package_status":"needs_prepare"`, 1)), "gre", "native")
	if err != nil || p.ready() {
		t.Fatal("missing packages reported ready", err)
	}
	p, err = decodeSTLPrerequisites([]byte(strings.Replace(raw, "observed_available", "unverified", 1)), "gre", "native")
	if err != nil || p.ready() {
		t.Fatal("unverified runtime reported ready", err)
	}
}

func TestSTLPrerequisiteCommandProjection(t *testing.T) {
	raw := strings.Replace(providerCapabilitiesFixture, `"backend":"gre"`, `"backend":"gre","prerequisite_plan_command":"stl link prerequisites --backend gre --encapsulation native --json"`, 1)
	cap, err := decodeSTLProviderCapabilities([]byte(raw))
	if err != nil || cap.Modes[0].PrerequisitePlanCommand == "" {
		t.Fatal(cap, err)
	}
	raw = strings.Replace(raw, "stl link prerequisites --backend gre --encapsulation native --json", "unrecognized command", 1)
	cap, err = decodeSTLProviderCapabilities([]byte(raw))
	if err != nil || cap.Modes[0].PrerequisitePlanCommand != "" {
		t.Fatal("unrecognized command projected", err)
	}
}

func TestSTLPrerequisiteFailureProjection(t *testing.T) {
	cause := errors.New("native exit status")
	raw := []byte(`{"schema_version":1,"error":{"code":"inspect","reason_code":"apt_index_unverified","next_step":"private sentinel","message":"private sentinel"}}`)
	err := stlPrerequisiteFailure(raw, cause)
	if !errors.Is(err, cause) || !strings.Contains(err.Error(), "apt_index_unverified") || strings.Contains(err.Error(), "private sentinel") {
		t.Fatal(err)
	}
	raw = []byte(`{"schema_version":1,"error":{"code":"inspect","reason_code":"private-sentinel"}}`)
	if err = stlPrerequisiteFailure(raw, cause); err != cause {
		t.Fatal("unrecognized raw reason leaked", err)
	}
}
