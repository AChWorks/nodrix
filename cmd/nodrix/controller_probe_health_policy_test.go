package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestOptionalProbeHealthPoliciesConfig(t *testing.T) {
	p := controller.ProbeHealthPolicy{ID: "fixture", Revision: "v1", Rule: controller.ProbeHealthRule{
		Selection: controller.ProbeHealthSelection{Node: "node-a", ID: "probe-a", Origin: "local", Revision: protocol.Digest([]byte("revision"))},
		Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 3, MaxGap: time.Minute, Severity: "warning",
	}}
	policy, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	item := `{"policy":` + string(policy) + `,"interval":"5s","paused":true}`
	for _, tc := range []struct {
		raw   string
		count int
		bad   bool
	}{
		{"", 0, false}, {"[]", 0, false}, {"[" + item + "]", 1, false}, {"[" + item + "," + item + "]", 0, true},
		{strings.ReplaceAll("["+item+"]", "5s", "0s"), 0, true},
		{strings.ReplaceAll("["+item+"]", `"paused":true`, `"paused":true,"extra":1`), 0, true},
	} {
		v, err := parseProbeHealthPolicies(json.RawMessage(tc.raw))
		if (err != nil) != tc.bad || len(v) != tc.count {
			t.Fatal(tc, err)
		}
		if tc.count == 1 && (v[0].Policy != p || v[0].Interval != 5*time.Second || !v[0].Paused) {
			t.Fatal(v)
		}
	}
	raw := []byte(`{"epoch":"fixture","request_bytes":4096,"request_timeout":"5s","probe_health_policies":[` + item + `]}`)
	c, err := decodeControllerRuntimeConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	generation := backupGenerationFor(c, recovery.Material{Config: raw})
	if len(generation.probeHealthPolicies) != 1 || len(generation.failures) != 0 {
		t.Fatal(generation.failures)
	}
	staged, err := prepareControllerRestoreConfig(raw, "/tmp/staged", controllerRestoreBinding{})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeControllerRuntimeConfig(staged)
	if err != nil {
		t.Fatal(err)
	}
	v, err := parseProbeHealthPolicies(restored.ProbeHealthPolicies)
	if err != nil || len(v) != 1 || v[0].Policy != p || !v[0].Paused {
		t.Fatal("restored sampled policy not retained", err, v)
	}
}
