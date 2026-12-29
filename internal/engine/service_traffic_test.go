package engine

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"testing"
)

func trafficFixture() map[string]string {
	return map[string]string{
		"MainPID": "123", "ActiveState": "active", "UnitFileState": "enabled",
		"IPAccounting": "yes", "InvocationID": "aabbccddeeff00112233445566778899",
		"IPIngressBytes": "245", "IPEgressBytes": "0",
	}
}

func TestServiceTrafficAccounting(t *testing.T) {
	p := trafficFixture()
	for _, tc := range []struct{ key, value string }{
		{"ActiveState", "inactive"}, {"IPAccounting", "no"}, {"InvocationID", ""}, {"InvocationID", "00000000000000000000000000000000"},
		{"IPIngressBytes", "18446744073709551615"}, {"IPEgressBytes", "[not set]"}, {"IPEgressBytes", "-1"}, {"IPEgressBytes", ""},
	} {
		changed := maps.Clone(p)
		changed[tc.key] = tc.value
		if got := readServiceTraffic(changed); got != nil {
			t.Fatalf("%v produced %+v", tc, got)
		}
	}
	for _, tc := range []struct {
		key, value             string
		wantError, wantTraffic bool
	}{
		{"IPIngressBytes", "244", false, false}, {"IPIngressBytes", "246", false, true}, {"InvocationID", "11223344556677889900112233445566", false, false},
		{"IPAccounting", "no", false, false}, {"MainPID", "222", true, false}, {"DropInPaths", "/tmp/unknown", true, false},
	} {
		a, b := maps.Clone(p), maps.Clone(p)
		a["DropInPaths"] = ""
		b["DropInPaths"] = ""
		b[tc.key] = tc.value
		props, err := verifyUnitReadback(a, b)
		if (err != nil) != tc.wantError || (readServiceTraffic(props) != nil) != tc.wantTraffic {
			t.Fatal(tc, err)
		}
	}
	// A malformed optional extension does not suppress existing process evidence.
	var r FRPRuntimeReading
	if err := json.Unmarshal([]byte(`{"process_state":"verified","service_traffic":{"invocation_id":"aabbccddeeff00112233445566778899","monotonic_ns":123,"ingress_bytes":0}}`), &r); err != nil || r.ProcessState != "verified" || r.ServiceTraffic.Valid() {
		t.Fatal("missing egress became zero", err)
	}
	if raw, err := json.Marshal(r.ServiceTraffic); err != nil || string(raw) != "null" {
		t.Fatal("invalid traffic re-emitted as zeroes")
	}
}

func TestBackhaulTrafficRequiresAdvisoryOwnership(t *testing.T) {
	for _, tc := range []struct {
		advisory, exists, removing bool
		fail                       string
		want                       bool
	}{
		{true, true, false, "", true}, {false, true, false, "", false}, {true, false, false, "", false},
		{true, true, true, "", false}, {true, true, false, "pid", false},
	} {
		f := &runtimeReadbackFixture{props: trafficFixture(), exists: tc.exists, removing: tc.removing, faultStage: tc.fail, fault: errors.New("changed identity")}
		_, r, err := readBackhaulRuntime(context.Background(), backhaulRuntimeSpec(), "fixture", "test", f, tc.advisory, func() error { return nil })
		if (r.ServiceTraffic != nil) != tc.want || (tc.fail != "") != (err != nil) {
			t.Fatal(tc, err, r)
		}
		if tc.want && (!r.ServiceTraffic.Valid() || r.ServiceTraffic.IngressBytes != 245 || r.ServiceTraffic.EgressBytes != 0) {
			t.Fatal(r.ServiceTraffic)
		}
	}
}
