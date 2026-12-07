package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func checkNamed(t *testing.T, checks []CapabilityCheck, name string) CapabilityCheck {
	t.Helper()
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("missing check %s: %+v", name, checks)
	return CapabilityCheck{}
}

func parameterNamed(p ModeProfile, name string) (Parameter, bool) {
	for _, v := range p.Parameters {
		if v.Field == name {
			return v, true
		}
	}
	return Parameter{}, false
}

func TestModeProfilesMatchResourceContract(t *testing.T) {
	var modes []string
	for _, p := range stlProfiles() {
		modes = append(modes, p.Mode)
		_, _, v := nativeEvidenceFixture(t, p.Mode, "")
		if p.Mode == protocol.STLModeGREFou {
			v.Link.UDPPort = 4500
		}
		_, encapsulation := v.Link.STLNativeMode()
		if v.Validate() != nil || p.Role != "peer" || p.Initiation != "none" || p.Encapsulation != encapsulation || p.PayloadDirection != "local_peer_both" {
			t.Fatalf("incorrect native profile: %+v", p)
		}
		if _, ok := parameterNamed(p, "link.key"); ok != (p.Mode == "gre" || p.Mode == protocol.STLModeGREFou) {
			t.Fatal("GRE key applicability differs from resource validation")
		}
		key := uint32(0)
		v.Link.Key = &key
		if (v.Validate() == nil) != (p.Mode == "gre" || p.Mode == protocol.STLModeGREFou) {
			t.Fatal("profile and admission disagree about key")
		}
		if _, ok := parameterNamed(p, "link.udp_port"); ok != (p.Mode == protocol.STLModeGREFou) {
			t.Fatal("UDP port applicability differs")
		}
		mtu, ok := parameterNamed(p, "mtu_bytes")
		if !ok || mtu.Access != "observe" || mtu.Unit != "bytes" {
			t.Fatal("MTU incorrectly offered as writable")
		}
	}
	if !slices.Equal(modes, protocol.NativeSTLBackends()) {
		t.Fatal("native mode catalog drift")
	}
	for _, p := range backhaulProfiles() {
		v := protocol.Resource{Engine: "backhaul", Instance: "test", Backhaul: &protocol.Backhaul{
			Role: p.Role, Transport: p.Mode, Tunnel: "127.0.0.1:8071", Credential: "test",
		}}
		if p.Role == protocol.BackhaulServer {
			v.Backhaul.Entry, v.Backhaul.Backend = "127.0.0.1:8075", "localhost:8080"
			v.Backhaul.UDP = p.Mode == protocol.BackhaulTCP
			if native, _ := protocol.BackhaulProfile(p.Mode); native.TLS {
				v.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: "cert", Key: "key"}
			}
		}
		if v.Validate() != nil || p.PayloadDirection != "both_within_session" || (p.UDPCondition == "server_udp_enabled") != (p.Mode == protocol.BackhaulTCP) ||
			(p.Role == protocol.BackhaulServer && p.Initiation != "listen") ||
			(p.Role == protocol.BackhaulClient && p.Initiation != "dial") {
			t.Fatalf("incorrect session profile: %+v", p)
		}
		for _, field := range []string{"backhaul.entry", "backhaul.backend", "backhaul.udp"} {
			if _, ok := parameterNamed(p, field); ok != (p.Role == protocol.BackhaulServer && (field != "backhaul.udp" || p.Mode == protocol.BackhaulTCP)) {
				t.Fatalf("role-specific parameter %s", field)
			}
		}
		if p.Role == protocol.BackhaulClient {
			v.Backhaul.UDP = true
			if v.Validate() == nil {
				t.Fatal("client UDP config accidentally admitted")
			}
		}
	}
	// Profile field names are exact existing typed JSON fields (except
	// explicit observed metrics), not a parallel configuration schema.
	for _, p := range append(stlProfiles(), backhaulProfiles()...) {
		seen := map[string]bool{}
		for _, field := range p.Parameters {
			if seen[field.Field] {
				t.Fatal("duplicate parameter", field.Field)
			}
			seen[field.Field] = true
			if field.Access == "observe" {
				continue
			}
			parts := strings.Split(field.Field, ".")
			typ := reflect.TypeOf(protocol.Resource{})
			for _, part := range parts {
				var found bool
				for i := 0; i < typ.NumField(); i++ {
					f := typ.Field(i)
					if strings.Split(f.Tag.Get("json"), ",")[0] == part {
						typ = f.Type
						if typ.Kind() == reflect.Pointer {
							typ = typ.Elem()
						}
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("profile refers to nonexistent config field %s", field.Field)
				}
			}
		}
	}
}

func TestVersionEvidenceDecoding(t *testing.T) {
	for _, tc := range []struct {
		raw, version, commit string
	}{
		{`{"schema_version":1,"version":"v99.1.2-custom","commit":"new-build","date":"anything"}`, "v99.1.2-custom", "new-build"},
		{`{"schema_version":1,"version":"dev-local","commit":null}`, "dev-local", ""},
		{`{"schema_version":1,"version":"v0.1.37","commit":{}}`, "v0.1.37", ""},
		{`{"schema_version":2,"version":"v99.1.2"}`, "", ""},
		{`{"schema_version":1,"version":123}`, "", ""},
		{`{"schema_version":1,"version":"two tokens"}`, "", ""},
		{"null", "", ""},
	} {
		v, c, err := stlVersion([]byte(tc.raw))
		if v != tc.version || c != tc.commit || (err != nil) != (tc.version == "") {
			t.Fatalf("wrong version observation %q %q %v", v, c, err)
		}
	}
	for _, raw := range []string{"v0.7.2\n", "v99.0.0-rc.2\r\n", "custom-build"} {
		v, _, err := backhaulVersion([]byte(raw))
		if err != nil || v != strings.TrimSpace(raw) {
			t.Fatal(v, err)
		}
	}
	for _, raw := range []string{"", "unexpected output with multiple fields", "v1\nother"} {
		if _, _, err := backhaulVersion([]byte(raw)); err == nil {
			t.Fatal("malformed version accepted")
		}
	}
}

func TestArtifactObservationBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, version, artifactState, versionState string
		pre, post, command                         error
		raw                                        string
		wantReads, wantVerifies                    int
	}{
		{"new version", "v42.0.0", "observed", "observed", nil, nil, nil, "v42.0.0", 1, 2},
		{"missing", "", "unknown", "unknown", os.ErrNotExist, nil, nil, "", 0, 1},
		{"digest mismatch", "", "unknown", "unknown", errors.New("digest changed"), nil, nil, "", 0, 1},
		{"replaced during read", "", "unknown", "unknown", nil, errors.New("digest changed"), nil, "v0.7.2", 1, 2},
		{"unsupported metadata format", "", "observed", "unknown", nil, nil, nil, "version unknown", 1, 2},
		{"command failed", "", "observed", "unknown", nil, nil, errors.New("exit status 1"), "", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, verifies := 0, 0
			a, checks := observeBinaryEvidence(context.Background(), "/configured/bin", "digest", "test", backhaulVersion, func() error {
				verifies++
				if verifies == 1 {
					return tc.pre
				}
				return tc.post
			}, func(context.Context) ([]byte, error) {
				reads++
				return []byte(tc.raw), tc.command
			})
			if reads != tc.wantReads || verifies != tc.wantVerifies || a.Version != tc.version ||
				(a.VerifiedSHA256 != "") != (tc.artifactState == "observed") ||
				checkNamed(t, checks, "artifact_identity").State != tc.artifactState ||
				checkNamed(t, checks, "version").State != tc.versionState {
				t.Fatalf("artifact observation: %+v checks=%+v reads=%d verifies=%d", a, checks, reads, verifies)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	a, checks := observeBinaryEvidence(ctx, "/configured/bin", "digest", "test", backhaulVersion, func() error { return nil }, func(context.Context) ([]byte, error) { cancel(); return nil, errors.New("signal killed") })
	if a.Version != "" || checkNamed(t, checks, "version").Reason != "context_ended" {
		t.Fatalf("cancellation misclassified: %+v %+v", a, checks)
	}
}

type unreportedAdapter struct{}

func (unreportedAdapter) Inspect(context.Context, protocol.Resource) (Observation, error) {
	panic("discovery must not inspect arbitrary resources")
}
func (unreportedAdapter) Ensure(context.Context, protocol.Resource) error {
	panic("discovery attempted effect")
}
func (unreportedAdapter) Remove(context.Context, protocol.Resource) error {
	panic("discovery attempted effect")
}
func (unreportedAdapter) Claims(protocol.Resource) []string { panic("discovery attempted claims") }

func TestCapabilityRegistryReadOnly(t *testing.T) {
	ctx := context.Background()
	empty, err := (Registry{}).ObserveCapabilities(ctx)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("management-only inventory: %+v %v", empty, err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	readOnly := 0
	r := Registry{
		"stl":      STL{Binary: missing, IP: missing, Digest: "unverified"},
		"backhaul": Backhaul{Binary: missing, Digest: "unverified", Template: missing},
		"address": LogicalAddress{runIP: func(_ context.Context, args ...string) ([]byte, error) {
			readOnly++
			if !slices.Equal(args, []string{"-j", "-4", "address", "show"}) {
				t.Fatalf("unexpected address action %v", args)
			}
			return []byte(`[{"ifname":"lo","flags":["LOOPBACK"],"addr_info":[]}]`), nil
		}},
		"route": RouteBinding{runIP: func(_ context.Context, args ...string) ([]byte, error) {
			readOnly++
			if !slices.Equal(args, []string{"-j", "-d", "-N", "-4", "route", "show", "table", "main"}) {
				t.Fatalf("unexpected route action %v", args)
			}
			return []byte(`[null]`), nil
		}},
		"future":   unreportedAdapter{},
		"disabled": nil,
	}
	reports, err := r.ObserveCapabilities(ctx)
	if err != nil || len(reports) != 5 || readOnly != 2 {
		t.Fatalf("reports=%+v err=%v", reports, err)
	}
	want := []string{"address", "backhaul", "future", "route", "stl"}
	for i, v := range reports {
		if v.Adapter != want[i] || v.ObservedAt.Before(v.StartedAt) || v.StartedAt.IsZero() {
			t.Fatalf("incorrect observation %+v", v)
		}
		if v.Qualification != "needs_validation" && v.Qualification != "unknown" {
			t.Fatal("discovery asserted operational readiness")
		}
	}
	if checkNamed(t, reports[0].Checks, "native_address_inventory").State != "observed" ||
		checkNamed(t, reports[3].Checks, "native_route_inventory").State != "unknown" ||
		checkNamed(t, reports[2].Checks, "discovery").Reason != "not_implemented" {
		t.Fatal("partial inventory/unsupported reporter semantics")
	}
	for _, i := range []int{1, 4} {
		v := reports[i]
		if v.Artifact == nil || v.Artifact.VerifiedSHA256 != "" || v.Artifact.Version != "" || checkNamed(t, v.Checks, "artifact_identity").State != "unknown" || checkNamed(t, v.Checks, "version").Reason != "artifact_unverified" {
			t.Fatal("unverified artifact attributed version", v)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	out, err := r.ObserveCapabilities(canceled)
	if !errors.Is(err, context.Canceled) || len(out) != 0 {
		t.Fatal("canceled discovery ran")
	}
}

func TestCapabilityPartialCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := Registry{"address": LogicalAddress{runIP: func(context.Context, ...string) ([]byte, error) { cancel(); return nil, context.Canceled }},
		"z": unreportedAdapter{}}
	out, err := r.ObserveCapabilities(ctx)
	if !errors.Is(err, context.Canceled) || len(out) != 1 || checkNamed(t, out[0].Checks, "native_address_inventory").Reason != "context_ended" {
		t.Fatalf("partial cancellation: %+v %v", out, err)
	}
}

// Opt-in read-only qualification of the installed engine artifact and native
// read contracts in an authorized guest. No instance is created or adopted.
func TestInstalledAdapterCapabilities(t *testing.T) {
	if os.Getenv("NODRIX_TEST_INSTALLED_CAPABILITIES") != "1" {
		t.Skip("requires authorized installed engine binaries and native tools")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := STL{Binary: os.Getenv("NODRIX_TEST_STL_BINARY"), IP: os.Getenv("NODRIX_TEST_STL_IP"), Digest: os.Getenv("NODRIX_TEST_STL_DIGEST")}
	b := Backhaul{Binary: os.Getenv("NODRIX_TEST_BACKHAUL_BINARY"), Digest: os.Getenv("NODRIX_TEST_BACKHAUL_DIGEST"), Template: os.Getenv("NODRIX_TEST_BACKHAUL_TEMPLATE"), TemplateDigest: os.Getenv("NODRIX_TEST_BACKHAUL_TEMPLATE_DIGEST")}
	reg := Registry{"stl": s, "backhaul": b, "address": LogicalAddress{IP: s.IP}, "route": NewRouteBinding(s.IP, Registry{"stl": s})}
	out, err := reg.ObserveCapabilities(ctx)
	if err != nil || len(out) != 4 {
		t.Fatalf("installed reports %+v err=%v", out, err)
	}
	for _, v := range out {
		for _, c := range v.Checks {
			if c.Name == "stl_provider_contract" && os.Getenv("NODRIX_TEST_STL_PROVIDER_CONTRACT") != "1" {
				// Old compatible installations may not advertise the new
				// optional contract; do not force an upgrade.
				continue
			}
			if c.State != "observed" {
				t.Fatalf("%s check %+v", v.Adapter, c)
			}
		}
		if v.Qualification != "needs_validation" {
			t.Fatal("local discovery asserted peer health")
		}
		if v.Artifact != nil {
			expected := os.Getenv("NODRIX_TEST_" + strings.ToUpper(v.Adapter) + "_VERSION")
			if expected == "" || v.Artifact.Version != expected || v.Artifact.VerifiedSHA256 != v.Artifact.ConfiguredSHA256 {
				t.Fatalf("incorrect installed artifact %+v", v.Artifact)
			}
		}
		raw, _ := json.Marshal(v)
		t.Log(string(raw))
	}
}
