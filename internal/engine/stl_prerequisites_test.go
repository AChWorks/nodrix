package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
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
	// Only the selected known runtime command is projected; arbitrary
	// advertised command text is never an execution input.
	withRuntime := strings.Replace(raw, `"backend":"wireguard-wss"`, `"backend":"wireguard-wss","runtime_preparation_plan_command":"stl link prerequisites --backend wireguard-wss --encapsulation udp --runtime --json"`, 1)
	cap, err = decodeSTLProviderCapabilities([]byte(withRuntime))
	if err != nil || cap.Modes[2].RuntimePreparationPlanCommand == "" {
		t.Fatal("known selected runtime capability not projected", err)
	}
	withRuntime = strings.Replace(withRuntime, "--runtime --json", "--other --json", 1)
	cap, err = decodeSTLProviderCapabilities([]byte(withRuntime))
	if err != nil || cap.Modes[2].RuntimePreparationPlanCommand != "" {
		t.Fatal("unrecognized runtime command projected", err)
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

func TestSTLUnifiedRuntimePreparation(t *testing.T) {
	for _, tc := range []struct {
		name, mode, state, packages, source, after, failure string
		mutate                                              func(*stlPrerequisitePlan)
		post                                                func(*stlPrerequisitePlan)
		cancel                                              bool
		wantApply, wantLocal                                bool
	}{
		{name: "ipsec-packages-and-service", mode: protocol.STLModeIPsecESP, state: "requires_packages", packages: "needs_prepare", wantApply: true},
		{name: "ipsec-natt-existing-boot-unverified", mode: protocol.STLModeIPsecNATT, state: "ready"},
		{name: "ipsec-live-after-packages", mode: protocol.STLModeIPsecESP, state: "requires_packages", packages: "needs_prepare", wantApply: true, post: func(p *stlPrerequisitePlan) { p.RuntimePreparation.BootEnablement = "unverified" }},
		{name: "wss-online", mode: protocol.STLModeWSS, state: "needs_prepare", source: "online", wantApply: true},
		{name: "quic-local", mode: protocol.STLModeQUIC, state: "needs_prepare", source: "local", wantApply: true, wantLocal: true},
		{name: "quic-local-ready", mode: protocol.STLModeQUIC, state: "ready", source: "local"},
		{name: "blocked-native-owner", mode: protocol.STLModeIPsecESP, state: "blocked", failure: "ipsec_provisioning_ports_conflict", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation.Reason = "ipsec_provisioning_ports_conflict" }},
		{name: "blocked-companion", mode: protocol.STLModeWSS, state: "blocked", source: "local", failure: "companion_identity_unverified", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation.Reason = "companion_identity_unverified" }},
		{name: "unverified", mode: protocol.STLModeQUIC, state: "unverified", source: "online", failure: "blocked or unverified"},
		{name: "missing-runtime", mode: protocol.STLModeIPsecESP, state: "ready", failure: "does not match", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation = nil }},
		{name: "wrong-kind", mode: protocol.STLModeIPsecESP, state: "needs_prepare", failure: "does not match", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation.Kind = "companion" }},
		{name: "wrong-source", mode: protocol.STLModeWSS, state: "needs_prepare", source: "online", failure: "does not match", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation.Source = "local" }},
		{name: "unsafe-input", mode: protocol.STLModeQUIC, state: "needs_prepare", source: "local", failure: "input identity", mutate: func(p *stlPrerequisitePlan) { p.RuntimePreparation.LocalAsset = "/other/asset" }},
		{name: "unknown-status", mode: protocol.STLModeIPsecESP, state: "maybe", failure: "unrecognized"},
		{name: "postflight-not-ready", mode: protocol.STLModeWSS, state: "needs_prepare", source: "online", after: "needs_prepare", wantApply: true, failure: "remains unverified"},
		{name: "postflight-target-changed", mode: protocol.STLModeQUIC, state: "needs_prepare", source: "local", wantApply: true, wantLocal: true, failure: "changed after preparation", post: func(p *stlPrerequisitePlan) { p.RuntimePreparation.AssetSHA256 = strings.Repeat("b", 64) }},
		{name: "postflight-package-unverified", mode: protocol.STLModeIPsecNATT, state: "requires_packages", wantApply: true, failure: "remain unverified", post: func(p *stlPrerequisitePlan) { p.Packages = "needs_prepare" }},
		{name: "local-cancellation", mode: protocol.STLModeWSS, state: "needs_prepare", source: "local", wantLocal: true, cancel: true, failure: "context canceled"},
		{name: "native-changed-confirmation", mode: protocol.STLModeQUIC, state: "needs_prepare", source: "online", wantApply: true, failure: "prerequisite_plan_changed"},
		{name: "native-apply-cancellation", mode: protocol.STLModeIPsecESP, state: "needs_prepare", wantApply: true, failure: "context canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			backend, encap := (protocol.Link{Backend: tc.mode}).STLNativeMode()
			kind := runtimePreparationKind(tc.mode)
			p := stlPrerequisitePlan{Schema: 1, Backend: backend, Encapsulation: encap, KernelScope: "running", Packages: "verified", Artifacts: "verified", Runtime: "requires_backend_admission", Confirmation: strings.Repeat("a", 64)}
			if tc.packages != "" {
				p.Packages = tc.packages
			}
			p.RuntimePreparation = &stlRuntimePreparation{Kind: kind, Status: tc.state, Source: tc.source, BootEnablement: "unverified"}
			if kind == "companion" {
				p.RuntimePreparation.Asset = "pinned-fixture"
				p.RuntimePreparation.AssetSHA256 = strings.Repeat("c", 64)
				p.RuntimePreparation.LocalAsset = "/root/stl/pinned-fixture"
			}
			after := p
			runtime := *p.RuntimePreparation
			after.RuntimePreparation = &runtime
			after.Packages = "verified"
			after.Confirmation = strings.Repeat("d", 64)
			runtime.Status = "ready"
			if kind == "ipsec_private_service" {
				runtime.BootEnablement = "verified"
			}
			if tc.after != "" {
				runtime.Status = tc.after
			}
			if tc.mutate != nil {
				tc.mutate(&p)
			}
			if tc.post != nil {
				tc.post(&after)
			}
			encode := func(p stlPrerequisitePlan) []byte {
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
			caps := STLProviderCapabilities{Modes: []STLProviderMode{{Backend: backend, Encapsulation: encap, RuntimePreparationPlanCommand: "known"}}}
			args := []string{"--backend", backend, "--encapsulation", encap, "--runtime"}
			if tc.source != "" {
				args = append(args, "--companion-source", tc.source)
			}
			var reads, applies, locals int
			read := func(_ context.Context, got ...string) ([]byte, error) {
				reads++
				if !reflect.DeepEqual(got, append([]string{"link", "prerequisites"}, args...)) {
					t.Fatal("wrong preview", got)
				}
				return encode(p), nil
			}
			apply := func(op context.Context, got ...string) ([]byte, error) {
				applies++
				want := append([]string{"link", "prepare-prerequisites"}, args...)
				want = append(want, "--confirm", p.Confirmation)
				if !reflect.DeepEqual(got, want) || op != ctx {
					t.Fatal("wrong confirmed apply/cancellation context", got)
				}
				if tc.wantLocal && locals != 1 {
					t.Fatal("apply before selected local source")
				}
				if tc.name == "native-changed-confirmation" {
					return nil, stlPreparationReason("prerequisite_plan_changed", errors.New("native rejected plan"))
				}
				if tc.name == "native-apply-cancellation" {
					cancel()
				}
				return encode(after), nil
			}
			var local func(context.Context, STLCompanionInput) error
			if tc.source == "local" {
				local = func(_ context.Context, got STLCompanionInput) error {
					locals++
					if got != (STLCompanionInput{Asset: "pinned-fixture", SHA256: strings.Repeat("c", 64), LocalAsset: "/root/stl/pinned-fixture"}) {
						t.Fatal(got)
					}
					if tc.cancel {
						cancel()
					}
					return nil
				}
			}
			unified, err := prepareSTLProviderMode(ctx, tc.mode, caps, local, read, apply, func(context.Context, string) error {
				t.Fatal("unified runtime fell back to legacy observer")
				return nil
			})
			if !unified || reads != 1 || (applies == 1) != tc.wantApply || (locals == 1) != tc.wantLocal || applies > 1 || locals > 1 {
				t.Fatal("unexpected preparation flow", unified, reads, applies, locals, err)
			}
			if (tc.failure == "" && err != nil) || (tc.failure != "" && (err == nil || !strings.Contains(err.Error(), tc.failure))) {
				t.Fatal("unexpected outcome", err, tc.failure)
			}
		})
	}
}

func TestSTLPackageOnlyPreparationRetainsLegacyContract(t *testing.T) {
	ctx := context.Background()
	for _, mode := range []string{protocol.STLModeIPsecESP, protocol.STLModeWSS, "gre"} {
		t.Run(mode, func(t *testing.T) {
			backend, encap := (protocol.Link{Backend: mode}).STLNativeMode()
			caps := STLProviderCapabilities{Modes: []STLProviderMode{{Backend: backend, Encapsulation: encap, PrerequisitePlanCommand: "known"}}}
			p := stlPrerequisitePlan{Schema: 1, Backend: backend, Encapsulation: encap, KernelScope: "running", Packages: "needs_prepare", Artifacts: "verified", Runtime: "requires_backend_admission", Confirmation: strings.Repeat("a", 64)}
			var applied, observed int
			handled, err := prepareSTLProviderMode(ctx, mode, caps, func(context.Context, STLCompanionInput) error {
				t.Fatal("legacy provider entered unified local path")
				return nil
			},
				func(_ context.Context, args ...string) ([]byte, error) {
					if !reflect.DeepEqual(args, []string{"link", "prerequisites", "--backend", backend, "--encapsulation", encap}) {
						t.Fatal(args)
					}
					return json.Marshal(p)
				},
				func(_ context.Context, args ...string) ([]byte, error) {
					if !reflect.DeepEqual(args, []string{"link", "prepare-prerequisites", "--backend", backend, "--encapsulation", encap, "--confirm", p.Confirmation}) {
						t.Fatal(args)
					}
					applied++
					p.Packages = "verified"
					return json.Marshal(p)
				},
				func(_ context.Context, got string) error {
					observed++
					if got != mode {
						t.Fatal(got)
					}
					return nil
				})
			if handled || err != nil || applied != 1 || observed != 1 {
				t.Fatal(handled, err, applied, observed)
			}
		})
	}
}

// Use exact public release bytes in an unprivileged read-only fixture.
// The actual native schema/command projection and blocked admission are
// verified independently from the deterministic successful apply fixtures.
// No host package, private service, companion, or Link mutation occurs.
func TestReleasedSTLUnifiedPreparation(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_STL_RUNTIME_RELEASE")
	if dir == "" || os.Geteuid() == 0 {
		t.Skip("select exact public release fixture in unprivileged environment")
	}
	const digest = "248b32c021398e2a50db8343864b5c7ce9d8e824960180c85049248fa6cbc5a5"
	binary := filepath.Join(dir, "stl_v0.1.45_linux_amd64")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	f, err := os.Open(binary)
	if err != nil {
		t.Fatal(err)
	}
	err = verifyArtifactDigest(ctx, f, digest)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, binary, append(args, "--json")...).Output()
	}
	raw, err := read(ctx, "link", "capabilities")
	if err != nil {
		t.Fatal(err)
	}
	caps, err := decodeSTLProviderCapabilities(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, source, asset, hash, reason string }{
		{mode: protocol.STLModeIPsecESP, reason: "ipsec_provisioning_host_unverified"},
		{mode: protocol.STLModeIPsecNATT, reason: "ipsec_provisioning_host_unverified"},
		{mode: protocol.STLModeWSS, source: "online", asset: "wstunnel_11.0.0_linux_amd64.tar.gz", hash: "9708a99717b5a951453c2ff7c14c25d3418d02ca7fcb96fdb382a8f2083bab5e", reason: "companion_owner_inspection_unverified"},
		{mode: protocol.STLModeQUIC, source: "local", asset: "hysteria-linux-amd64", hash: "907ba8c9693edb104b20582681fb7dc15639d5b64a9cbb616a7b539190a86691", reason: "companion_owner_inspection_unverified"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			backend, encap := (protocol.Link{Backend: tc.mode}).STLNativeMode()
			m, ok := caps.mode(backend, encap)
			if !ok || m.RuntimePreparationPlanCommand == "" {
				t.Fatal("actual runtime advertisement missing")
			}
			var local func(context.Context, STLCompanionInput) error
			if tc.source == "local" {
				local = func(context.Context, STLCompanionInput) error {
					t.Fatal("unverified local observation acquired an asset")
					return nil
				}
			}
			reads := 0
			handled, err := prepareSTLProviderMode(ctx, tc.mode, caps, local,
				func(ctx context.Context, args ...string) ([]byte, error) {
					reads++
					raw, err := read(ctx, args...)
					if err != nil {
						return raw, err
					}
					plan, err := decodeSTLPrerequisites(raw, backend, encap)
					if err != nil {
						t.Fatal(err)
					}
					p := plan.RuntimePreparation
					if p == nil || p.Kind != runtimePreparationKind(tc.mode) || p.Status != "unverified" || p.Source != tc.source || p.Asset != tc.asset || p.AssetSHA256 != tc.hash || p.Reason != tc.reason {
						t.Fatal("actual released native plan differs from selected observation")
					}
					return raw, nil
				}, func(context.Context, ...string) ([]byte, error) {
					t.Fatal("read-only fixture entered native apply")
					return nil, nil
				},
				func(context.Context, string) error {
					t.Fatal("actual runtime contract fell back to legacy")
					return nil
				})
			if !handled || reads != 1 || err == nil || !strings.Contains(err.Error(), tc.reason) {
				t.Fatal(handled, reads, err)
			}
			t.Log("EXACT_RELEASED_STL_RUNTIME_OBSERVATION_PASS", tc.mode, tc.source, tc.reason)
		})
	}
}
