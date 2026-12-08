package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func engineTuple(name string) engine.NativeArtifactSelection {
	return engine.NativeArtifactSelection{
		Binary: "/opt/engines/" + name, Digest: protocol.Digest([]byte(name)),
		Template: "/etc/systemd/system/" + name + "@.service", TemplateDigest: protocol.Digest([]byte(name + "-template")),
	}
}

func engineProfile(t *testing.T, s engine.NativeArtifactSelection) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"binary": s.Binary, "digest": s.Digest, "template": s.Template, "template_digest": s.TemplateDigest,
		"root": "/var/lib/engine", "credentials": "/var/lib/credentials", "engine_uid": 998, "engine_gid": 998,
		"systemctl": "/usr/bin/systemctl", "ss": "/usr/bin/ss", "observe_interval": "250ms",
		"instances": map[string]engine.NativeArtifactSelection{"existing": engineTuple("retained")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRenderEngineConfigurationPreservesExistingSelections(t *testing.T) {
	oldB, oldS, oldC := engineTuple("backhaul-old"), engineTuple("frps-old"), engineTuple("frpc-old")
	newB, newS, newC := engineTuple("backhaul-new"), engineTuple("frps-new"), engineTuple("frpc-new")
	provider := engine.NativeArtifactSelection{Binary: "/usr/local/bin/stl", Digest: protocol.Digest([]byte("new-provider"))}
	raw := []byte(fmt.Sprintf(`{"node":"fixture","epoch":"epoch","socket":"/run/agent.sock","journal":"/var/lib/agent.db","effect_timeout":"5s","request_bytes":123456,"stl":{"Binary":"/old/stl","IP":"/usr/sbin/ip","Digest":%q},"Backhaul":%s,"FRP":{"Server":%s,"Client":%s},"telemetry": { "arbitrary" : [1, 2] }}`, protocol.Digest([]byte("old-provider")), engineProfile(t, oldB), engineProfile(t, oldS), engineProfile(t, oldC)))
	selections := []localEngineSelection{
		{Component: "backhaul", Selection: newB},
		{Component: "frps", Selection: newS},
		{Component: "frpc", Selection: newC},
		{Component: "stl", Selection: provider},
	}
	out, mode, results, err := renderEngineConfiguration(raw, selections)
	if err != nil || mode != "local-only" || len(results) != 4 {
		t.Fatal(mode, results, err)
	}
	var c agentConfig
	if err := decodeConfig(bytes.NewReader(out), &c); err != nil {
		t.Fatal(err)
	}
	for i, pair := range []struct {
		p         *nativeServiceConfig
		old, next engine.NativeArtifactSelection
	}{{c.Backhaul, oldB, newB}, {c.FRP.Server, oldS, newS}, {c.FRP.Client, oldC, newC}} {
		if pair.p.Binary != pair.old.Binary || pair.p.Digest != pair.old.Digest || pair.p.Template != pair.old.Template || pair.p.TemplateDigest != pair.old.TemplateDigest ||
			len(pair.p.MigrationTargets) != 1 || pair.p.MigrationTargets[0] != pair.next || pair.p.Instances["existing"] != engineTuple("retained") ||
			pair.p.Root != "/var/lib/engine" || pair.p.Credentials != "/var/lib/credentials" || pair.p.EngineUID != 998 {
			t.Fatal("changed default, existing instance or local runtime", i)
		}
		if results[i].Disposition != "migration_target_added" || results[i].SelectionID != pair.next.ID() {
			t.Fatal("wrong receipt", results[i])
		}
	}
	if c.STL.Binary != provider.Binary || c.STL.Digest != provider.Digest || c.STL.IP != "/usr/sbin/ip" || c.Journal != "/var/lib/agent.db" || !bytes.Contains(c.Telemetry, []byte("arbitrary")) {
		t.Fatal("changed unrelated local configuration")
	}
	again, _, receipts, err := renderEngineConfiguration(out, selections)
	if err != nil || !bytes.Equal(again, out) || receipts[0].Disposition != "already_configured" || receipts[1].Disposition != "already_configured" || receipts[2].Disposition != "already_configured" {
		t.Fatal("non-idempotent selection", receipts, err)
	}
}

func TestRenderEngineConfigurationInitialRoles(t *testing.T) {
	raw := []byte(`{"node":"fixture","epoch":"epoch","socket":"/run/agent.sock","journal":"/var/lib/agent.db","effect_timeout":"5s","request_bytes":123456,"controller_url":"https://controller.example","backhaul":null,"frp":null}`)
	b, s, c := engineTuple("b"), engineTuple("s"), engineTuple("c")
	initial := json.RawMessage(`{"root":"/var/lib/native","credentials":"/var/lib/credentials","systemctl":"/usr/bin/systemctl","ss":"/usr/bin/ss","engine_uid":998,"engine_gid":998,"observe_interval":"1s"}`)
	stl := engine.NativeArtifactSelection{Binary: "/usr/local/bin/stl", Digest: protocol.Digest([]byte("provider"))}
	input := []localEngineSelection{{Component: "backhaul", Selection: b, InitialProfile: initial}, {Component: "frpc", Selection: c, InitialProfile: initial}, {Component: "frps", Selection: s, InitialProfile: initial}, {Component: "stl", Selection: stl, InitialProfile: json.RawMessage(`{"IP":"/usr/sbin/ip"}`)}}
	out, mode, receipts, err := renderEngineConfiguration(raw, input)
	if err != nil || mode != "enrolled" || len(receipts) != 4 {
		t.Fatal(mode, receipts, err)
	}
	var decoded agentConfig
	if err := decodeConfig(bytes.NewReader(out), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Backhaul.Binary != b.Binary || decoded.FRP.Server.Binary != s.Binary || decoded.FRP.Client.Binary != c.Binary || decoded.STL.IP != "/usr/sbin/ip" || decoded.STL.Binary != stl.Binary {
		t.Fatal("initial role not selected")
	}
	for _, p := range []*nativeServiceConfig{decoded.Backhaul, decoded.FRP.Server, decoded.FRP.Client} {
		if p.Root != "/var/lib/native" || p.ObserveInterval <= 0 || len(p.MigrationTargets) != 0 || p.EngineUID != 998 {
			t.Fatal("wrong initial profile")
		}
	}
	// A new FRP role can be added while the other role remains exact.
	solo, _, _, err := renderEngineConfiguration(raw, input[1:2])
	if err != nil {
		t.Fatal(err)
	}
	var only agentConfig
	if err := decodeConfig(bytes.NewReader(solo), &only); err != nil || only.FRP.Server != nil || only.FRP.Client == nil || only.Backhaul != nil {
		t.Fatal("unselected role was configured", err)
	}
}

func TestRenderEngineConfigurationConflicts(t *testing.T) {
	base := engineTuple("old")
	target := engineTuple("next")
	raw := []byte(fmt.Sprintf(`{"node":"fixture","epoch":"epoch","backhaul":%s}`, engineProfile(t, base)))
	for name, selections := range map[string][]localEngineSelection{
		"empty":            nil,
		"unknown":          {{Component: "future", Selection: target}},
		"bad_digest":       {{Component: "backhaul", Selection: engine.NativeArtifactSelection{Binary: "/abs", Digest: "wrong", Template: "/unit"}}},
		"replace_existing": {{Component: "backhaul", Selection: target, InitialProfile: engineProfile(t, target)}},
		"initial_missing":  {{Component: "frps", Selection: target}},
		"initial_conflict": {{Component: "frps", Selection: target, InitialProfile: engineProfile(t, base)}},
		"stl_template":     {{Component: "stl", Selection: target}},
		"duplicate_stl":    {{Component: "stl", Selection: engine.NativeArtifactSelection{Binary: target.Binary, Digest: target.Digest}, InitialProfile: json.RawMessage(`{"IP":"/ip"}`)}, {Component: "stl", Selection: engine.NativeArtifactSelection{Binary: base.Binary, Digest: base.Digest}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, _, err := renderEngineConfiguration(raw, selections); err == nil {
				t.Fatal("accepted incompatible selection")
			}
		})
	}
	// An unrelated duplicate case alias must not be reordered into a new
	// effective value by the configuration projection.
	ambiguous := []byte(fmt.Sprintf(`{"node":"first","Node":"last","epoch":"epoch","backhaul":%s}`, engineProfile(t, base)))
	if _, _, _, err := renderEngineConfiguration(ambiguous, []localEngineSelection{{Component: "backhaul", Selection: target}}); err == nil {
		t.Fatal("ambiguous unrelated source silently changed")
	}
}

func TestPrepareLocalEngineConfigurationPreflightNoEffects(t *testing.T) {
	f := newInstallFixture(t)
	plan := localEngineConfigurationPlan{Source: f.config, ExpectedConfiguration: installIdentity(f.rawConfig), Directory: filepath.Join(f.dir, "prepared"), Selections: []localEngineSelection{{Component: "stl", Selection: engine.NativeArtifactSelection{Binary: filepath.Join(f.dir, "absent"), Digest: protocol.Digest([]byte("absent"))}, InitialProfile: json.RawMessage(`{"IP":"/usr/sbin/ip"}`)}}}
	ctx := context.Background()
	if _, err := prepareLocalEngineConfiguration(ctx, plan); err == nil {
		t.Fatal("prepared config with unavailable artifact")
	}
	f.absent(plan.Directory)
	plan.ExpectedConfiguration = installIdentity([]byte("other"))
	if _, err := prepareLocalEngineConfiguration(ctx, plan); err == nil {
		t.Fatal("accepted stale source")
	}
	f.absent(plan.Directory)
	plan.ExpectedConfiguration = installIdentity(f.rawConfig)
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := prepareLocalEngineConfiguration(cancelCtx, plan); err == nil {
		t.Fatal("canceled preparation accepted")
	}
	f.absent(plan.Directory)
	raw, err := os.ReadFile(f.config)
	if err != nil || !bytes.Equal(raw, f.rawConfig) {
		t.Fatal("source changed", err)
	}
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(f.dir, "engine-plan.json")
	f.write(path, data, 0600)
	var out bytes.Buffer
	if err := runLocalLifecycle(ctx, []string{"-plan", path, "-action", "native-engine-prepare"}, &out); err == nil || !strings.Contains(out.String(), "source_identity") || strings.Contains(out.String(), "configuration_path") {
		t.Fatal("CLI did not report observed source and unpublished failure", err, out.String())
	}
}
