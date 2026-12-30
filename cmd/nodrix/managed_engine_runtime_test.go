package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func managedRuntimeFixture(t *testing.T, extra string) (string, agentConfig, []byte) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	raw := []byte(fmt.Sprintf(`{"node":"fixture","epoch":"epoch","journal":%q,"socket":%q,"effect_timeout":"10s","request_bytes":65536,"managed_engine_provisioning":true%s}`, filepath.Join(dir, "agent.db"), filepath.Join(dir, "agent.sock"), extra))
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var c agentConfig
	if err := config(path, &c); err != nil {
		t.Fatal(err)
	}
	return path, c, raw
}
func TestManagedEngineProfilesPersistAndPreserveEnrollment(t *testing.T) {
	ctx := context.Background()
	path, c, raw := managedRuntimeFixture(t, "")
	m, r, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil || len(r) != 0 {
		t.Fatal(r, err)
	}
	if _, err = os.Stat(m.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("startup performed preparation")
	}
	var prepared, modes []string
	m.prepare = func(_ context.Context, q agent.EngineRequirement, _ agentConfig) (managedEngineProfile, error) {
		prepared = append(prepared, q.Component)
		if q.Component == "route" || q.Component == "address" {
			return managedEngineProfile{Component: "network", IP: "/usr/sbin/ip"}, nil
		}
		s := engineTuple(q.Component)
		profile := engineProfile(t, s)
		if q.Component == "stl" {
			s = engine.NativeArtifactSelection{Binary: "/usr/local/bin/stl", Digest: protocol.Digest([]byte("stl"))}
			profile = json.RawMessage(`{"IP":"/usr/sbin/ip"}`)
		}
		return managedEngineProfile{Component: q.Component, Selection: &localEngineSelection{Component: q.Component, Selection: s, InitialProfile: profile}}, nil
	}
	m.prepareMode = func(_ context.Context, s engine.STL, mode string) error {
		modes = append(modes, mode)
		if s.Binary != "/usr/local/bin/stl" {
			t.Fatal(s)
		}
		return nil
	}
	for _, q := range []agent.EngineRequirement{{Component: "stl", Mode: "gre"}, {Component: "stl", Mode: "ipip"}, {Component: "frpc"}, {Component: "frps"}, {Component: "backhaul"}, {Component: "route"}, {Component: "address"}} {
		r, err = m.provision(ctx, q)
		if err != nil {
			t.Fatal(q, err)
		}
	}
	if !reflect.DeepEqual(prepared, []string{"stl", "frpc", "frps", "backhaul", "route"}) || !reflect.DeepEqual(modes, []string{"gre", "ipip"}) {
		t.Fatal(prepared, modes)
	}
	if !reflect.DeepEqual(r.Configured(), []string{"address", "backhaul", "frp", "route", "stl"}) {
		t.Fatal(r.Configured())
	}
	f := r["frp"].(engine.FRP)
	if f.Server.Binary != engineTuple("frps").Binary || f.Client.Binary != engineTuple("frpc").Binary {
		t.Fatal("independent FRP roles not composed")
	}
	_, again, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil || !reflect.DeepEqual(r.Configured(), again.Configured()) {
		t.Fatal(again, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, current) {
		t.Fatal("enrollment configuration was rewritten", err)
	}
	p, found, err := m.read("frpc")
	if err != nil || !found || p.Node != c.Node || p.Epoch != c.Epoch {
		t.Fatal(p, found, err)
	}
	if err = m.retain(ctx, p); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing profile was replaced", err)
	}
}
func TestManagedEngineExplicitSelectionAndFailure(t *testing.T) {
	ctx := context.Background()
	path, c, _ := managedRuntimeFixture(t, fmt.Sprintf(`,"stl":{"Binary":"/opt/selected/stl","IP":"/usr/sbin/ip","Digest":%q}`, protocol.Digest([]byte("existing"))))
	m, r, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	if r["stl"].(engine.STL).Binary != "/opt/selected/stl" {
		t.Fatal("explicit provider lost")
	}
	calls := 0
	m.prepare = func(context.Context, agent.EngineRequirement, agentConfig) (managedEngineProfile, error) {
		calls++
		return managedEngineProfile{}, errors.New("native preparation failed")
	}
	m.prepareMode = func(context.Context, engine.STL, string) error { t.Fatal("explicit provider mutated"); return nil }
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "stl", Mode: "gre"}); err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "backhaul"}); err == nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if _, err = os.Stat(m.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed preparation retained a profile")
	}
	m.prepare = func(context.Context, agent.EngineRequirement, agentConfig) (managedEngineProfile, error) {
		return managedEngineProfile{Component: "network", IP: "/usr/sbin/ip"}, nil
	}
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "backhaul"}); err == nil {
		t.Fatal("different role accepted")
	}
}
func TestManagedEngineSourceSelection(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		for _, component := range []string{"stl", "backhaul", "frps", "frpc", "stl-wss", "stl-quic"} {
			s, err := initialManagedEngineSource(component, "linux", arch)
			if err != nil || s.Release.Component != component || s.Release.Arch != arch || s.Release.Identity.Bytes <= 0 || !protocol.ValidDigest(s.Release.Identity.SHA256) || len(s.Sources) != 1 || !strings.HasPrefix(s.Sources[0].Locator, "https://github.com/") {
				t.Fatal(component, arch, s, err)
			}
		}
	}
	for _, tc := range []struct {
		arch, digest string
		size         int64
	}{
		{"amd64", "edc165780cee44f95e254e2a7bbb2223ba2c83e5c231ac37f369b5414cb94fd0", 7406229},
		{"arm64", "47f96093461a680ea7b5ba37cb22dae107f82bb2032e8de7308eed896a2c6f09", 6681826},
	} {
		src, ok := previousManagedSTLSource("linux", tc.arch, tc.digest)
		current, err := initialManagedEngineSource("stl", "linux", tc.arch)
		if !ok || src.Release.Version != "v0.1.43" || src.Release.Identity.Bytes != tc.size || current.Release.Version != "v0.1.47" || err != nil {
			t.Fatal("fresh or retained Core source changed", tc.arch, src, current, err)
		}
		if _, ok := previousManagedSTLSource("linux", tc.arch, protocol.Digest([]byte("other"))); ok {
			t.Fatal("unrelated Core selected a legacy source")
		}
	}
	for arch, digest := range map[string]string{"amd64": "248b32c021398e2a50db8343864b5c7ce9d8e824960180c85049248fa6cbc5a5", "arm64": "b4fc45f830ec3598bcc2453818e5bd8f13ca4156ad057d7ca02de0da6f0830a1"} {
		if retained, ok := previousManagedSTLSource("linux", arch, digest); !ok || retained.Release.Version != "v0.1.45" {
			t.Fatal("retained installer", arch)
		}
	}
	if _, err := initialManagedEngineSource("stl", "linux", "other"); err == nil {
		t.Fatal("invented default artifact")
	}
}

// A local snapshot must restore the actual managed role configuration,
// not merely reproduce its Journal without the adapter selections.
func TestManagedEngineLocalBackupRestore(t *testing.T) {
	for _, handoff := range []bool{false, true} {
		t.Run(fmt.Sprintf("handoff=%t", handoff), func(t *testing.T) {
			ctx := context.Background()
			path, c, raw := managedRuntimeFixture(t, "")
			m, _, err := newManagedEngineRuntime(ctx, path, c)
			if err != nil {
				t.Fatal(err)
			}
			j, err := agent.Open(ctx, c.Journal, c.Node, c.Epoch, nil)
			if err != nil {
				t.Fatal(err)
			}
			selection := engineTuple("frpc")
			p := managedEngineProfile{Component: "frpc", Selection: &localEngineSelection{Component: "frpc", Selection: selection, InitialProfile: engineProfile(t, selection)}}
			if err = m.retain(ctx, p); err != nil {
				j.Close()
				t.Fatal(err)
			}
			j.Close()
			if handoff {
				dir := c.Journal + ".handoffs"
				if err = os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, "local-fixture"), []byte("private local fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root := filepath.Dir(path)
			archive := filepath.Join(root, "snapshot")
			manifest, err := agent.BackupOfflineState(ctx, c.Journal, c.Node, c.Epoch, archive)
			if err != nil || manifest.Version != 3 || len(manifest.LocalEngineDirectories) == 0 || (len(manifest.LocalHandoffDirectories) > 0) != handoff {
				t.Fatal(manifest, err)
			}
			if err = recovery.CheckAgentStateSnapshotLayout(ctx, archive, manifest); err != nil {
				t.Fatal(err)
			}
			if _, err = agent.StageWriterHandover(ctx, archive, filepath.Join(root, "writer"), manifest); err == nil {
				t.Fatal("local engine sidecars admitted as transferable writer state")
			}
			if _, err = os.Stat(filepath.Join(root, "writer")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("private snapshot was published as a writer handover", err)
			}
			restored := filepath.Join(root, "restored")
			if err = agent.StageOfflineState(ctx, archive, restored, manifest); err != nil {
				t.Fatal(err)
			}
			nextPath := filepath.Join(restored, "agent.json")
			// The operator selects the restored local journal explicitly.
			nextRaw := bytes.Replace(raw, []byte(c.Journal), []byte(filepath.Join(restored, recovery.AgentJournalMember)), 1)
			if err = os.WriteFile(nextPath, nextRaw, 0600); err != nil {
				t.Fatal(err)
			}
			var next agentConfig
			if err = config(nextPath, &next); err != nil {
				t.Fatal(err)
			}
			_, r, err := newManagedEngineRuntime(ctx, nextPath, next)
			if err != nil {
				t.Fatal(err)
			}
			frp, ok := r["frp"].(engine.FRP)
			if !ok || frp.Client == nil || frp.Client.Binary != selection.Binary || frp.Client.Digest != selection.Digest || frp.Server != nil {
				t.Fatal("restored profile was not loaded exactly")
			}
			// Copying a changed profile under the accepted manifest must
			// fail without publishing an incomplete restore.
			member := filepath.Join(archive, recovery.AgentEngineProfileMember, "frpc", "profile.json")
			if err = os.WriteFile(member, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(root, "tampered")
			if err = agent.StageOfflineState(ctx, archive, bad, manifest); err == nil {
				t.Fatal("modified engine profile admitted")
			}
			if _, err = os.Stat(bad); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed stage published destination", err)
			}
		})
	}
}

func TestManagedEngineReuseOnlySkipsNativeModePreparation(t *testing.T) {
	ctx := context.Background()
	path, c, _ := managedRuntimeFixture(t, "")
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	m.prepare = func(_ context.Context, req agent.EngineRequirement, _ agentConfig) (managedEngineProfile, error) {
		calls++
		if !req.ReuseOnly || req.Component != "stl" {
			t.Fatal(req)
		}
		return managedEngineProfile{Component: "stl", Selection: &localEngineSelection{Component: "stl", Selection: engine.NativeArtifactSelection{Binary: "/usr/local/bin/stl", Digest: protocol.Digest([]byte("existing"))}, InitialProfile: json.RawMessage(`{"IP":"/usr/sbin/ip"}`)}}, nil
	}
	modes := 0
	m.prepareMode = func(context.Context, engine.STL, string) error { modes++; return nil }
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "stl", Mode: "gre", ReuseOnly: true}); err != nil || calls != 1 || modes != 0 {
		t.Fatal(err, calls, modes)
	}
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "stl", Mode: "gre"}); err != nil || calls != 1 || modes != 1 {
		t.Fatal(err, calls, modes)
	}
}

func TestManagedEngineModeFailureReturnsRetainedConfiguration(t *testing.T) {
	ctx := context.Background()
	path, c, _ := managedRuntimeFixture(t, "")
	m, _, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	m.prepare = func(context.Context, agent.EngineRequirement, agentConfig) (managedEngineProfile, error) {
		calls++
		return managedEngineProfile{Component: "stl", Selection: &localEngineSelection{Component: "stl", Selection: engine.NativeArtifactSelection{Binary: "/usr/local/bin/stl", Digest: protocol.Digest([]byte("retained"))}, InitialProfile: json.RawMessage(`{"IP":"/usr/sbin/ip"}`)}}, nil
	}
	blocked := errors.New("fixture mode unready")
	m.prepareMode = func(context.Context, engine.STL, string) error { return blocked }
	r, err := m.provision(ctx, agent.EngineRequirement{Component: "stl", Mode: protocol.STLModeIPsecESP})
	if !errors.Is(err, blocked) || r["stl"] == nil || calls != 1 {
		t.Fatal(err, r, calls)
	}
	_, restored, err := newManagedEngineRuntime(ctx, path, c)
	if err != nil || restored["stl"] == nil {
		t.Fatal("retained selection lost", err)
	}
	m.prepareMode = func(context.Context, engine.STL, string) error { return nil }
	if _, err = m.provision(ctx, agent.EngineRequirement{Component: "stl", Mode: protocol.STLModeIPsecESP}); err != nil || calls != 1 {
		t.Fatal("mode retry reinstalled core", err, calls)
	}
}
