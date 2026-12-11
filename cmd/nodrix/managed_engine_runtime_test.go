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
		for _, component := range []string{"stl", "backhaul", "frps", "frpc"} {
			s, err := initialManagedEngineSource(component, "linux", arch)
			if err != nil || s.Release.Component != component || s.Release.Arch != arch || s.Release.Identity.Bytes <= 0 || !protocol.ValidDigest(s.Release.Identity.SHA256) || len(s.Sources) != 1 || !strings.HasPrefix(s.Sources[0].Locator, "https://github.com/") {
				t.Fatal(component, arch, s, err)
			}
		}
	}
	if _, err := initialManagedEngineSource("stl", "linux", "other"); err == nil {
		t.Fatal("invented default artifact")
	}
}
