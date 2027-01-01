package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLocalManagementPathsPreservePreparedIdentity(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	p := f.prep("prepared")
	req, err := prepareNodeIdentity(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.Directory, nodeIdentityConfig)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(p.Directory, nodeIdentityKey))
	if err != nil {
		t.Fatal(err)
	}
	run := func(action string, args ...string) (localManagementPathsResult, error) {
		t.Helper()
		var out bytes.Buffer
		err := runRecoveryCommand(ctx, append([]string{"node", "management-paths", action, "-config", path}, args...), nil, &out, &out)
		var got localManagementPathsResult
		if err == nil {
			err = json.Unmarshal(out.Bytes(), &got)
		}
		return got, err
	}
	old, err := run("show")
	if err != nil || old.Source != "configuration" || old.Primary != "" || len(old.Alternates) != 1 {
		t.Fatal("inherited routes differ", old, err)
	}
	selected, err := run("set", "-primary", "relay.example.invalid:8443", "-alternate", "[::1]:9443", "-alternate", "127.0.0.1:8443")
	if err != nil || selected.State != "saved_for_next_start" || selected.Source != "local_override" ||
		selected.Primary != "relay.example.invalid:8443" || !reflect.DeepEqual(selected.Alternates, []string{"[::1]:9443", "127.0.0.1:8443"}) ||
		!selected.ManagementPathSelection.SameAuthority(old.ManagementPathSelection) {
		t.Fatal("selected routes differ", selected, err)
	}
	got, err := run("show")
	if err != nil || !reflect.DeepEqual(got.ManagementPathSelection, selected.ManagementPathSelection) || got.State != "selected_for_startup" {
		t.Fatal("readback differs", got, err)
	}
	for _, args := range [][]string{{"-primary", "no-port"}, {"-primary", "good:443", "-alternate", "host:0"}, {"-alternate", "host:443"}} {
		if _, err = run("set", args...); err == nil {
			t.Fatal("invalid/incomplete selection accepted", args)
		}
	}
	again, err := run("show")
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatal("failed selection changed retained routes", err)
	}
	// Explicitly restore a direct-only selection, not a mandatory
	// fallback to the old alternates or a successful reachability probe.
	direct, err := run("set", "-primary", "")
	if err != nil || direct.Primary != "" || len(direct.Alternates) != 0 {
		t.Fatal("direct-only selection differs", direct, err)
	}
	// Preparing the writer handover against an override for another
	// authority must stop before binding, without discarding the override.
	artifact := filepath.Join(t.TempDir(), "handover")
	nextPath := filepath.Join(t.TempDir(), "replacement.json")
	var next map[string]any
	if err := json.Unmarshal(before, &next); err != nil {
		t.Fatal(err)
	}
	next["controller_url"] = "https://destination.example.invalid"
	f.writeJSON(nextPath, next)
	err = prepareOperatorNode(ctx, path, nextPath, "", artifact, "", "", "", true, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "management-paths") {
		t.Fatal("missing pre-binding route diagnosis", err)
	}
	f.absent(artifact)
	if _, statErr := os.Stat(managementPathsFilename(path)); statErr != nil {
		t.Fatal(statErr)
	}
	// A retained route from another canonical authority cannot silently
	// become a route for this Agent. An authorized local operator can
	// correct a bad/stale file without recreating identity or config.
	stale := direct.ManagementPathSelection
	stale.ControllerURL = "https://different.example.invalid"
	f.writeJSON(managementPathsFilename(path), stale)
	if _, err = run("show"); err == nil {
		t.Fatal("foreign authority accepted")
	}
	recovered, err := run("inherit")
	if err != nil || !reflect.DeepEqual(recovered.ManagementPathSelection, old.ManagementPathSelection) {
		t.Fatal("inherit could not repair selection", err)
	}
	f.absent(managementPathsFilename(path))
	for _, item := range []struct {
		name string
		want []byte
	}{{nodeIdentityConfig, before}, {nodeIdentityKey, key}} {
		raw, err := os.ReadFile(filepath.Join(p.Directory, item.name))
		if err != nil || !bytes.Equal(raw, item.want) {
			t.Fatal("route selection changed retained identity member", item.name, err)
		}
	}
	node, err := readLocalNodeIdentity(p.Directory)
	if err != nil || node.result != req {
		t.Fatal("original request no longer recoverable", err)
	}
	var exported bytes.Buffer
	if err = runEnrollmentCommand(ctx, []string{"request", "-directory", p.Directory}, &exported, &exported); err != nil {
		t.Fatal(err)
	}
	var request localNodeIdentityResult
	if err = json.Unmarshal(exported.Bytes(), &request); err != nil || request != req || strings.Contains(exported.String(), "PRIVATE KEY") {
		t.Fatal("public request export changed", err)
	}
}

func TestLocalManagementPathsTUI(t *testing.T) {
	ctx := context.Background()
	f := newIdentityFixture(t)
	p := f.prep("prepared")
	if _, err := prepareNodeIdentity(ctx, p); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(p.Directory, nodeIdentityConfig)
	var cfg agentConfig
	if err := config(path, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, confirm := range []string{"no", "yes"} {
			var out bytes.Buffer
			input := strings.Join([]string{"3", path, "edit", "relay.example.invalid:8443", "[::1]:9443, host:443", confirm, ""}, "\n")
			c := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: lang, role: "agent"}
			err := c.preparedAgentRecovery()
			if confirm == "no" {
				if err != errConsoleBack {
					t.Fatal("cancel outcome differs", err)
				}
				f.absent(managementPathsFilename(path))
			} else {
				if err != nil {
					t.Fatal(err, out.String())
				}
				got, err := readLocalManagementPaths(path, cfg)
				if err != nil || got.Primary != "relay.example.invalid:8443" || !reflect.DeepEqual(got.Alternates, []string{"[::1]:9443", "host:443"}) {
					t.Fatal("TUI route choice differs", got, err)
				}
				if _, err = saveLocalManagementPaths(ctx, path, cfg, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
