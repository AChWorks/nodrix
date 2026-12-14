package deployment

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOperatorCommandFollowsOwnedRoleLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	units, bin := filepath.Join(dir, "units"), filepath.Join(dir, "bin")
	for _, p := range []string{units, bin} {
		if err = os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	command := filepath.Join(bin, "nodrix")
	reconcile := func(role Role, state, want string) {
		t.Helper()
		got, e := store.reconcileOperatorCommand(ctx, command, units)
		if e != nil || got.Role != role || got.State != state {
			t.Fatal(got, e)
		}
		if state == "absent" {
			if _, e = os.Lstat(command); !os.IsNotExist(e) {
				t.Fatal("command not removed", e)
			}
			if _, e = os.Lstat(filepath.Join(store.directory, commandAlias)); !os.IsNotExist(e) {
				t.Fatal("alias not removed", e)
			}
			return
		}
		raw, e := exec.Command(command).Output()
		if e != nil || strings.TrimSpace(string(raw)) != want {
			t.Fatal(string(raw), e)
		}
	}
	addVersion := func(text string) string {
		t.Helper()
		payload := []byte("#!/bin/sh\nprintf '%s\\n' " + text + "\n")
		source := filepath.Join(dir, text)
		file(t, source, payload)
		id := versionBytes(payload)
		if _, e := store.Install(ctx, id, source); e != nil {
			t.Fatal(e)
		}
		return id.SHA256
	}
	selectVersion := func(role Role, expected, digest string) {
		t.Helper()
		st, e := os.Stat(store.versionPath(digest))
		if e != nil {
			t.Fatal(e)
		}
		id := versionBytes(mustRead(t, store.versionPath(digest)))
		if id.Bytes != st.Size() {
			t.Fatal("wrong test identity")
		}
		if _, e = store.Select(ctx, role, expected, id); e != nil {
			t.Fatal(e)
		}
	}
	addUnit := func(role Role) UnitFragment {
		t.Helper()
		data := []byte("[Service]\nExecStart=" + filepath.Join(store.directory, string(role), "nodrix") + "\n")
		u := UnitFragment{Role: role, Path: filepath.Join(units, "nodrix-"+string(role)+".service"), Identity: versionBytes(data)}
		if _, e := store.publishUnit(ctx, u, data, false); e != nil {
			t.Fatal(e)
		}
		return u
	}
	removeUnit := func(u UnitFragment) {
		t.Helper()
		if e := store.releaseUnit(ctx, u, true, func() error { return nil }, func() error { return nil }); e != nil {
			t.Fatal(e)
		}
	}
	v1, v2 := addVersion("v1"), addVersion("v2")
	reconcile("", "absent", "")
	agent := addUnit(AgentRole)
	// A prepared unit is not a usable command until its version is selected.
	reconcile("", "absent", "")
	selectVersion(AgentRole, "", v1)
	reconcile(AgentRole, "available", "v1")
	reconcile(AgentRole, "available", "v1")
	controller := addUnit(ControllerRole)
	selectVersion(ControllerRole, "", v2)
	reconcile(ControllerRole, "available", "v2")
	// Native version selection changes the command without copying a binary.
	selectVersion(ControllerRole, v2, v1)
	raw, e := exec.Command(command).Output()
	if e != nil || strings.TrimSpace(string(raw)) != "v1" {
		t.Fatal(string(raw), e)
	}
	selectVersion(ControllerRole, v1, v2)
	reconcile(ControllerRole, "available", "v2")
	removeUnit(controller)
	reconcile(AgentRole, "available", "v1")
	// Retained controller selector and bytes alone must not win.
	if _, e := os.Stat(store.versionPath(v2)); e != nil {
		t.Fatal(e)
	}
	removeUnit(agent)
	reconcile("", "absent", "")
	// Reinstall plus detach leave independent data/files intact.
	agent = addUnit(AgentRole)
	reconcile(AgentRole, "available", "v1")
	if e := store.releaseUnit(ctx, agent, false, nil, nil); e != nil {
		t.Fatal(e)
	}
	reconcile("", "absent", "")
	if _, e := os.Stat(agent.Path); e != nil {
		t.Fatal("detached file removed", e)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	return b
}

func TestOperatorCommandPreservesForeignPathsAndIncompleteOwnership(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, e := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if e != nil {
		t.Fatal(e)
	}
	units, bin := filepath.Join(dir, "units"), filepath.Join(dir, "bin")
	for _, p := range []string{units, bin} {
		if e = os.Mkdir(p, 0755); e != nil {
			t.Fatal(e)
		}
	}
	command := filepath.Join(bin, "nodrix")
	checkConflict := func() {
		t.Helper()
		if v, e := store.reconcileOperatorCommand(ctx, command, units); e == nil || v.State != "unconfirmed" {
			t.Fatal(v, e)
		}
	}
	if e = os.WriteFile(command, []byte("foreign"), 0755); e != nil {
		t.Fatal(e)
	}
	checkConflict()
	if string(mustRead(t, command)) != "foreign" {
		t.Fatal("foreign command changed")
	}
	if e = os.Remove(command); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("/missing/foreign", command); e != nil {
		t.Fatal(e)
	}
	checkConflict()
	if got, e := os.Readlink(command); e != nil || got != "/missing/foreign" {
		t.Fatal(got, e)
	}
	if e = os.Remove(command); e != nil {
		t.Fatal(e)
	}
	data := []byte("[Service]\nExecStart=/owned\n")
	u := UnitFragment{Role: AgentRole, Path: filepath.Join(units, "nodrix-agent.service"), Identity: versionBytes(data)}
	if _, e = store.publishUnit(ctx, u, data, false); e != nil {
		t.Fatal(e)
	}
	payload := []byte("selected")
	source := filepath.Join(dir, "source")
	file(t, source, payload)
	id := versionBytes(payload)
	if _, e = store.Install(ctx, id, source); e != nil {
		t.Fatal(e)
	}
	if _, e = store.Select(ctx, AgentRole, "", id); e != nil {
		t.Fatal(e)
	}
	if v, e := store.reconcileOperatorCommand(ctx, command, units); e != nil || v.State != "available" {
		t.Fatal(v, e)
	}
	if e = os.WriteFile(u.Path, []byte("altered"), 0644); e != nil {
		t.Fatal(e)
	}
	checkConflict()
	if got, e := os.Readlink(command); e != nil || got != filepath.Join(store.directory, commandAlias) {
		t.Fatal(got, e)
	}
}
