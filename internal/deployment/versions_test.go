package deployment

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func versionBytes(b []byte) artifact.Identity {
	return artifact.Identity{Bytes: int64(len(b)), SHA256: protocol.Digest(b)}
}

func TestVersionStoreIndependentSelectionAndReuse(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "store")
	store, err := CreateVersionStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = CreateVersionStore(ctx, path); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing store initialized", err)
	}
	store, err = OpenVersionStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	a, b := []byte("known good v1"), []byte("selected v2")
	va, vb := versionBytes(a), versionBytes(b)
	source := filepath.Join(dir, "source")
	file(t, source, a)
	first, err := store.Install(ctx, va, source)
	if err != nil || !first.Published || !first.Durable || first.Reused {
		t.Fatal(first, err)
	}
	// A valid immutable existing version requires no new source or copy.
	if err = os.Remove(source); err != nil {
		t.Fatal(err)
	}
	reuse, err := store.Install(ctx, va, source)
	if err != nil || !reuse.Reused || !reuse.Durable || reuse.Path != first.Path {
		t.Fatal(reuse, err)
	}
	st, err := os.Stat(first.Path)
	if err != nil || st.Mode().Perm() != 0555 {
		t.Fatal("installed artifact must be usable by unprivileged service", st, err)
	}
	for _, r := range []Role{AgentRole, ControllerRole, CLIRole} {
		out, err := store.Select(ctx, r, "", va)
		if err != nil || !out.Durable || !out.Changed || out.Selected != va.SHA256 {
			t.Fatal(out, err)
		}
		resolved, err := filepath.EvalSymlinks(out.Executable)
		if err != nil || resolved != first.Path {
			t.Fatal(resolved, err)
		}
	}
	file(t, source, b)
	second, err := store.Install(ctx, vb, source)
	if err != nil || !second.Durable {
		t.Fatal(second, err)
	}
	out, err := store.Select(ctx, AgentRole, va.SHA256, vb)
	if err != nil || !out.Changed || out.Previous != va.SHA256 || out.Selected != vb.SHA256 {
		t.Fatal(out, err)
	}
	for _, r := range []Role{ControllerRole, CLIRole} {
		got, err := store.Selected(ctx, r)
		if err != nil || got != va.SHA256 {
			t.Fatal("unrelated role changed", r, got, err)
		}
	}
	if _, err = store.Select(ctx, AgentRole, va.SHA256, va); err == nil {
		t.Fatal("stale predecessor accepted")
	}
	got, err := store.Selected(ctx, AgentRole)
	if err != nil || got != vb.SHA256 {
		t.Fatal(got, err)
	}
	same, err := store.Select(ctx, AgentRole, vb.SHA256, vb)
	if err != nil || same.Changed || !same.Durable {
		t.Fatal(same, err)
	}
	rollback, err := store.Select(ctx, AgentRole, vb.SHA256, va)
	if err != nil || !rollback.Changed || !rollback.Durable {
		t.Fatal(rollback, err)
	}
	entries, err := os.ReadDir(filepath.Join(path, versionsDirectory))
	if err != nil || len(entries) != 2 {
		t.Fatal("shared bytes duplicated or discarded", entries, err)
	}
	for _, v := range []artifact.Identity{va, vb} {
		p := store.versionPath(v.SHA256)
		raw, err := os.ReadFile(p)
		if err != nil || versionBytes(raw) != v {
			t.Fatal("immutable artifact changed", p, err)
		}
	}
}

func TestVersionStoreRejectsForeignAndChangedArtifacts(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	foreign := filepath.Join(dir, "foreign")
	if err := os.Mkdir(foreign, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenVersionStore(ctx, foreign); err == nil {
		t.Fatal("foreign directory adopted")
	}
	if _, err := CreateVersionStore(ctx, foreign); !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	if err := os.Chmod(foreign, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := CreateVersionStore(ctx, filepath.Join(foreign, "store")); err == nil {
		t.Fatal("foreign writable ancestor accepted")
	}
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "source")
	file(t, source, []byte("altered!"))
	good := versionBytes([]byte("expected"))
	if out, err := store.Install(ctx, good, source); err == nil || out.Published {
		t.Fatal(out, err)
	}
	if _, err = os.Lstat(filepath.Dir(store.versionPath(good.SHA256))); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("altered version published", err)
	}
	file(t, source, []byte("expected"))
	goodOut, err := store.Install(ctx, good, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Select(ctx, AgentRole, "", good); err != nil {
		t.Fatal(err)
	}
	// A foreign selection must not be overwritten.
	controller := filepath.Join(store.directory, string(ControllerRole))
	file(t, controller, []byte("foreign file"))
	if _, err = store.Select(ctx, ControllerRole, "", good); err == nil {
		t.Fatal("foreign regular entry overwritten")
	}
	if raw, err := os.ReadFile(controller); err != nil || string(raw) != "foreign file" {
		t.Fatal(raw, err)
	}
	if err = os.Remove(controller); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(source, controller); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Select(ctx, ControllerRole, "", good); err == nil {
		t.Fatal("foreign symlink overwritten")
	}
	if target, err := os.Readlink(controller); err != nil || target != source {
		t.Fatal(target, err)
	}
	// A modified existing version must not be adopted or repaired in place.
	if err = os.Chmod(goodOut.Path, 0755); err != nil {
		t.Fatal(err)
	}
	file(t, goodOut.Path, []byte("altered!"))
	if err = os.Chmod(goodOut.Path, 0555); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Install(ctx, good, source); err == nil {
		t.Fatal("altered installed artifact accepted")
	}
	if _, err = store.Select(ctx, AgentRole, good.SHA256, good); err == nil {
		t.Fatal("altered selected artifact certified")
	}
	if raw, err := os.ReadFile(goodOut.Path); err != nil || string(raw) != "altered!" {
		t.Fatal("modified artifact overwritten", err)
	}
	if got, err := store.Selected(ctx, AgentRole); err != nil || got != good.SHA256 {
		t.Fatal("selection lost", got, err)
	}
}

func TestVersionStoreConcurrentInstallAndStaleSelection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(dir, "source")
	raw := []byte("identical bytes")
	file(t, source, raw)
	v := versionBytes(raw)
	var wg sync.WaitGroup
	var outs [2]InstalledVersion
	var errs [2]error
	for i := range outs {
		wg.Go(func() { outs[i], errs[i] = store.Install(ctx, v, source) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil || !outs[i].Durable {
			t.Fatal(outs, errs)
		}
	}
	if outs[0].Reused == outs[1].Reused {
		t.Fatal("expected one publication and one verified reuse", outs)
	}
	// The actual cooperating local selection lock prevents simultaneous CAS.
	root, err := store.open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := lockRole(root, AgentRole)
	if err != nil {
		root.Close()
		t.Fatal(err)
	}
	_, lockedErr := store.Select(ctx, AgentRole, "", v)
	// Independent Controller selection must not wait for an Agent restart.
	if _, err = store.Select(ctx, ControllerRole, "", v); err != nil {
		lock.Close()
		root.Close()
		t.Fatal("unrelated role blocked", err)
	}
	lock.Close()
	root.Close()
	if !errors.Is(lockedErr, syscall.EWOULDBLOCK) {
		t.Fatal("concurrent selection was not reported", lockedErr)
	}
	if _, err = store.Select(ctx, AgentRole, "", v); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Select(ctx, AgentRole, "", v); err == nil {
		t.Fatal("stale first-selection expectation accepted")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = store.Select(canceled, AgentRole, v.SHA256, v); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestVersionStoreActualProcessRemainsIndependent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	store, err := CreateVersionStore(ctx, filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	install := func(name string) artifact.Identity {
		t.Helper()
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		v := versionBytes(raw)
		if _, err = store.Install(ctx, v, path); err != nil {
			t.Fatal(err)
		}
		return v
	}
	old, next := install("sleep"), install("true")
	first, err := store.Select(ctx, AgentRole, "", old)
	if err != nil {
		t.Fatal(err)
	}
	sibling, err := store.Select(ctx, ControllerRole, "", old)
	if err != nil {
		t.Fatal(err)
	}
	agent := exec.CommandContext(ctx, first.Executable, "15")
	if err = agent.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = agent.Process.Kill(); _ = agent.Wait() }()
	other := exec.CommandContext(ctx, sibling.Executable, "15")
	if err = other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()
	if _, err = store.Select(ctx, AgentRole, old.SHA256, next); err != nil {
		t.Fatal(err)
	}
	observe := func(path string, pid int, relation, digest string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			out, err := Observe(ctx, path, &pid)
			if err != nil {
				t.Fatal(err)
			}
			if out.Disk.File != nil && out.Running != nil && out.Running.File != nil {
				if out.Relation != relation || out.Disk.File.Identity.SHA256 != digest || out.Running.File.Identity != old {
					t.Fatalf("wrong role state: disk=%+v process=%+v relation=%s", out.Disk, out.Running, out.Relation)
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("incomplete role state: disk=%+v process=%+v", out.Disk, out.Running)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	observe(first.Executable, agent.Process.Pid, "different_bytes", next.SHA256)
	observe(sibling.Executable, other.Process.Pid, "same_file", old.SHA256)
	if _, err = store.Select(ctx, AgentRole, next.SHA256, old); err != nil {
		t.Fatal(err)
	}
	observe(first.Executable, agent.Process.Pid, "same_file", old.SHA256)
	observe(sibling.Executable, other.Process.Pid, "same_file", old.SHA256)
}
