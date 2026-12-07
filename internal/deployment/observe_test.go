package deployment

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestObserveActualRunningExecutableAndDiskReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	root := t.TempDir()
	bytesOf := func(name string) []byte {
		t.Helper()
		p, err := exec.LookPath(name)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before, after := bytesOf("sleep"), bytesOf("true")
	if protocol.Digest(before) == protocol.Digest(after) {
		t.Fatal("fixture requires distinct binaries")
	}
	path := filepath.Join(root, "role-binary")
	if err := os.WriteFile(path, before, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, path, "25")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	pid := child.Process.Pid
	observe := func(want string) Observation {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		var out Observation
		var err error
		for {
			out, err = Observe(ctx, path, &pid)
			if err != nil || out.Running == nil || out.Running.State == "observed" && out.Disk.State != "unknown" || time.Now().After(deadline) {
				break
			}
			// An incomplete procfs read is not a positive identity.
			// Require a complete observation during a bounded fixture wait.
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil || out.Relation != want || out.Running == nil || out.Running.State != "observed" || out.Running.File == nil || out.Running.File.SHA256 != protocol.Digest(before) || out.Running.StartTicks == "" {
			t.Fatalf("running evidence disk=%+v process=%+v relation=%s want=%s err=%v", out.Disk, out.Running, out.Relation, want, err)
		}
		return out
	}
	initial := observe("same_file")
	if initial.Disk.File.ELFMachine == "" || initial.Disk.File.ELFClass == "" {
		t.Fatal("actual native ELF header missing")
	}
	replace := func(raw []byte) {
		t.Helper()
		temp := filepath.Join(root, "replacement")
		if err := os.WriteFile(temp, raw, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temp, path); err != nil {
			t.Fatal(err)
		}
	}
	replace(after)
	current := observe("different_bytes")
	if current.Disk.File.SHA256 != protocol.Digest(after) || current.Running.StartTicks != initial.Running.StartTicks {
		t.Fatal("new disk identity promoted to running version", current)
	}
	replace(before)
	equal := observe("same_bytes_different_file")
	if equal.Running.File.Inode != initial.Running.File.Inode || equal.Running.StartTicks != initial.Running.StartTicks {
		t.Fatal("old incarnation not retained")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	missing := observe("unmeasured")
	if missing.Disk.State != "absent" || missing.Disk.File != nil {
		t.Fatal("disk absence not distinct", missing)
	}
	t.Log("actual running executable inode and digest remain distinct from replaced, same-byte and absent disk path")
}
func TestObserveReadOnlyUnselectedAndUnknown(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	file(t, data, []byte("not an executable"))
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(data, alias); err != nil {
		t.Fatal(err)
	}
	out, err := Observe(context.Background(), alias, nil)
	if err != nil || out.Disk.State != "observed" || out.Disk.ResolvedPath != data || out.Disk.File.ELFClass != "" || out.Relation != "unmeasured" {
		t.Fatal(out, err)
	}
	if err = os.Remove(data); err != nil {
		t.Fatal(err)
	}
	out, err = Observe(context.Background(), alias, nil)
	if err != nil || out.Disk.State != "unknown" || out.Disk.Reason != "unresolved_path" {
		t.Fatal("dangling symlink misclassified", out, err)
	}
	out, err = Observe(context.Background(), root, nil)
	if err != nil || out.Disk.State != "unknown" || out.Disk.File != nil {
		t.Fatal("directory promoted", out, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = Observe(ctx, alias, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
