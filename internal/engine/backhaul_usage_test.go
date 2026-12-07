package engine

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestBackhaulUsageSnapshotLifecycle(t *testing.T) {
	root := t.TempDir()
	credentials := filepath.Join(root, "credentials")
	if err := os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credentials, "fixture"), []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	v := backhaulRuntimeSpec()
	v.Backhaul.Entry, v.Backhaul.Backend = "", ""
	v.Backhaul.Native = &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{WebPort: bhFixturePtr(uint16(19007)), Sniffer: bhFixturePtr(true)}}
	dir := filepath.Join(root, "instance")
	old := backhaulIdentity(v, protocol.Digest([]byte("old")))
	next := backhaulIdentity(v, protocol.Digest([]byte("new")))
	layout := backhaulLayout(v, gid)
	files, err := backhaulInstanceFiles(old, v, credentials, dir, uid, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 || !strings.Contains(string(files["config.toml"]), "sniffer = true") || !strings.Contains(string(files["config.toml"]), filepath.Join(dir, backhaulUsageName)) || strings.Contains(string(files["owner.json"]), backhaulUsageName) {
		t.Fatal("managed usage file was not separated from immutable material")
	}
	if err = publishNativeInstance(dir, int(uid), int(gid), int(gid), files, layout.Mutable...); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, backhaulUsageName)
	check := func(id nativeInstanceIdentity) {
		t.Helper()
		if m, e := readNativeInstance(id, dir, uid, layout); e != nil || m == nil {
			t.Fatal("owned usage snapshot", e)
		}
	}
	check(old)
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0660); err != nil {
			t.Fatal(err)
		}
	}
	write("[{\"Port\":123,\"Usage\":12},{\"Port\":234,\"Usage\":10}]")
	check(old)
	got := readBackhaulUsage(path, uid, gid)
	if got.State != "observed" || got.TotalBytes == nil || *got.TotalBytes != 22 || got.PortCount == nil || *got.PortCount != 2 || got.UpdatedAt == nil {
		t.Fatal(got)
	}
	for _, raw := range []string{"[", "null", "[{}]", "[{\"Port\":0,\"Usage\":1}]", "[{\"Port\":1,\"Usage\":2},{\"Port\":1,\"Usage\":3}]", "[{\"Port\":1,\"Usage\":18446744073709551615},{\"Port\":2,\"Usage\":1}]", "[] []"} {
		write(raw)
		check(old)
		if got := readBackhaulUsage(path, uid, gid); got.State != "unknown" || got.TotalBytes != nil {
			t.Fatal("invalid snapshot promoted", got)
		}
	}
	write("[{\"Port\":123,\"Usage\":42}]")
	r, err := prepareNativeSnapshotRebind(old, next, dir, uid, layout)
	if err != nil {
		t.Fatal(err)
	}
	if err = r.commit(dir, uid, layout, syncDir); err != nil {
		t.Fatal(err)
	}
	check(next)
	got = readBackhaulUsage(path, uid, gid)
	if got.TotalBytes == nil || *got.TotalBytes != 42 {
		t.Fatal("mutable usage lost at rebind", got)
	}
	if err = os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err = readNativeInstance(next, dir, uid, layout); !errors.Is(err, ErrForeign) {
		t.Fatal("unsafe mode accepted", err)
	}
	if err = os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(root, "foreign")
	if err = os.WriteFile(foreign, []byte("untouched"), 0660); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(next) // missing mutable data cannot block owned removal or activation recovery
	if got := readBackhaulUsage(path, uid, gid); got.State != "unknown" {
		t.Fatal(got)
	}
	if err = os.Symlink(foreign, path); err != nil {
		t.Fatal(err)
	}
	if _, err = readNativeInstance(next, dir, uid, layout); !errors.Is(err, ErrForeign) {
		t.Fatal("symlink accepted", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(foreign, path); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
	if _, err = readNativeInstance(next, dir, uid, layout); !errors.Is(err, ErrForeign) {
		t.Fatal("hardlink accepted", err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = writeNativeFile(path, []byte("[]"), 0660, int(uid), int(gid)); err != nil {
		t.Fatal(err)
	}
	check(next)
	raw, err := os.ReadFile(filepath.Join(dir, "owner.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err = beginNativeRemoval(dir, raw, uid, layout); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = finishNativeRemoval(next, dir, uid, layout, os.Remove, syncDir); err != nil {
		t.Fatal(err)
	}
	if err = checkNativeVisibleAbsence(dir, uid); err != nil {
		t.Fatal(err)
	}
	if raw, err = os.ReadFile(foreign); err != nil || string(raw) != "untouched" {
		t.Fatal("foreign file changed", err)
	}
}
