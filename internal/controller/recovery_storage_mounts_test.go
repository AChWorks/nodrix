package controller

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Read-only consumer of the explicitly isolated mount fixture. The test
// does not create or change any mount, and default package runs skip it.
func TestNativeBackupStorageMountViews(t *testing.T) {
	root := os.Getenv("NODRIX_TEST_BACKUP_MOUNT_ROOT")
	if root == "" {
		t.Skip("requires isolated backup-storage-mounts.sh fixture")
	}
	a, b, c, alias := filepath.Join(root, "view-a"), filepath.Join(root, "view-b"), filepath.Join(root, "view-c"), filepath.Join(root, "path-alias")
	special := "backup-00000000000000000000000000000001"
	common := "backup-00000000000000000000000000000002"
	stat := func(path string) os.FileInfo {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	if !os.SameFile(stat(a), stat(b)) || !os.SameFile(stat(b), stat(c)) ||
		os.SameFile(stat(filepath.Join(a, special, backupArchive)), stat(filepath.Join(b, special, backupArchive))) ||
		!os.SameFile(stat(filepath.Join(b, special, backupArchive)), stat(filepath.Join(c, special, backupArchive))) ||
		!os.SameFile(stat(filepath.Join(a, common, backupArchive)), stat(filepath.Join(b, common, backupArchive))) {
		t.Fatal("fixture did not establish distinct same-inode views and shared files")
	}
	want := []BackupStorageCategory{{Kind: "archives"}, {Kind: "records"}, {Kind: "staging"}, {Kind: "ambiguous"}}
	add := func(index int, path string) {
		t.Helper()
		info := stat(path)
		want[index].ObservedFiles++
		want[index].ApparentBytes += uint64(info.Size())
		want[index].AllocatedBytes += uint64(info.Sys().(*syscall.Stat_t).Blocks) * 512
	}
	for _, view := range []string{a, b} {
		add(0, filepath.Join(view, special, backupArchive))
		add(1, filepath.Join(view, special, recoveryOperationResult))
	}
	add(0, filepath.Join(a, common, backupArchive))
	// Independently query native pathname mount identities (production
	// measures the opened directory descriptor). Confirm the supported
	// optimization as well as the safe independent-scan fallback.
	mounts := make(map[string]uint64)
	for _, path := range []string{a, b, c, alias} {
		var native unix.Statx_t
		if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_MNT_ID_UNIQUE, &native); err == nil &&
			native.Mask&unix.STATX_MNT_ID_UNIQUE != 0 {
			mounts[path] = native.Mnt_id
		}
	}
	known := mounts[a] != 0 && mounts[b] != 0 && mounts[c] != 0 && mounts[alias] != 0
	if known && (mounts[a] == mounts[b] || mounts[a] == mounts[c] || mounts[b] == mounts[c] || mounts[a] != mounts[alias]) {
		t.Fatal("fixture mount identities do not distinguish the selected views", mounts[a], mounts[b], mounts[c], mounts[alias])
	}
	for _, paths := range [][]string{{a, b, c, alias, a}, {c, b, a, alias, c}} {
		got, err := InspectBackupStorage(context.Background(), paths)
		if err != nil || got.Partial || !reflect.DeepEqual(got.Categories, want) || len(got.Catalogs) != len(paths) {
			t.Fatalf("distinct same-inode mounted views lost storage: categories=%+v want=%+v partial=%v err=%v", got.Categories, want, got.Partial, err)
		}
		fallback, err := inspectBackupStorage(context.Background(), paths, func(*os.Root) uint64 { return 0 })
		if err != nil || fallback.Partial || !reflect.DeepEqual(fallback.Categories, want) || len(fallback.Catalogs) != len(paths) {
			t.Fatal("unavailable mount identity omitted distinct mounted storage", fallback, err)
		}
		for i, scope := range fallback.Catalogs {
			if scope.Index != i || scope.State != "observed" || scope.DuplicateOf != nil || scope.ObservedNames != 3 {
				t.Fatal("unproven native mount view skipped", scope)
			}
		}
		seen := make(map[uint64]int)
		for i, path := range paths {
			scope := got.Catalogs[i]
			if scope.Index != i || scope.Identity == nil || *scope.Identity != filesystemIdentity(stat(a)) {
				t.Fatal("root filesystem identity or ordinal changed", scope)
			}
			if !known {
				continue
			}
			id := mounts[path]
			if prior, exists := seen[id]; exists {
				if scope.State != "duplicate" || scope.DuplicateOf == nil || *scope.DuplicateOf != prior || scope.ObservedNames != 0 {
					t.Fatal("equivalent native mount view not deduplicated", scope)
				}
			} else {
				seen[id] = i
				if scope.State != "observed" || scope.DuplicateOf != nil || scope.ObservedNames != 3 {
					t.Fatal("distinct mount view not scanned independently", scope)
				}
			}
		}
	}
	t.Logf("NATIVE_BACKUP_MOUNT_VIEWS_PASS archives=%d records=%d archive_bytes=%d record_bytes=%d order_independent=true unavailable_identity_fallback=true unique_mount_identity=%t", want[0].ObservedFiles, want[1].ObservedFiles, want[0].ApparentBytes, want[1].ApparentBytes, known)
}
