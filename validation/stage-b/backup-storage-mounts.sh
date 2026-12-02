#!/bin/sh
# Explicit native qualification only; never alter host mount topology.
set -eu
root=$(mktemp -d /tmp/nodrix-backup-storage-mounts-XXXXXXXX)
trap 'rm -rf -- "$root"' EXIT
printf 'BACKUP_STORAGE_MOUNT_FIXTURE_ROOT %s\n' "$root"
unshare --user --map-root-user --mount --propagation private -- sh -eu -c '
    root=$1
    special=backup-00000000000000000000000000000001
    common=backup-00000000000000000000000000000002
    mkdir -p "$root/view-a/$special" "$root/view-a/$common" "$root/view-b" "$root/view-c" "$root/overlay"
    printf "underlying archive" > "$root/view-a/$special/backup.zip"
    printf "underlying record" > "$root/view-a/$special/result.json"
    printf "mounted archive with different content and length" > "$root/overlay/backup.zip"
    printf "mounted record with different length" > "$root/overlay/result.json"
    printf "shared archive" > "$root/view-a/$common/backup.zip"
    # A sees the mounted descendant; B and C see its underlying directory.
    # All three root directories share device/inode but not mount view.
    mount --bind "$root/overlay" "$root/view-a/$special"
    mount --bind "$root/view-a" "$root/view-b"
    mount --bind "$root/view-b" "$root/view-c"
    ln -s "$root/view-a" "$root/path-alias"
    NODRIX_TEST_BACKUP_MOUNT_ROOT="$root" go test -v ./internal/controller -run "^TestNativeBackupStorageMountViews$" -count=1
' sh "$root"
echo BACKUP_STORAGE_MOUNT_ACCEPTANCE_PASS
