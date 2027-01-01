package controller

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"golang.org/x/sys/unix"
)

// A scope corresponds to the caller's zero-based catalog selection. Paths
// and member names are not returned. Unknown names are excluded, not
// assumed empty; an unreadable directory counts as one unobserved entry,
// not an invented count of its descendants.
type BackupStorageCatalog struct {
	Index               int                 `json:"index"`
	Identity            *FilesystemIdentity `json:"identity,omitempty"`
	DuplicateOf         *int                `json:"duplicate_of,omitempty"`
	State               string              `json:"state"`
	ObservedNames       int                 `json:"observed_names"`
	UnclassifiedEntries int                 `json:"unclassified_entries"`
	UnobservedEntries   int                 `json:"unobserved_entries"`
	Failure             *BackupFailure      `json:"failure,omitempty"`
}

type BackupStorageCategory struct {
	Kind           string `json:"kind"`
	ObservedFiles  int    `json:"observed_files"`
	ApparentBytes  uint64 `json:"apparent_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
}

// Union of recognized regular-file measurements across selected catalogs.
// No directory metadata, unclassified contents, unlinked open files,
// filesystem-wide or exclusive physical usage is included. Allocated
// blocks may share extents with other files. Measurements have a sampling
// interval, not an atomic filesystem snapshot or a reclamation estimate.
type BackupStorageUsage struct {
	StartedAt      time.Time               `json:"started_at"`
	FinishedAt     time.Time               `json:"finished_at"`
	Catalogs       []BackupStorageCatalog  `json:"catalogs"`
	Categories     []BackupStorageCategory `json:"categories"`
	DuplicateNames int                     `json:"duplicate_names"`
	ChangedFiles   int                     `json:"changed_files"`
	Partial        bool                    `json:"partial"`
}

type backupStorageKind uint8

const (
	storageArchive backupStorageKind = 1 << iota
	storageRecord
	storageStaging
)

type backupStorageDirectory uint8

const (
	storageCatalogDirectory backupStorageDirectory = iota
	storageBackupDirectory
	storageDeliveryDirectory
	storageMultipartPartDirectory
	storageRetentionDirectory
)

func storageRequestName(name, prefix, suffix string) bool {
	id, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	id, ok = strings.CutSuffix(id, suffix)
	return ok && diagnostic.ValidRequestID(id)
}

// Follow the existing managed catalog layout and publisher names only.
// Unknown names/subtrees and nonregular recognized members are not read.
func backupStorageMember(dir backupStorageDirectory, name string) (backupStorageKind, backupStorageDirectory, bool) {
	switch dir {
	case storageCatalogDirectory:
		if id, ok := strings.CutPrefix(name, retentionClockPrefix); ok && protocol.ValidDigest(id) {
			return storageRecord, 0, true
		}
		if storageRequestName(name, recoveryEventStagingPrefix, recoveryEventStagingSuffix) {
			return storageStaging, 0, true
		}
		if storageRequestName(name, backupPrefix, "") {
			return 0, storageBackupDirectory, true
		}
		if storageRequestName(name, backupRetentionPrefix, "") {
			return 0, storageRetentionDirectory, true
		}
		return 0, 0, false
	case storageBackupDirectory:
		if storageRequestName(name, deliveryPrefix, "") {
			return 0, storageDeliveryDirectory, true
		}
		if name == backupArchive {
			return storageArchive, 0, true
		}
		if recovery.IsArchiveStagingName(name) {
			return storageStaging, 0, true
		}
		if name == backupScheduleMember || name == backupDeliveryPlanMember {
			return storageRecord, 0, true
		}
	case storageDeliveryDirectory:
		if _, _, ok := parsePartAttemptName(name); ok {
			return 0, storageMultipartPartDirectory, true
		}
		if name == deliveryIntentMember || name == deliverySelectionMember {
			return storageRecord, 0, true
		}
	case storageMultipartPartDirectory:
		if name == deliveryIntentMember {
			return storageRecord, 0, true
		}
	case storageRetentionDirectory:
		if name == backupRetentionIntent || storageRequestName(name, retentionItemPrefix, retentionItemSuffix) {
			return storageRecord, 0, true
		}
	}
	if name == recoveryOperationStart || name == recoveryOperationResult {
		return storageRecord, 0, true
	}
	if storageRequestName(name, recoveryEventStagingPrefix, recoveryEventStagingSuffix) {
		return storageStaging, 0, true
	}
	return 0, 0, false
}

type backupStorageFile struct {
	kinds            backupStorageKind
	bytes, allocated uint64
	changed          bool
}

type backupStorageScan struct {
	scope *BackupStorageCatalog
	files map[FilesystemIdentity]backupStorageFile
	err   error
}

func (s *backupStorageScan) failed(err error) {
	s.scope.UnobservedEntries++
	// Keep one representative causal diagnostic per selected catalog and
	// counts for further failures; do not retain an error tree per file.
	if s.err == nil {
		s.err = err
		s.scope.Failure = backupFailure(err)
	}
}

func (s *backupStorageScan) observe(info os.FileInfo, kind backupStorageKind) {
	id := filesystemIdentity(info)
	bytes := uint64(info.Size())
	allocated := uint64(info.Sys().(*syscall.Stat_t).Blocks) * 512
	s.scope.ObservedNames++
	if old, ok := s.files[id]; ok {
		old.kinds |= kind
		// Publication hard links share identity. If native sizes differ
		// across observations, do not invent a consistent measurement.
		old.changed = old.changed || old.bytes != bytes || old.allocated != allocated
		s.files[id] = old
	} else {
		s.files[id] = backupStorageFile{kinds: kind, bytes: bytes, allocated: allocated}
	}
}

func (s *backupStorageScan) scan(ctx context.Context, root *os.Root, dir backupStorageDirectory) {
	if ctx.Err() != nil {
		return
	}
	d, err := root.Open(".")
	if err != nil {
		s.failed(diagnostic.Wrap("storage.backup.open_directory", err))
		return
	}
	defer d.Close()
	for ctx.Err() == nil {
		// Batch is an iteration buffer, not a limit on observed entries.
		entries, readErr := d.ReadDir(128)
		for _, entry := range entries {
			if ctx.Err() != nil {
				return
			}
			name := entry.Name()
			kind, child, known := backupStorageMember(dir, name)
			if !known {
				s.scope.UnclassifiedEntries++
				continue
			}
			info, err := root.Lstat(name)
			if err != nil {
				s.failed(diagnostic.Wrap("storage.backup.stat_member", err))
				continue
			}
			if kind != 0 {
				if !info.Mode().IsRegular() {
					s.failed(backupInvalid("storage_member", "managed storage member is not a regular file"))
					continue
				}
				s.observe(info, kind)
				continue
			}
			// Directory scope is exact and finite. Never descend into a
			// final symlink or unknown subtree, including a substituted
			// recognized directory that differs from the observed inode.
			if !info.IsDir() {
				s.failed(backupInvalid("storage_directory", "managed storage directory is not a directory"))
				continue
			}
			nested, err := root.OpenRoot(name)
			if err != nil {
				s.failed(diagnostic.Wrap("storage.backup.open_member", err))
				continue
			}
			opened, err := nested.Stat(".")
			if err != nil {
				s.failed(diagnostic.Wrap("storage.backup.stat_directory", err))
			} else if !opened.IsDir() || !os.SameFile(info, opened) {
				s.failed(backupInvalid("storage_directory", "managed storage directory changed during observation"))
			} else {
				s.scan(ctx, nested, child)
			}
			nested.Close()
		}
		if readErr != nil {
			if readErr != io.EOF {
				s.failed(diagnostic.Wrap("storage.backup.list_directory", readErr))
			}
			return
		}
	}
}

func summarizeBackupStorage(out *BackupStorageUsage, files map[FilesystemIdentity]backupStorageFile) {
	out.Categories = []BackupStorageCategory{{Kind: "archives"}, {Kind: "records"}, {Kind: "staging"}, {Kind: "ambiguous"}}
	for _, file := range files {
		if file.changed {
			out.ChangedFiles++
			out.Partial = true
			continue
		}
		var index int
		switch file.kinds & (storageArchive | storageRecord) {
		case storageArchive:
			index = 0
		case storageRecord:
			index = 1
		case 0:
			index = 2
		default:
			// Unexpected same-inode published roles: retain unique bytes
			// without making a false category or deletion claim.
			index = 3
			out.Partial = true
		}
		category := &out.Categories[index]
		category.ObservedFiles++
		category.ApparentBytes += file.bytes
		category.AllocatedBytes += file.allocated
	}
	for _, scope := range out.Catalogs {
		out.DuplicateNames += scope.ObservedNames
	}
	out.DuplicateNames -= len(files)
}

// The same directory inode can have distinct visible descendants through
// different mounts (for example a nonrecursive bind alias). Only equivalent
// mounted views may share a scan; regular-file identity remains independent.
type backupStorageRootView struct {
	identity FilesystemIdentity
	mountID  uint64
}

// A nonzero, nonreused native mount ID from the already opened root makes
// this optimization safe in a stable mount topology. Do not fall back to a
// potentially recycled legacy mount ID or infer equivalence from pathname.
// On older kernels or inaccessible/unsupported statx evidence, simply scan
// the view independently. This is not a product prerequisite or a failure.
func backupStorageMountID(root *os.Root) uint64 {
	d, err := root.Open(".")
	if err != nil {
		return 0
	}
	defer d.Close()
	var st unix.Statx_t
	if err := unix.Statx(int(d.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID_UNIQUE, &st); err != nil ||
		st.Mask&unix.STATX_MNT_ID_UNIQUE == 0 {
		return 0
	}
	return st.Mnt_id
}

// InspectBackupStorage is independent of archive/operation validity. It
// reads metadata only from explicitly selected trusted managed catalog
// roots. Proven equivalent mounted root views are scanned once; hard-linked regular
// members are counted once across all roots. A published name wins over
// its own staging alias. No journal decoding, archive hashing, mutation,
// provider operation, new policy or background scan is introduced.
func InspectBackupStorage(ctx context.Context, catalogs []string) (BackupStorageUsage, error) {
	return inspectBackupStorage(ctx, catalogs, backupStorageMountID)
}

func inspectBackupStorage(ctx context.Context, catalogs []string, mountID func(*os.Root) uint64) (out BackupStorageUsage, err error) {
	out.StartedAt = time.Now().UTC()
	out.Catalogs = []BackupStorageCatalog{}
	files := make(map[FilesystemIdentity]backupStorageFile)
	roots := make(map[backupStorageRootView]int)
	defer func() {
		summarizeBackupStorage(&out, files)
		out.FinishedAt = time.Now().UTC()
	}()
	for i, catalog := range catalogs {
		scope := BackupStorageCatalog{Index: i, State: "unavailable"}
		// Keep the complete requested selection, even on cancellation.
		e := ctx.Err()
		if e == nil && catalog == "" {
			e = backupInvalid("storage_path", "explicit backup catalog directory required")
		}
		var root *os.Root
		if e == nil {
			root, e = os.OpenRoot(catalog)
		}
		if e != nil {
			e = diagnostic.Wrap("storage.backup.open_catalog", e)
		} else {
			info, statErr := root.Stat(".")
			if statErr != nil {
				e = diagnostic.Wrap("storage.backup.stat_catalog", statErr)
			} else {
				id := filesystemIdentity(info)
				scope.Identity = &id
				view := backupStorageRootView{identity: id, mountID: mountID(root)}
				if ctx.Err() != nil {
					e = diagnostic.Wrap("storage.backup.scan", ctx.Err())
				} else if prior, exists := roots[view]; view.mountID != 0 && exists {
					scope.State = "duplicate"
					scope.DuplicateOf = &prior
				} else {
					if view.mountID != 0 {
						roots[view] = i
					}
					scope.State = "observed"
					scan := backupStorageScan{scope: &scope, files: files}
					scan.scan(ctx, root, storageCatalogDirectory)
					e = scan.err
					if ctx.Err() != nil {
						e = errors.Join(e, diagnostic.Wrap("storage.backup.scan", ctx.Err()))
					}
					if e != nil || scope.UnclassifiedEntries != 0 {
						scope.State = "partial"
					}
				}
			}
			root.Close()
		}
		if e != nil {
			if scope.Failure == nil {
				scope.Failure = backupFailure(e)
			}
			err = errors.Join(err, e)
		}
		if scope.State == "partial" || scope.State == "unavailable" {
			out.Partial = true
		}
		out.Catalogs = append(out.Catalogs, scope)
	}
	return out, err
}
