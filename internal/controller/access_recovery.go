package controller

import (
	"context"
	"errors"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The source is selected by the local Controller runtime, never by a
// machine caller. Use the same opaque catalog identity as the owner UI.
type AccessCatalogSource func() []string
type RecoveryCatalogSelection struct {
	ID   string `json:"id"`
	Path string `json:"-"`
}

func RecoveryCatalogSelections(paths []string) []RecoveryCatalogSelection {
	out := []RecoveryCatalogSelection{}
	seen := map[string]bool{}
	for _, path := range paths {
		if path == "" || seen[path] {
			continue
		}
		seen[path] = true
		out = append(out, RecoveryCatalogSelection{ID: protocol.Digest([]byte(path)), Path: path})
	}
	return out
}
func (source AccessCatalogSource) selections() []RecoveryCatalogSelection {
	if source == nil {
		return []RecoveryCatalogSelection{}
	}
	return RecoveryCatalogSelections(source())
}
func recoveryCatalogResource(id string) string { return "backup_catalog:" + id }
func (source AccessCatalogSource) selectCatalog(p accessPrincipal, op, id string) (string, error) {
	if !protocol.ValidDigest(id) {
		return "", accessInvalid()
	}
	if err := p.require(op, "*", recoveryCatalogResource(id), ""); err != nil {
		return "", err
	}
	for _, c := range source.selections() {
		if c.ID == id {
			return c.Path, nil
		}
	}
	return "", diagnostic.Known("access.recovery.selection", "validation", errors.New("select a currently configured backup catalog"))
}

type RecoveryBackupMetadata struct {
	ID                string          `json:"id"`
	State             string          `json:"state"`
	ArtifactState     string          `json:"artifact_state"`
	CreatedAt         *time.Time      `json:"created_at,omitempty"`
	CompletedAt       *time.Time      `json:"completed_at,omitempty"`
	Artifact          *BackupArtifact `json:"artifact,omitempty"`
	ObservedBytes     *uint64         `json:"observed_bytes,omitempty"`
	RecordFailure     *BackupFailure  `json:"record_failure,omitempty"`
	ArtifactFailure   *BackupFailure  `json:"artifact_failure,omitempty"`
	CompletionFailure *BackupFailure  `json:"completion_failure,omitempty"`
}

func recoveryMetadata(e BackupEntry) RecoveryBackupMetadata {
	v := RecoveryBackupMetadata{ID: e.ID, State: e.State, ArtifactState: e.ArtifactState, ObservedBytes: e.ObservedBytes, RecordFailure: e.RecordFailure, ArtifactFailure: e.ArtifactFailure}
	if e.Start != nil {
		v.CreatedAt = &e.Start.CreatedAt
	}
	if e.Completion != nil {
		v.CompletedAt = &e.Completion.At
		v.Artifact = e.Completion.Artifact
		v.CompletionFailure = e.Completion.Failure
	}
	return v
}

type recoveryBrowse struct {
	Catalog string `json:"catalog"`
	Cursor  string `json:"cursor,omitempty"`
	Limit   int64  `json:"limit,omitempty"`
}
type recoverySelection struct {
	Catalog string `json:"catalog"`
	ID      string `json:"id"`
}
type recoveryPosition struct {
	Catalog, Principal, Revision, Writer, Epoch, After string
}
type RecoveryMetadataPage struct {
	Catalog         string                   `json:"catalog"`
	AsOf            time.Time                `json:"as_of"`
	Items           []RecoveryBackupMetadata `json:"items"`
	LastCompletedID string                   `json:"last_completed_id,omitempty"`
	NextCursor      string                   `json:"next_cursor,omitempty"`
}
type RecoveryDeliveryMetadata struct {
	ID             string         `json:"id"`
	State          string         `json:"state"`
	CreatedAt      *time.Time     `json:"created_at,omitempty"`
	CompletedAt    *time.Time     `json:"completed_at,omitempty"`
	DeliveredParts uint64         `json:"delivered_parts,omitempty"`
	Failure        *BackupFailure `json:"failure,omitempty"`
}
type RecoveryMetadataDetail struct {
	Catalog          string                     `json:"catalog"`
	Backup           RecoveryBackupMetadata     `json:"backup"`
	DeliveryAttempts []RecoveryDeliveryMetadata `json:"delivery_attempts"`
	DeliveryFailure  *BackupFailure             `json:"delivery_failure,omitempty"`
}

// Metadata projections intentionally omit provider destinations, native
// settings, paths, credentials, file IDs and protected archive contents.
func (s *Store) registerAccessRecovery(reg accessRegistry, source AccessCatalogSource) error {
	return errors.Join(
		addAccess(reg, "recovery_catalogs", "Discover currently configured backup catalog identities within the selected grant.", "Controller backup catalog", false, func(ctx context.Context, p accessPrincipal, _ accessEmpty) ([]RecoveryCatalogSelection, error) {
			out := []RecoveryCatalogSelection{}
			for _, c := range source.selections() {
				if p.allows("recovery_catalogs", "*", recoveryCatalogResource(c.ID), "") {
					out = append(out, c)
				}
			}
			return out, ctx.Err()
		}),
		addAccess(reg, "recovery_catalog", "Browse selected backup catalog metadata, never archive contents.", "Controller backup catalog", false, func(ctx context.Context, p accessPrincipal, q recoveryBrowse) (RecoveryMetadataPage, error) {
			out := RecoveryMetadataPage{Catalog: q.Catalog, Items: []RecoveryBackupMetadata{}}
			path, err := source.selectCatalog(p, "recovery_catalog", q.Catalog)
			if err != nil {
				return out, err
			}
			if q.Limit < 0 || q.Limit == math.MaxInt64 {
				return out, accessInvalid()
			}
			limit := q.Limit
			if limit == 0 {
				limit = 100
			}
			pos := recoveryPosition{Catalog: q.Catalog, Principal: p.ID, Revision: p.Revision, Writer: s.writerGeneration, Epoch: s.epoch}
			if q.Cursor != "" {
				var c recoveryPosition
				if err = cursorDecode(q.Cursor, &c); err != nil || !diagnostic.ValidRequestID(c.After) {
					return out, errHistoryQuery
				}
				after := c.After
				c.After = ""
				if c != pos {
					return out, errHistoryQuery
				}
				pos.After = after
			}
			c, err := ListBackupCatalog(ctx, path)
			if err != nil {
				return out, err
			}
			out.AsOf = time.Now().UTC()
			out.LastCompletedID = c.LastCompletedID
			// Stable identity order; each page is a new native observation, not a
			// promise of a persistent filesystem snapshot.
			slices.SortFunc(c.Entries, func(a, b BackupEntry) int { return strings.Compare(a.ID, b.ID) })
			for _, e := range c.Entries {
				if e.ID <= pos.After {
					continue
				}
				if int64(len(out.Items)) == limit {
					pos.After = out.Items[len(out.Items)-1].ID
					out.NextCursor, err = cursorEncode(pos)
					if err != nil {
						return RecoveryMetadataPage{}, err
					}
					break
				}
				out.Items = append(out.Items, recoveryMetadata(e))
			}
			return out, ctx.Err()
		}),
		addAccess(reg, "recovery_backup", "Read exact backup and retained delivery status metadata, without provider identities or payload.", "Controller backup catalog", false, func(ctx context.Context, p accessPrincipal, q recoverySelection) (RecoveryMetadataDetail, error) {
			out := RecoveryMetadataDetail{Catalog: q.Catalog, DeliveryAttempts: []RecoveryDeliveryMetadata{}}
			path, err := source.selectCatalog(p, "recovery_backup", q.Catalog)
			if err != nil {
				return out, err
			}
			if !diagnostic.ValidRequestID(q.ID) {
				return out, accessInvalid()
			}
			root, err := os.OpenRoot(path)
			if err != nil {
				return out, diagnostic.Wrap("access.recovery.open_catalog", err)
			}
			defer root.Close()
			dir, err := openBackupDirectory(root, q.ID)
			if err != nil {
				return out, err
			}
			out.Backup = recoveryMetadata(readBackupEntry(dir, q.ID))
			dir.Close()
			deliveries, err := ListBackupDeliveries(ctx, path, q.ID)
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			if err != nil {
				out.DeliveryFailure = backupFailure(err)
				return out, nil
			}
			for _, d := range deliveries.Attempts {
				v := RecoveryDeliveryMetadata{ID: d.ID, State: d.State, DeliveredParts: d.DeliveredParts, Failure: d.RecordFailure}
				if d.Start != nil {
					v.CreatedAt = &d.Start.CreatedAt
				}
				if d.Completion != nil {
					v.CompletedAt = &d.Completion.At
					if v.Failure == nil {
						v.Failure = d.Completion.Failure
					}
				}
				if v.Failure == nil {
					v.Failure = d.SelectionFailure
				}
				out.DeliveryAttempts = append(out.DeliveryAttempts, v)
			}
			return out, ctx.Err()
		}),
	)
}
