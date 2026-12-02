package controller

import (
	"context"
	"errors"
	"sort"
	"time"
)

// BackupArchiveUsage is a metadata observation of the managed archive
// members only, not allocated filesystem blocks, journal size or a quota.
// Nonregular/unavailable members are not reported as zero-sized files.
type BackupArchiveUsage struct {
	ObservedBytes         uint64 `json:"observed_bytes"`
	ObservedArchives      int    `json:"observed_archives"`
	MissingArchives       int    `json:"missing_archives"`
	UnobservedArchives    int    `json:"unobserved_archives"`
	CompletedCandidates   int    `json:"completed_candidates"`
	OtherObservedArchives int    `json:"other_observed_archives"`
}

func completedArchiveCandidate(e BackupEntry) bool {
	return e.State == BackupCompleted && e.Completion != nil && e.Completion.Artifact != nil &&
		e.ArtifactState == BackupArtifactPresent && e.ObservedBytes != nil &&
		*e.ObservedBytes == e.Completion.Artifact.Bytes
}

func backupArchiveUsage(entries []BackupEntry) (u BackupArchiveUsage) {
	for _, e := range entries {
		switch {
		case e.ObservedBytes != nil:
			u.ObservedArchives++
			u.ObservedBytes += *e.ObservedBytes
			if completedArchiveCandidate(e) {
				u.CompletedCandidates++
			} else {
				u.OtherObservedArchives++
			}
		case e.ArtifactState == BackupArtifactMissing:
			u.MissingArchives++
		default:
			u.UnobservedArchives++
		}
	}
	return u
}

// BackupDeliveryStatus retains independently observed historical attempt
// and acknowledgement facts. A missing archive does not erase them.
// An unordered invalid record is counted, not declared older than success.
type BackupDeliveryStatus struct {
	BackupID          string               `json:"backup_id"`
	Attempts          int                  `json:"attempts"`
	UnorderedAttempts int                  `json:"unordered_attempts"`
	LastAttempt       *BackupDeliveryEntry `json:"last_attempt,omitempty"`
	LastDelivered     *BackupDeliveryEntry `json:"last_delivered,omitempty"`
	Failure           *BackupFailure       `json:"failure,omitempty"`
}

type BackupCatalogOverview struct {
	Catalog                    BackupCatalog          `json:"catalog"`
	ArchiveUsage               BackupArchiveUsage     `json:"archive_usage"`
	Deliveries                 []BackupDeliveryStatus `json:"deliveries"`
	LastAttempt                *BackupDeliveryEntry   `json:"last_delivery_attempt,omitempty"`
	LastDelivered              *BackupDeliveryEntry   `json:"last_delivered,omitempty"`
	PartialDeliveryObservation bool                   `json:"partial_delivery_observation"`
}

func laterDeliveryAttempt(a, b *BackupDeliveryEntry) bool {
	return a != nil && a.Start != nil && (b == nil ||
		a.Start.CreatedAt.After(b.Start.CreatedAt) ||
		(a.Start.CreatedAt.Equal(b.Start.CreatedAt) && a.ID > b.ID))
}

func laterDelivered(a, b *BackupDeliveryEntry) bool {
	return a != nil && a.State == DeliveryDelivered && a.Completion != nil &&
		(b == nil || a.Completion.At.After(b.Completion.At) ||
			(a.Completion.At.Equal(b.Completion.At) && a.ID > b.ID))
}

// InspectBackupCatalog reads existing small immutable records and archive
// stat evidence. It does not hash archives, call providers or query PostgreSQL.
// A failed per-backup delivery read makes the overall observation partial.
func InspectBackupCatalog(ctx context.Context, catalog string) (BackupCatalogOverview, error) {
	c, err := ListBackupCatalog(ctx, catalog)
	if err != nil {
		return BackupCatalogOverview{}, err
	}
	out := BackupCatalogOverview{Catalog: c, ArchiveUsage: backupArchiveUsage(c.Entries), Deliveries: []BackupDeliveryStatus{}}
	for _, b := range c.Entries {
		d := BackupDeliveryStatus{BackupID: b.ID}
		list, err := ListBackupDeliveries(ctx, catalog, b.ID)
		if ctx.Err() != nil {
			return BackupCatalogOverview{}, ctx.Err()
		}
		if err != nil {
			d.Failure = backupFailure(err)
			out.PartialDeliveryObservation = true
		} else {
			d.Attempts = len(list.Attempts)
			for _, a := range list.Attempts {
				if a.Start == nil {
					d.UnorderedAttempts++
					out.PartialDeliveryObservation = true
				}
				if a.State == DeliveryRecordInvalid {
					out.PartialDeliveryObservation = true
				}
				if laterDeliveryAttempt(&a, d.LastAttempt) {
					d.LastAttempt = &a
				}
				if laterDelivered(&a, d.LastDelivered) {
					d.LastDelivered = &a
				}
			}
		}
		if laterDeliveryAttempt(d.LastAttempt, out.LastAttempt) {
			out.LastAttempt = d.LastAttempt
		}
		if laterDelivered(d.LastDelivered, out.LastDelivered) {
			out.LastDelivered = d.LastDelivered
		}
		out.Deliveries = append(out.Deliveries, d)
	}
	return out, nil
}

// BackupRetentionSelection describes explicit maximums, not defaults.
// OlderThan is an absolute completion-time cutoff, exclusive. MaxArtifacts
// is a maximum count of observed, size-matching completed archives (zero is
// an explicit selection). Either criterion can select a candidate; omitted
// criteria select nothing. Other/unknown artifacts require separate review.
type BackupRetentionSelection struct {
	OlderThan    time.Time `json:"older_than,omitzero"`
	MaxArtifacts *int      `json:"max_artifacts,omitempty"`
}

type BackupRetentionCandidate struct {
	ID          string         `json:"id"`
	CompletedAt time.Time      `json:"completed_at"`
	Artifact    BackupArtifact `json:"artifact"`
	OlderThan   bool           `json:"older_than"`
	ExcessCount bool           `json:"excess_count"`
}

// BackupRetentionPreview is a non-destructive point-in-time metadata
// observation, not a verified deletion plan or guaranteed reclaimed space.
// It covers only archive members; all record and delivery history remains
// outside this selection. No policy is installed or executed.
type BackupRetentionPreview struct {
	Selection          BackupRetentionSelection   `json:"selection"`
	Usage              BackupArchiveUsage         `json:"usage"`
	Candidates         []BackupRetentionCandidate `json:"candidates"`
	CandidateBytes     uint64                     `json:"candidate_bytes"`
	RemainingCompleted int                        `json:"remaining_completed"`
}

func PreviewBackupRetention(ctx context.Context, catalog string, selection BackupRetentionSelection) (BackupRetentionPreview, error) {
	if selection.MaxArtifacts != nil && *selection.MaxArtifacts < 0 {
		return BackupRetentionPreview{}, errors.New("maximum backup artifact count must be nonnegative")
	}
	c, err := ListBackupCatalog(ctx, catalog)
	if err != nil {
		return BackupRetentionPreview{}, err
	}
	out := BackupRetentionPreview{Selection: selection, Usage: backupArchiveUsage(c.Entries), Candidates: []BackupRetentionCandidate{}}
	var completed []BackupEntry
	for _, e := range c.Entries {
		if completedArchiveCandidate(e) {
			completed = append(completed, e)
		}
	}
	sort.Slice(completed, func(i, j int) bool {
		a, b := completed[i], completed[j]
		if a.Completion.At.Equal(b.Completion.At) {
			return a.ID > b.ID
		}
		return a.Completion.At.After(b.Completion.At)
	})
	for i, e := range completed {
		if err := ctx.Err(); err != nil {
			return BackupRetentionPreview{}, err
		}
		age := !selection.OlderThan.IsZero() && e.Completion.At.Before(selection.OlderThan)
		count := selection.MaxArtifacts != nil && i >= *selection.MaxArtifacts
		if age || count {
			out.Candidates = append(out.Candidates, BackupRetentionCandidate{ID: e.ID, CompletedAt: e.Completion.At, Artifact: *e.Completion.Artifact, OlderThan: age, ExcessCount: count})
			out.CandidateBytes += *e.ObservedBytes
		}
	}
	out.RemainingCompleted = len(completed) - len(out.Candidates)
	return out, nil
}
