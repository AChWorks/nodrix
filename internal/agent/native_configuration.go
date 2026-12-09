package agent

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func validateSnapshotPlan(p engine.NativeCertificatePlan, c protocol.Command, target protocol.Resource) error {
	if c.ConfigurationApplication != nil {
		return p.ValidateConfigurationFor(c.Resource, target, c.Fingerprint())
	}
	return p.ValidateFor(c.Resource, target, c.Fingerprint())
}
func matchesSnapshotRecovery(c, old protocol.Command, source string) bool {
	r := c.SnapshotRecovery()
	if r == nil || r.Fingerprint != old.Fingerprint() || r.OperationID != old.ID || r.Source != source {
		return false
	}
	if old.ConfigurationApplication != nil {
		return c.ConfigurationRecovery != nil && sameSpec(mustJSON(old.ConfigurationApplication.Target), c.ConfigurationRecovery.Target)
	}
	return old.CertificateApplication != nil && c.CertificateRecovery != nil
}

// Retire only this resource's superseded claims after the exact selected
// terminal snapshot has been verified. The old and new sets survive an
// uncertain or interrupted effect.
func finishConfigurationClaims(ctx context.Context, tx *sql.Tx, v protocol.Resource, claims []string) error {
	reason, err := reserveInstanceClaimKeys(ctx, tx, v, claims, true)
	if err != nil {
		return err
	}
	if reason != "" {
		return errors.New(reason)
	}
	rows, err := tx.QueryContext(ctx, "SELECT key FROM claims WHERE resource=?", v.Key())
	if err != nil {
		return err
	}
	var remove []string
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			rows.Close()
			return err
		}
		if !slices.Contains(claims, key) {
			remove = append(remove, key)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, key := range remove {
		if _, err = tx.ExecContext(ctx, "DELETE FROM claims WHERE resource=? AND key=?", v.Key(), key); err != nil {
			return err
		}
	}
	return nil
}
