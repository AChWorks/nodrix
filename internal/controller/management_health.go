package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ReadManagementHealth is internal, advisory and read-only. Use the
// existing authoritative join/poll contact record, not telemetry receipt
// time or a second heartbeat. A single SQL statement binds the contact
// evidence to the database wall clock without management writer locks.
// The grouped fleet/read filter mirrors AssessManagementContact. The
// caller supplies the same writer and snapshot instant/cutoff; a future
// timestamp, missing current-writer evidence or no contact is unknown.
// Administrative enrollment/revocation precedes any freshness result.
func managementContactStateSQL(writer, at, cutoff string) string {
	// All placeholders are fixed internal SQL parameter names.
	return fmt.Sprintf(`CASE WHEN revoked THEN 'revoked'
 WHEN NOT enrolled THEN 'not_enrolled'
 WHEN writer_generation<>%[1]s OR contact_generation<>%[1]s OR last_seen IS NULL
 OR last_seen='0001-01-01 00:00:00+00'::timestamptz OR last_seen>%[2]s THEN 'unknown'
 WHEN last_seen<%[3]s THEN 'stale' ELSE 'recent' END`, writer, at, cutoff)
}

const managementContactColumns = "enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END"

func (s *Store) ReadManagementHealth(ctx context.Context, node string, maxAge time.Duration) (evidence.ManagementHealth, error) {
	if !protocol.ValidID(node) || maxAge <= 0 {
		return evidence.ManagementHealth{}, diagnostic.Known("management_health.validate", "validation", errors.New("valid node and positive freshness policy required"))
	}
	inv := protocol.NodeInventory{Node: node}
	var now time.Time
	if err := s.db.QueryRow(ctx, "SELECT "+managementContactColumns+",clock_timestamp() FROM nodes WHERE id=$1", node, s.writerGeneration).Scan(&inv.Enrolled, &inv.Revoked, &inv.LastSeen, &now); err != nil {
		return evidence.ManagementHealth{}, diagnostic.Wrap("management_health.read_contact", err)
	}
	return evidence.AssessManagementContact(inv, s.epoch, now, maxAge)
}

// Use the same existing management-contact evidence within a caller's
// coherent read-only snapshot, without inferring data-plane state.
func (s *Store) readManagementHealthFrom(ctx context.Context, reader rowReader, node string, now time.Time, maxAge time.Duration) (evidence.ManagementHealth, error) {
	inv := protocol.NodeInventory{Node: node}
	if err := reader.QueryRow(ctx, "SELECT "+managementContactColumns+" FROM nodes WHERE id=$1", node, s.writerGeneration).Scan(&inv.Enrolled, &inv.Revoked, &inv.LastSeen); err != nil {
		return evidence.ManagementHealth{}, diagnostic.Wrap("management_health.read_contact", err)
	}
	return evidence.AssessManagementContact(inv, s.epoch, now, maxAge)
}
