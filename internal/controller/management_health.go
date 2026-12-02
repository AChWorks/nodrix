package controller

import (
	"context"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// ReadManagementHealth is internal, advisory and read-only. Use the
// existing authoritative join/poll contact record, not telemetry receipt
// time or a second heartbeat. A single SQL statement binds the contact
// evidence to the database wall clock without management writer locks.
func (s *Store) ReadManagementHealth(ctx context.Context, node string, maxAge time.Duration) (evidence.ManagementHealth, error) {
	if !protocol.ValidID(node) || maxAge <= 0 {
		return evidence.ManagementHealth{}, diagnostic.Known("management_health.validate", "validation", errors.New("valid node and positive freshness policy required"))
	}
	inv := protocol.NodeInventory{Node: node}
	var now time.Time
	if err := s.db.QueryRow(ctx, "SELECT enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END,clock_timestamp() FROM nodes WHERE id=$1", node, s.writerGeneration).Scan(&inv.Enrolled, &inv.Revoked, &inv.LastSeen, &now); err != nil {
		return evidence.ManagementHealth{}, diagnostic.Wrap("management_health.read_contact", err)
	}
	return evidence.AssessManagementContact(inv, s.epoch, now, maxAge)
}
