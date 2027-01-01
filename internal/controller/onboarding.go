package controller

import (
	"context"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// RegistrationObservation reconciles the exact independently selected
// registration, including after expiry or a lost admission result. It
// never renews a join, returns stored digests, or revives a revoked node.
type RegistrationObservation struct {
	Node  string `json:"node"`
	State string `json:"state"` // absent, pending, pending_expired, enrolled, revoked, conflict
}

func (s *Store) ObserveRegistration(ctx context.Context, epoch string, r protocol.NodeRegistration) (RegistrationObservation, error) {
	return s.observeRegistrationFrom(ctx, s.db, epoch, r)
}

// ObserveEnrollment binds the latest authenticated runtime to the exact
// registration and database clock in one snapshot. A join alone does not
// establish which Agent is running.
func (s *Store) ObserveEnrollment(ctx context.Context, epoch string, r protocol.NodeRegistration) (RegistrationObservation, protocol.NodeInventory, time.Time, error) {
	var inv protocol.NodeInventory
	tx, at, err := beginBrowse(ctx, s)
	if err != nil {
		return RegistrationObservation{}, inv, at, err
	}
	defer tx.Rollback(ctx)
	observed, err := s.observeRegistrationFrom(ctx, tx, epoch, r)
	if err == nil && observed.State == "enrolled" {
		inv, err = s.inventoryFrom(ctx, tx, r.Node)
	}
	return observed, inv, at, err
}

func (s *Store) observeRegistrationFrom(ctx context.Context, reader rowReader, epoch string, r protocol.NodeRegistration) (RegistrationObservation, error) {
	out := RegistrationObservation{Node: r.Node}
	if s.epoch != epoch {
		return out, diagnostic.Known("register.observe_epoch", "conflict", ErrConflict)
	}
	expiry, err := registrationIdentity(r)
	if err != nil {
		return out, err
	}
	// One statement snapshot, including the currently selected writer.
	// Compare the complete registration exactly as Register does; use
	// database time for pending expiry (the Join admission clock).
	var active bool
	var state string
	err = reader.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$5),
 COALESCE((SELECT CASE
 WHEN certificate<>$2 OR join_digest<>$3 OR join_expires IS DISTINCT FROM $4 OR writer_generation<>$5 THEN 'conflict'
 WHEN revoked THEN 'revoked'
 WHEN enrolled THEN 'enrolled'
 WHEN join_expires<=now() THEN 'pending_expired'
 ELSE 'pending' END FROM nodes WHERE id=$1), 'absent')`,
		r.Node, r.CertificateSHA256, r.JoinSHA256, expiry.Deadline(), s.writerGeneration).Scan(&active, &state)
	if err != nil {
		return out, diagnostic.Wrap("register.observe", err)
	}
	if !active {
		return out, diagnostic.Known("register.writer_generation", "denied", ErrDenied)
	}
	out.State = state
	return out, nil
}

// VerifyOnboardingController checks the selected epoch and current
// writer before an explicitly selected remote bootstrap action. No
// transaction is held across remote I/O.
func (s *Store) VerifyOnboardingController(ctx context.Context, epoch string) error {
	if s.epoch != epoch {
		return diagnostic.Known("register.observe_epoch", "conflict", ErrConflict)
	}
	var active bool
	err := s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM controller_identity WHERE singleton AND writer_generation=$1)", s.writerGeneration).Scan(&active)
	if err != nil {
		return diagnostic.Wrap("register.observe_writer", err)
	}
	if !active {
		return diagnostic.Known("register.writer_generation", "denied", ErrDenied)
	}
	return nil
}
