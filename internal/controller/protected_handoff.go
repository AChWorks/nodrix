package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type HandoffStatus struct {
	Intent      protocol.HandoffIntent   `json:"intent"`
	State       string                   `json:"state"`
	CreatedAt   time.Time                `json:"created_at"`
	PublishedAt *time.Time               `json:"published_at,omitempty"`
	ReceivedAt  *time.Time               `json:"received_at,omitempty"`
	CanceledAt  *time.Time               `json:"canceled_at,omitempty"`
	Receipt     *protocol.HandoffReceipt `json:"receipt,omitempty"`
}
type handoffRecord struct {
	HandoffStatus
	envelope *protocol.HandoffEnvelope
}

const handoffColumns = "id,sender,recipient,writer_generation,intent,created_at,published_at,received_at,canceled_at,coalesce(recipient_key_sha256,''),ciphertext,coalesce(envelope_sha256,'')"

func scanHandoff(row pgx.Row) (out handoffRecord, err error) {
	var id, sender, recipient, writer, key, digest string
	var ciphertext, raw []byte
	if err = row.Scan(&id, &sender, &recipient, &writer, &raw, &out.CreatedAt, &out.PublishedAt, &out.ReceivedAt, &out.CanceledAt, &key, &ciphertext, &digest); err != nil {
		return out, err
	}
	bad := func() (handoffRecord, error) {
		return handoffRecord{}, diagnostic.Known("handoff.read", "integrity", errors.New("invalid retained protected transfer record"))
	}
	if json.Unmarshal(raw, &out.Intent) != nil || out.Intent.Validate() != nil || out.Intent.ID != id || out.Intent.Sender != sender || out.Intent.Recipient != recipient || out.Intent.WriterGeneration != writer {
		return bad()
	}
	out.State = "waiting_source"
	if out.PublishedAt == nil {
		if out.ReceivedAt != nil || key != "" || digest != "" || len(ciphertext) != 0 {
			return bad()
		}
		if out.CanceledAt != nil {
			out.State = "canceled"
		}
		return out, nil
	}
	binding := protocol.HandoffBinding{Intent: out.Intent, RecipientKeySHA256: key}
	receipt := protocol.HandoffReceipt{Binding: binding, EnvelopeSHA256: digest}
	if receipt.Validate() != nil {
		return bad()
	}
	if out.ReceivedAt != nil {
		if len(ciphertext) != 0 {
			return bad()
		}
		out.Receipt = &receipt
		out.State = "received"
		return out, nil
	}
	if out.CanceledAt != nil {
		if len(ciphertext) != 0 {
			return bad()
		}
		// The recipient may have obtained the ciphertext before
		// cancellation. Keep the exact receipt identity for a late ACK.
		out.State = "canceled_delivery_unconfirmed"
		return out, nil
	}
	envelope := protocol.HandoffEnvelope{Binding: binding, Ciphertext: ciphertext}
	if envelope.Validate() != nil || envelope.Fingerprint() != digest {
		return bad()
	}
	out.envelope = &envelope
	out.State = "waiting_recipient"
	return out, nil
}
func (s *Store) lockHandoffWriter(ctx context.Context, tx pgx.Tx) error {
	var active bool
	if err := tx.QueryRow(ctx, "SELECT writer_generation=$1 FROM controller_identity WHERE singleton FOR SHARE", s.writerGeneration).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrDenied
	}
	return requireDurableCommit(ctx, tx)
}
func (s *Store) lockHandoffParticipants(ctx context.Context, tx pgx.Tx, selection protocol.HandoffSelection) error {
	nodes := []string{selection.Sender, selection.Recipient}
	sort.Strings(nodes)
	for _, node := range nodes {
		if err := s.lockActiveNode(ctx, tx, node); err != nil {
			return err
		}
	}
	return nil
}
func (s *Store) PrepareHandoff(ctx context.Context, selection protocol.HandoffSelection, actor string) (HandoffStatus, error) {
	intent := protocol.HandoffIntent{HandoffSelection: selection, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor}
	if err := intent.Validate(); err != nil {
		return HandoffStatus{}, diagnostic.Known("handoff.selection", "validation", err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return HandoffStatus{}, err
	}
	defer tx.Rollback(ctx)
	if err = s.lockHandoffWriter(ctx, tx); err != nil {
		return HandoffStatus{}, err
	}
	if err = s.lockHandoffParticipants(ctx, tx, selection); err != nil {
		return HandoffStatus{}, err
	}
	status, err := prepareHandoffTx(ctx, tx, intent)
	if err != nil {
		return HandoffStatus{}, err
	}
	return status, tx.Commit(ctx)
}

// Caller holds the existing writer/participant locks. Pairing creator
// admission and the same protected transfer can commit atomically.
func prepareHandoffTx(ctx context.Context, tx pgx.Tx, intent protocol.HandoffIntent) (HandoffStatus, error) {
	if err := intent.Validate(); err != nil {
		return HandoffStatus{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO protected_handoffs(id,sender,recipient,writer_generation,intent) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, intent.ID, intent.Sender, intent.Recipient, intent.WriterGeneration, intent); err != nil {
		return HandoffStatus{}, err
	}
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", intent.ID))
	if err != nil {
		return HandoffStatus{}, err
	}
	if r.Intent != intent {
		return HandoffStatus{}, ErrConflict
	}
	return r.HandoffStatus, nil
}

func (s *Store) HandoffStatus(ctx context.Context, id string) (HandoffStatus, error) {
	if !protocol.ValidID(id) {
		return HandoffStatus{}, catalogInvalid("handoff")
	}
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		return HandoffStatus{}, err
	}
	defer tx.Rollback(ctx)
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", id))
	if err != nil {
		return HandoffStatus{}, err
	}
	if r.ReceivedAt == nil && r.CanceledAt == nil {
		switch {
		case r.Intent.WriterGeneration != s.writerGeneration || r.Intent.Epoch != s.epoch:
			r.State = "retired_writer"
		default:
			var active bool
			var key []byte
			err = tx.QueryRow(ctx, `SELECT a.enrolled AND NOT a.revoked AND a.writer_generation=$3 AND b.enrolled AND NOT b.revoked AND b.writer_generation=$3,CASE WHEN b.handoff_key_writer=$3 THEN b.handoff_public_key END FROM nodes a,nodes b WHERE a.id=$1 AND b.id=$2`, r.Intent.Sender, r.Intent.Recipient, s.writerGeneration).Scan(&active, &key)
			if err != nil {
				return HandoffStatus{}, err
			}
			switch {
			case !active:
				r.State = "participant_unavailable"
			case len(key) == 0:
				r.State = "waiting_recipient_key"
			case r.envelope != nil && r.envelope.Binding.RecipientKeySHA256 != protocol.Digest(key):
				r.State = "recipient_key_changed"
			}
		}
	}
	return r.HandoffStatus, tx.Commit(ctx)
}
func (s *Store) PollHandoff(ctx context.Context, node string, p protocol.HandoffPoll) (protocol.HandoffPollResult, error) {
	out := protocol.HandoffPollResult{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
	if p.Validate() != nil || p.Node != node || p.Epoch != s.epoch || p.WriterGeneration != s.writerGeneration {
		return out, ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if err = s.lockHandoffWriter(ctx, tx); err != nil {
		return out, err
	}
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return out, err
	}
	// Only the current authenticated node can advertise its own key.
	// Re-registration under another writer does not inherit an old key.
	if _, err = tx.Exec(ctx, "UPDATE nodes SET handoff_public_key=$2,handoff_key_writer=$3 WHERE id=$1 AND (handoff_public_key IS DISTINCT FROM $2 OR handoff_key_writer IS DISTINCT FROM $3)", node, p.PublicKey, s.writerGeneration); err != nil {
		return out, err
	}
	var id string
	var recipientKey []byte
	// No inventory-wide payload response. Each opportunity selects one
	// record after the last attempted ID, wrapping at the end of a scan.
	err = tx.QueryRow(ctx, `SELECT h.id,b.handoff_public_key FROM protected_handoffs h
 JOIN nodes a ON a.id=h.sender JOIN nodes b ON b.id=h.recipient
 WHERE h.writer_generation=$1 AND h.received_at IS NULL AND h.canceled_at IS NULL AND h.id>$2
 AND a.enrolled AND NOT a.revoked AND a.writer_generation=$1
 AND b.enrolled AND NOT b.revoked AND b.writer_generation=$1
 AND b.handoff_public_key IS NOT NULL AND b.handoff_key_writer=$1
 AND ($5::boolean OR NOT (h.intent ? 'recovery_original_id'))
 AND ((h.sender=$3 AND h.published_at IS NULL) OR (h.recipient=$3 AND h.published_at IS NOT NULL AND h.recipient_key_sha256=$4))
 ORDER BY h.id LIMIT 1 FOR UPDATE OF h`, s.writerGeneration, p.After, node, protocol.Digest(p.PublicKey), p.WriterRecovery).Scan(&id, &recipientKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, tx.Commit(ctx)
	}
	if err != nil {
		return out, err
	}
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", id))
	if err != nil {
		return out, err
	}
	if r.Intent.Epoch != s.epoch || r.Intent.WriterGeneration != s.writerGeneration {
		return out, ErrConflict
	}
	// The row selected above is locked until commit; recheck eligibility
	// in case a concurrent update won before the row lock was acquired.
	if r.CanceledAt != nil || r.ReceivedAt != nil ||
		!(r.Intent.Sender == node && r.PublishedAt == nil || r.Intent.Recipient == node && r.envelope != nil) {
		return out, tx.Commit(ctx)
	}
	task := protocol.HandoffTask{Intent: r.Intent, RecipientKey: recipientKey, Envelope: r.envelope}
	if task.Validate() != nil {
		return out, ErrConflict
	}
	out.Task = &task
	return out, tx.Commit(ctx)
}
func (s *Store) PublishHandoff(ctx context.Context, node string, envelope protocol.HandoffEnvelope) error {
	intent := envelope.Binding.Intent
	if envelope.Validate() != nil || intent.Sender != node || intent.Epoch != s.epoch || intent.WriterGeneration != s.writerGeneration {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.lockHandoffWriter(ctx, tx); err != nil {
		return err
	}
	if err = s.lockHandoffParticipants(ctx, tx, intent.HandoffSelection); err != nil {
		return err
	}
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1 FOR UPDATE", intent.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if r.Intent != intent {
		return ErrDenied
	}
	digest := envelope.Fingerprint()
	if r.CanceledAt != nil {
		return ErrConflict
	}
	if r.PublishedAt != nil {
		if r.envelope != nil && r.envelope.Fingerprint() == digest || r.Receipt != nil && r.Receipt.EnvelopeSHA256 == digest {
			return tx.Commit(ctx)
		}
		return ErrConflict
	}
	var public []byte
	if err = tx.QueryRow(ctx, "SELECT CASE WHEN handoff_key_writer=$2 THEN handoff_public_key END FROM nodes WHERE id=$1", intent.Recipient, s.writerGeneration).Scan(&public); err != nil {
		return err
	}
	if !protocol.ValidHandoffPublicKey(public) || protocol.Digest(public) != envelope.Binding.RecipientKeySHA256 {
		return ErrConflict
	}
	if _, err = tx.Exec(ctx, "UPDATE protected_handoffs SET recipient_key_sha256=$2,ciphertext=$3,envelope_sha256=$4,published_at=clock_timestamp() WHERE id=$1", intent.ID, envelope.Binding.RecipientKeySHA256, envelope.Ciphertext, digest); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) AcceptHandoff(ctx context.Context, node string, receipt protocol.HandoffReceipt) error {
	intent := receipt.Binding.Intent
	if receipt.Validate() != nil || intent.Recipient != node || intent.Epoch != s.epoch || intent.WriterGeneration != s.writerGeneration {
		return ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = s.lockHandoffWriter(ctx, tx); err != nil {
		return err
	}
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return err
	}
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1 FOR UPDATE", intent.ID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	if r.Intent != intent {
		return ErrDenied
	}
	if r.Receipt != nil {
		if *r.Receipt == receipt {
			return tx.Commit(ctx)
		}
		return ErrConflict
	}
	if r.CanceledAt != nil {
		var key, digest string
		if r.PublishedAt == nil {
			return ErrConflict
		}
		if err = tx.QueryRow(ctx, "SELECT recipient_key_sha256,envelope_sha256 FROM protected_handoffs WHERE id=$1", intent.ID).Scan(&key, &digest); err != nil {
			return err
		}
		if receipt.Binding.RecipientKeySHA256 != key || receipt.EnvelopeSHA256 != digest {
			return ErrConflict
		}
	} else if r.envelope == nil || r.envelope.Binding != receipt.Binding || r.envelope.Fingerprint() != receipt.EnvelopeSHA256 {
		return ErrConflict
	}
	// ACK means the selected recipient durably published and validated the
	// original native file. It does not assert an import or a tunnel effect.
	// Keep only the exact receipt after delivery; no payload needed centrally.
	if _, err = tx.Exec(ctx, "UPDATE protected_handoffs SET ciphertext=NULL,received_at=clock_timestamp() WHERE id=$1", intent.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Cancel only coordination. Never delete an original file or imply
// that a previously dispatched payload/native effect was rolled back.
func (s *Store) CancelHandoff(ctx context.Context, id string) (HandoffStatus, error) {
	if !protocol.ValidID(id) {
		return HandoffStatus{}, catalogInvalid("handoff")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return HandoffStatus{}, err
	}
	defer tx.Rollback(ctx)
	if err = s.lockHandoffWriter(ctx, tx); err != nil {
		return HandoffStatus{}, err
	}
	r, err := scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1 FOR UPDATE", id))
	if err != nil {
		return HandoffStatus{}, err
	}
	if r.Intent.WriterGeneration != s.writerGeneration {
		return HandoffStatus{}, ErrConflict
	}
	if r.CanceledAt == nil && r.ReceivedAt == nil {
		if _, err = tx.Exec(ctx, "UPDATE protected_handoffs SET canceled_at=clock_timestamp(),ciphertext=NULL WHERE id=$1", id); err != nil {
			return HandoffStatus{}, err
		}
		r, err = scanHandoff(tx.QueryRow(ctx, "SELECT "+handoffColumns+" FROM protected_handoffs WHERE id=$1", id))
		if err != nil {
			return HandoffStatus{}, err
		}
	}
	return r.HandoffStatus, tx.Commit(ctx)
}
func (s *Store) registerHandoffRemote(m *http.ServeMux, timeout time.Duration, auth func(http.ResponseWriter, *http.Request) (string, bool)) {
	handle := func(path string, fn func(context.Context, string, *http.Request) (any, error)) {
		m.HandleFunc("POST /v1/protected-handoffs/"+path, func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()
			r = r.WithContext(ctx)
			node, ok := auth(w, r)
			if !ok {
				return
			}
			out, err := fn(ctx, node, r)
			if err != nil {
				var decodeErr *handoffDecodeError
				if errors.As(err, &decodeErr) {
					s.invalidHandoff(w, r, decodeErr.cause, identityAttrs(node, "", "")...)
				} else {
					s.sendError(w, r, err, identityAttrs(node, "", "")...)
				}
				return
			}
			localapi.JSON(w, 200, out)
		})
	}
	handle("poll", func(ctx context.Context, node string, r *http.Request) (any, error) {
		var v protocol.HandoffPoll
		if err := localapi.Decode(r, &v); err != nil {
			return nil, &handoffDecodeError{err}
		}
		return s.PollHandoff(ctx, node, v)
	})
	handle("publish", func(ctx context.Context, node string, r *http.Request) (any, error) {
		var v protocol.HandoffEnvelope
		if err := localapi.Decode(r, &v); err != nil {
			return nil, &handoffDecodeError{err}
		}
		return map[string]bool{"accepted": true}, s.PublishHandoff(ctx, node, v)
	})
	handle("ack", func(ctx context.Context, node string, r *http.Request) (any, error) {
		var v protocol.HandoffReceipt
		if err := localapi.Decode(r, &v); err != nil {
			return nil, &handoffDecodeError{err}
		}
		return map[string]bool{"accepted": true}, s.AcceptHandoff(ctx, node, v)
	})
}

type handoffDecodeError struct{ cause error }

func (e *handoffDecodeError) Error() string { return "invalid protected handoff document" }
func (s *Store) invalidHandoff(w http.ResponseWriter, r *http.Request, err error, attrs ...any) {
	var envelope *http.MaxBytesError
	if errors.As(err, &envelope) {
		s.failure(w, r, http.StatusRequestEntityTooLarge, diagnostic.Wrap("handoff.decode", err), errors.New("protected handoff exceeds configured request envelope"), attrs...)
		return
	}
	s.invalid(w, r, "handoff.decode", err, "invalid protected handoff document", attrs...)
}
func (s *Store) registerHandoffOwner(m *http.ServeMux, timeout time.Duration, owner func(uint32) bool) {
	m.HandleFunc("POST /v1/protected-handoffs", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		actor, err := localCreationActor(ctx, owner)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		var v protocol.HandoffSelection
		if err := localapi.Decode(r, &v); err != nil {
			s.invalidHandoff(w, r, err)
			return
		}
		out, err := s.PrepareHandoff(ctx, v, actor)
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("POST /v1/protected-handoffs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if _, err := localCreationActor(ctx, owner); err != nil {
			s.sendError(w, r, err)
			return
		}
		out, err := s.CancelHandoff(ctx, r.PathValue("id"))
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, 404, err, errors.New("unknown protected transfer"))
			return
		}
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, out)
	})
	m.HandleFunc("GET /v1/protected-handoffs/{id}", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if _, err := localCreationActor(ctx, owner); err != nil {
			s.sendError(w, r, err)
			return
		}
		out, err := s.HandoffStatus(ctx, r.PathValue("id"))
		if errors.Is(err, pgx.ErrNoRows) {
			s.failure(w, r, 404, err, errors.New("unknown protected transfer"))
			return
		}
		if err != nil {
			s.sendError(w, r, err)
			return
		}
		localapi.JSON(w, 200, out)
	})
}
