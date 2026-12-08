package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type AgentUpdateStatus struct {
	Request         protocol.AgentUpdateRequest     `json:"request"`
	NativeOperation string                          `json:"native_operation"`
	State           string                          `json:"state"`
	CreatedAt       time.Time                       `json:"created_at"`
	DispatchedAt    *time.Time                      `json:"dispatched_at,omitempty"`
	FinishedAt      *time.Time                      `json:"finished_at,omitempty"`
	Report          *protocol.AgentUpdateReport     `json:"report,omitempty"`
	Reconnect       *protocol.AgentRuntimeIdentity  `json:"reconnect,omitempty"`
	ReconnectKind   string                          `json:"reconnect_kind,omitempty"`
	Resolution      *protocol.AgentUpdateResolution `json:"resolution,omitempty"`
}

const agentUpdateColumns = "id,node,writer_generation,fingerprint,request,created_at,dispatched_at,finished_at,report,reconnect,coalesce(reconnect_kind,''),resolution"

func scanAgentUpdate(row pgx.Row) (out AgentUpdateStatus, err error) {
	var id, node, generation, fingerprint string
	if err = row.Scan(&id, &node, &generation, &fingerprint, &out.Request, &out.CreatedAt, &out.DispatchedAt, &out.FinishedAt, &out.Report, &out.Reconnect, &out.ReconnectKind, &out.Resolution); err != nil {
		return out, err
	}
	if out.Request.Validate() != nil || out.Request.ID != id || out.Request.Node != node || out.Request.WriterGeneration != generation || out.Request.Fingerprint() != fingerprint || (out.Report != nil && out.Report.ValidateFor(out.Request) != nil) {
		return out, diagnostic.Known("agent_update.read", "integrity", errors.New("invalid retained Agent update evidence"))
	}
	out.NativeOperation = out.Request.NativeOperation()
	out.State = "queued"
	if out.DispatchedAt != nil {
		out.State = "dispatched"
	}
	if out.Report != nil {
		out.State = out.Report.Phase
		if out.State == protocol.UpdateActivated {
			out.State = "activated_waiting_reconnect"
		}
	}
	if out.Resolution != nil {
		if out.Resolution.ValidateFor(out.Request) != nil || out.FinishedAt == nil || out.DispatchedAt == nil ||
			out.Reconnect != nil || out.ReconnectKind != "" {
			return out, diagnostic.Known("agent_update.read", "integrity", errors.New("invalid local resolution evidence"))
		}
		out.State = "resolved_locally_unverified"
		return out, nil
	}
	if out.FinishedAt != nil {
		switch {
		case out.Report != nil && out.Report.Phase == protocol.UpdateRejected && out.Reconnect == nil && out.ReconnectKind == "":
			out.State = "rejected"
		case out.Report != nil && out.ReconnectKind != "" && out.Report.Reconnect(out.Request, out.Reconnect) == out.ReconnectKind:
			out.State = "verified"
		default:
			return out, diagnostic.Known("agent_update.read", "integrity", errors.New("invalid terminal Agent update evidence"))
		}
	}
	return out, nil
}

func (s *Store) AgentUpdate(ctx context.Context, id string) (AgentUpdateStatus, error) {
	out, err := scanAgentUpdate(s.db.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1", id))
	if err == nil && out.FinishedAt == nil && out.Request.WriterGeneration != s.writerGeneration {
		out.State = "retired_writer"
	}
	return out, diagnostic.Wrap("agent_update.read", err)
}

func (s *Store) EnqueueAgentUpdate(ctx context.Context, selection protocol.AgentUpdateSelection, actor string) (AgentUpdateStatus, error) {
	req := protocol.AgentUpdateRequest{AgentUpdateSelection: selection, Version: protocol.Version, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Actor: actor}
	var out AgentUpdateStatus
	if err := req.Validate(); err != nil {
		return out, diagnostic.Known("agent_update.enqueue", "validation", err)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, diagnostic.Wrap("agent_update.begin", err)
	}
	defer tx.Rollback(ctx)
	if err = s.lockActiveNode(ctx, tx, req.Node); err != nil {
		return out, diagnostic.Wrap("agent_update.lock_node", err)
	}
	// The result is a privileged-effect admission token. Do not dispatch
	// a request that the Controller has not durably admitted.
	if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
		return out, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO agent_updates(id,node,writer_generation,request,fingerprint)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING`, req.ID, req.Node, req.WriterGeneration, raw, req.Fingerprint()); err != nil {
		return out, diagnostic.Wrap("agent_update.enqueue", err)
	}
	out, err = scanAgentUpdate(tx.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1", req.ID))
	if err != nil {
		return out, err
	}
	if out.Request != req {
		return AgentUpdateStatus{}, diagnostic.Known("agent_update.identity", "conflict", ErrConflict)
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return AgentUpdateStatus{}, err
	}
	return out, diagnostic.Wrap("agent_update.commit", tx.Commit(ctx))
}

// ExchangeAgentUpdate is called only on the authenticated enrolled node
// channel. The existing per-node writer lock also serializes revocation.
// Receipt admission is independent of ordinary resource operations.
func (s *Store) ExchangeAgentUpdate(ctx context.Context, node string, x protocol.AgentUpdateExchange) (protocol.AgentUpdateReply, error) {
	out := protocol.AgentUpdateReply{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration}
	if x.Validate() != nil || x.Node != node || x.Epoch != s.epoch || x.WriterGeneration != s.writerGeneration {
		return out, diagnostic.Known("agent_update.exchange_identity", "denied", ErrDenied)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return out, err
	}
	if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
		return out, err
	}
	{
		operation := ""
		if x.Report != nil {
			operation = x.Report.Operation
		} else {
			operation = x.Resolution.Operation
		}
		saved, e := scanAgentUpdate(tx.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1 AND node=$2 AND writer_generation=$3 FOR UPDATE", operation, node, s.writerGeneration))
		if errors.Is(e, pgx.ErrNoRows) {
			return out, diagnostic.Known("agent_update.report_scope", "denied", ErrDenied)
		}
		if e != nil {
			return out, e
		}
		if saved.DispatchedAt == nil || saved.Request.Epoch != s.epoch {
			return out, diagnostic.Known("agent_update.report_identity", "conflict", ErrConflict)
		}
		if x.Resolution != nil {
			if e = x.Resolution.ValidateFor(saved.Request); e != nil {
				return out, diagnostic.Known("agent_update.resolution_identity", "conflict", ErrConflict)
			}
			if saved.FinishedAt != nil {
				if saved.Resolution == nil || !saved.Resolution.Equal(*x.Resolution) {
					return out, diagnostic.Known("agent_update.terminal_resolution", "conflict", ErrConflict)
				}
			} else {
				raw, _ := json.Marshal(x.Resolution)
				if _, e = tx.Exec(ctx, "UPDATE agent_updates SET resolution=$2,finished_at=now() WHERE id=$1", saved.Request.ID, raw); e != nil {
					return out, diagnostic.Wrap("agent_update.accept_resolution", e)
				}
			}
			return out, diagnostic.Wrap("agent_update.resolution_commit", tx.Commit(ctx))
		}
		if e = x.Report.ValidateFor(saved.Request); e != nil {
			return out, diagnostic.Known("agent_update.report_identity", "conflict", ErrConflict)
		}
		if saved.FinishedAt != nil {
			// Lost acknowledgements can be retried; terminal historical
			// evidence is never rewritten by a later process incarnation.
			a, _ := json.Marshal(saved.Report)
			b, _ := json.Marshal(x.Report)
			if string(a) != string(b) {
				return out, diagnostic.Known("agent_update.terminal_report", "conflict", ErrConflict)
			}
		} else {
			// A rejected report means no native invocation was admitted.
			// It cannot retire an operation with a previously reported intent.
			if saved.Report != nil && x.Report.Phase == protocol.UpdateRejected && saved.Report.Phase != protocol.UpdateRejected {
				return out, diagnostic.Known("agent_update.report_transition", "conflict", ErrConflict)
			}
			if saved.Report != nil && saved.Report.Phase == protocol.UpdateActivated {
				if x.Report.Phase != protocol.UpdateActivated || *saved.Report.Activated != *x.Report.Activated {
					return out, diagnostic.Known("agent_update.activation_receipt", "conflict", ErrConflict)
				}
			}
			raw, _ := json.Marshal(x.Report)
			kind := x.Report.Reconnect(saved.Request, x.Runtime)
			var reconnect []byte
			if kind != "" {
				reconnect, _ = json.Marshal(x.Runtime)
			}
			terminal := kind != "" || x.Report.Phase == protocol.UpdateRejected
			if _, err = tx.Exec(ctx, `UPDATE agent_updates SET report=$2,reconnect=$3,reconnect_kind=NULLIF($4,''),
 finished_at=CASE WHEN $5 THEN now() END WHERE id=$1`, saved.Request.ID, raw, reconnect, kind, terminal); err != nil {
				return out, diagnostic.Wrap("agent_update.accept_report", err)
			}
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return protocol.AgentUpdateReply{}, diagnostic.Wrap("agent_update.exchange_commit", err)
	}
	return out, nil
}

// Called inside the ordinary authenticated poll's existing node writer
// transaction. Idle Agents use only the indexed pending-head lookup.
func (s *Store) pollAgentUpdate(ctx context.Context, tx pgx.Tx, node string) (*protocol.AgentUpdateRequest, error) {
	var request protocol.AgentUpdateRequest
	var fingerprint, id string
	var dispatched *time.Time
	err := tx.QueryRow(ctx, `SELECT request,fingerprint,id,dispatched_at FROM agent_updates WHERE node=$1 AND writer_generation=$2
 AND finished_at IS NULL ORDER BY seq LIMIT 1 FOR UPDATE`, node, s.writerGeneration).Scan(&request, &fingerprint, &id, &dispatched)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, diagnostic.Wrap("agent_update.next", err)
	}
	if err == nil {
		if request.Validate() != nil || request.ID != id || request.Fingerprint() != fingerprint || request.Node != node || request.Epoch != s.epoch || request.WriterGeneration != s.writerGeneration {
			return nil, diagnostic.Known("agent_update.next", "integrity", errors.New("invalid retained update scope"))
		}
		if _, err = tx.Exec(ctx, "SET LOCAL synchronous_commit=on"); err != nil {
			return nil, err
		}
		if dispatched == nil {
			if _, err = tx.Exec(ctx, "UPDATE agent_updates SET dispatched_at=now() WHERE id=$1", request.ID); err != nil {
				return nil, err
			}
		}
		return &request, nil
	}
	return nil, nil
}
