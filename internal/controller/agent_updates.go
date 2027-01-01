package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type AgentUpdateStatus struct {
	CancelledAt               *time.Time                      `json:"cancelled_at,omitempty"`
	Request                   protocol.AgentUpdateRequest     `json:"request"`
	NativeOperation           string                          `json:"native_operation"`
	State                     string                          `json:"state"`
	CreatedAt                 time.Time                       `json:"created_at"`
	DispatchedAt              *time.Time                      `json:"dispatched_at,omitempty"`
	FinishedAt                *time.Time                      `json:"finished_at,omitempty"`
	Report                    *protocol.AgentUpdateReport     `json:"report,omitempty"`
	Reconnect                 *protocol.AgentRuntimeIdentity  `json:"reconnect,omitempty"`
	ReconnectKind             string                          `json:"reconnect_kind,omitempty"`
	ReconnectManagementSHA256 string                          `json:"reconnect_management_sha256,omitempty"`
	ReconnectTelemetrySHA256  string                          `json:"reconnect_telemetry_sha256,omitempty"`
	Resolution                *protocol.AgentUpdateResolution `json:"resolution,omitempty"`
}

const agentUpdateColumns = "id,node,writer_generation,fingerprint,request,created_at,dispatched_at,finished_at,report,reconnect,coalesce(reconnect_kind,''),resolution,coalesce(reconnect_management_sha256,''),coalesce(reconnect_telemetry_sha256,''),cancelled_at"

func scanAgentUpdate(row pgx.Row) (out AgentUpdateStatus, err error) {
	var id, node, generation, fingerprint string
	if err = row.Scan(&id, &node, &generation, &fingerprint, &out.Request, &out.CreatedAt, &out.DispatchedAt, &out.FinishedAt, &out.Report, &out.Reconnect, &out.ReconnectKind, &out.Resolution, &out.ReconnectManagementSHA256, &out.ReconnectTelemetrySHA256, &out.CancelledAt); err != nil {
		return out, err
	}
	if out.Request.Validate() != nil || out.Request.ID != id || out.Request.Node != node || out.Request.WriterGeneration != generation || out.Request.Fingerprint() != fingerprint || (out.Report != nil && out.Report.ValidateFor(out.Request) != nil) {
		return out, diagnostic.Known("agent_update.read", "integrity", errors.New("invalid retained Agent update evidence"))
	}
	out.NativeOperation = out.Request.NativeOperation()
	if out.CancelledAt != nil {
		if (out.Request.ManagementChange == nil && out.Request.TelemetryChange == nil) || out.FinishedAt == nil || !out.FinishedAt.Equal(*out.CancelledAt) ||
			out.DispatchedAt != nil || out.Report != nil || out.Resolution != nil || out.Reconnect != nil ||
			out.ReconnectKind != "" || out.ReconnectManagementSHA256 != "" || out.ReconnectTelemetrySHA256 != "" {
			return out, diagnostic.Known("agent_update.cancelled", "integrity", errors.New("invalid pre-dispatch cancellation evidence"))
		}
		out.State = "cancelled_before_dispatch"
		return out, nil
	}
	out.State = "queued"
	if out.DispatchedAt != nil {
		out.State = "dispatched"
	}
	if out.Report != nil {
		out.State = out.Report.Phase
		if out.State == protocol.UpdateRolledBack {
			out.State = "rollback_waiting_reconnect"
		}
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
		case out.Report != nil && out.ReconnectKind != "" && out.Report.Reconnect(out.Request, out.Reconnect, out.ReconnectManagementSHA256, out.ReconnectTelemetrySHA256) == out.ReconnectKind:
			out.State = "verified"
			if out.Report.Phase == protocol.UpdateRolledBack {
				out.State = "rolled_back"
			}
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
	if selection.ManagementChange != nil || selection.TelemetryChange != nil {
		return AgentUpdateStatus{}, diagnostic.Known("agent_update.selection", "validation", errors.New("select configuration changes through the Controller owner workflow"))
	}
	return s.enqueueAgentMaintenance(ctx, selection, actor)
}

// The Controller owner workflow is a separate admission surface from the
// existing delegated release-update grant. Both use the same durable queue.
func (s *Store) EnqueueManagementPathChange(ctx context.Context, selection protocol.AgentUpdateSelection, actor string) (AgentUpdateStatus, error) {
	if selection.ManagementChange == nil {
		return AgentUpdateStatus{}, diagnostic.Known("management_paths.selection", "validation", errors.New("select a management path change"))
	}
	return s.enqueueAgentMaintenance(ctx, selection, actor)
}

func (s *Store) EnqueueTelemetryChange(ctx context.Context, selection protocol.AgentUpdateSelection, actor string) (AgentUpdateStatus, error) {
	if selection.TelemetryChange == nil {
		return AgentUpdateStatus{}, diagnostic.Known("telemetry.configuration.selection", "validation", ErrBrowseQuery)
	}
	return s.enqueueAgentMaintenance(ctx, selection, actor)
}

func (s *Store) enqueueAgentMaintenance(ctx context.Context, selection protocol.AgentUpdateSelection, actor string) (AgentUpdateStatus, error) {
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
	if req.ManagementChange != nil {
		if err = lockRelayChanges(ctx, tx); err != nil {
			return out, err
		}
	}
	if err = s.lockActiveNode(ctx, tx, req.Node); err != nil {
		return out, diagnostic.Wrap("agent_update.lock_node", err)
	}
	// The result is a privileged-effect admission token. Do not dispatch
	// a request that the Controller has not durably admitted.
	if err = requireReplicatedCommit(ctx, tx); err != nil {
		return out, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return out, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO agent_updates(id,node,writer_generation,request,fingerprint)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING`, req.ID, req.Node, req.WriterGeneration, raw, req.Fingerprint())
	if err != nil {
		return out, diagnostic.Wrap("agent_update.enqueue", err)
	}
	out, err = scanAgentUpdate(tx.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1", req.ID))
	if err != nil {
		return out, err
	}
	if out.Request.Fingerprint() != req.Fingerprint() {
		return AgentUpdateStatus{}, diagnostic.Known("agent_update.identity", "conflict", ErrConflict)
	}
	if tag.RowsAffected() == 1 && req.ManagementChange != nil {
		r, e := s.maintenanceRuntime(ctx, tx, req.Node)
		if e != nil {
			return AgentUpdateStatus{}, e
		}
		c := req.ManagementChange
		if err = s.checkRelayRoute(ctx, tx, c.Desired); err != nil {
			return AgentUpdateStatus{}, err
		}
		if r == nil || !r.ManagementChanges || r.ManagementPaths == nil ||
			r.ManagementPaths.Fingerprint() != c.ExpectedSHA256() || !r.ManagementPaths.SameAuthority(c.Desired) ||
			r.Identity.Artifact != req.Artifact || r.Identity.OS != req.OS || r.Identity.Arch != req.Arch {
			return AgentUpdateStatus{}, diagnostic.Known("management_paths.review", "conflict", ErrConflict)
		}
	}
	if tag.RowsAffected() == 1 && req.TelemetryChange != nil {
		r, e := s.maintenanceRuntime(ctx, tx, req.Node)
		if e != nil {
			return AgentUpdateStatus{}, e
		}
		c := req.TelemetryChange
		if r == nil || !r.TelemetryChanges || r.Telemetry == nil || r.Telemetry.Selection == nil ||
			r.Telemetry.Selection.Fingerprint() != c.Previous.Fingerprint() ||
			r.Identity.Artifact != req.Artifact || r.Identity.OS != req.OS || r.Identity.Arch != req.Arch {
			return AgentUpdateStatus{}, diagnostic.Known("telemetry.configuration.review", "conflict", ErrConflict)
		}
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
	if err = requireReplicatedCommit(ctx, tx); err != nil {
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
			if saved.Report != nil && (saved.Report.Phase == protocol.UpdateActivated || saved.Report.Phase == protocol.UpdateRolledBack) {
				if x.Report.Phase != saved.Report.Phase || *saved.Report.Activated != *x.Report.Activated {
					return out, diagnostic.Known("agent_update.activation_receipt", "conflict", ErrConflict)
				}
			}
			raw, _ := json.Marshal(x.Report)
			managementSHA, telemetrySHA := "", ""
			if saved.Request.ManagementChange != nil || saved.Request.TelemetryChange != nil {
				r, e := s.maintenanceRuntime(ctx, tx, node)
				if e != nil {
					return out, e
				}
				if r != nil && x.Runtime != nil && r.Identity == *x.Runtime {
					if saved.Request.ManagementChange != nil && r.ManagementPaths != nil {
						managementSHA = r.ManagementPaths.Fingerprint()
					}
					if c := saved.Request.TelemetryChange; c != nil && r.Telemetry != nil && r.Telemetry.MatchesSelection(c.Desired) {
						telemetrySHA = r.Telemetry.Selection.Fingerprint()
					}
				}
			}
			kind := x.Report.Reconnect(saved.Request, x.Runtime, managementSHA, telemetrySHA)
			if kind == "" {
				managementSHA, telemetrySHA = "", ""
			}
			var reconnect []byte
			if kind != "" {
				reconnect, _ = json.Marshal(x.Runtime)
			}
			terminal := kind != "" || x.Report.Phase == protocol.UpdateRejected
			if _, err = tx.Exec(ctx, `UPDATE agent_updates SET report=$2,reconnect=$3,reconnect_kind=NULLIF($4,''),
 finished_at=CASE WHEN $5 THEN now() END,reconnect_management_sha256=NULLIF($6,''),reconnect_telemetry_sha256=NULLIF($7,'') WHERE id=$1`, saved.Request.ID, raw, reconnect, kind, terminal, managementSHA, telemetrySHA); err != nil {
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
func (s *Store) pollAgentUpdate(ctx context.Context, tx pgx.Tx, node string, managementChanges, telemetryChanges bool) (*protocol.AgentUpdateRequest, error) {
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
		if (request.ManagementChange != nil && !managementChanges) || (request.TelemetryChange != nil && !telemetryChanges) {
			return nil, nil
		}
		if err = requireReplicatedCommit(ctx, tx); err != nil {
			return nil, err
		}
		if g := request.Guided; g != nil {
			runtime, e := s.maintenanceRuntime(ctx, tx, node)
			if e != nil {
				return nil, e
			}
			// An older peer must never interpret a guided request as an
			// ordinary unguarded update. A dispatched operation can only
			// be reconciled by a peer which understands its receipt.
			supported := runtime != nil && runtime.ReleaseGeneration == g.Generation
			if dispatched != nil && !supported {
				return nil, nil
			}
			if dispatched == nil && (!supported || request.Actor != s.rolloutActor() || runtime.Identity.Artifact != g.Previous || runtime.Identity.OS != request.OS || runtime.Identity.Arch != request.Arch || !slices.Contains(runtime.UpdateSources, request.Source)) {
				report := protocol.AgentUpdateReport{Operation: id, Fingerprint: fingerprint, Phase: protocol.UpdateRejected, Failure: "stale_selection"}
				_, e = tx.Exec(ctx, "UPDATE agent_updates SET report=$2,finished_at=now() WHERE id=$1", id, report)
				return nil, e
			}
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

// The caller holds the existing active-node writer lock. Read the actual
// latest authenticated poll, including its loaded selection, rather than a
// client-supplied route assertion or a cross-host timestamp comparison.
func (s *Store) maintenanceRuntime(ctx context.Context, tx pgx.Tx, node string) (*protocol.AgentRuntimeObservation, error) {
	n := protocol.NodeInventory{Node: node, ControllerWriterGeneration: s.writerGeneration}
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT enrolled,revoked,CASE WHEN contact_generation=$2 AND writer_generation=$2 THEN last_seen END,writer_generation,agent_runtime FROM nodes WHERE id=$1", node, s.writerGeneration).Scan(&n.Enrolled, &n.Revoked, &n.LastSeen, &n.WriterGeneration, &raw)
	if err != nil {
		return nil, err
	}
	return decodeAgentRuntime(n, raw), nil
}

func (s *Store) LatestManagementPathChange(ctx context.Context, node string) (*AgentUpdateStatus, error) {
	return s.latestMaintenance(ctx, node, "request ? 'management_change'")
}
func (s *Store) LatestTelemetryChange(ctx context.Context, node string) (*AgentUpdateStatus, error) {
	return s.latestMaintenance(ctx, node, "request ? 'telemetry_change'")
}

// LatestReleaseUpdate excludes route and collection operations sharing the
// same durable queue. As with AgentUpdate, a retired writer is historical.
func (s *Store) LatestReleaseUpdate(ctx context.Context, node string) (*AgentUpdateStatus, error) {
	return s.latestMaintenance(ctx, node, "NOT (request ? 'management_change' OR request ? 'telemetry_change')")
}

// Predicates are fixed by the typed callers above, never request input.
func (s *Store) latestMaintenance(ctx context.Context, node, predicate string) (*AgentUpdateStatus, error) {
	out, err := scanAgentUpdate(s.db.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE node=$1 AND "+predicate+" ORDER BY seq DESC LIMIT 1", node))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, diagnostic.Wrap("agent_update.configuration_latest", err)
	}
	if out.FinishedAt == nil && out.Request.WriterGeneration != s.writerGeneration {
		out.State = "retired_writer"
	}
	return &out, nil
}

// The owner may cancel an exact queued route change before any dispatch.
// After dispatch the local journal/worker is authoritative; cancellation
// cannot pretend to retract an effect that may already have occurred.
func (s *Store) CancelManagementPathChange(ctx context.Context, node, id string) (AgentUpdateStatus, error) {
	return s.cancelConfigurationChange(ctx, node, id, false)
}
func (s *Store) CancelTelemetryChange(ctx context.Context, node, id string) (AgentUpdateStatus, error) {
	return s.cancelConfigurationChange(ctx, node, id, true)
}
func (s *Store) cancelConfigurationChange(ctx context.Context, node, id string, telemetry bool) (out AgentUpdateStatus, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return out, err
	}
	if err = requireReplicatedCommit(ctx, tx); err != nil {
		return out, err
	}
	out, err = scanAgentUpdate(tx.QueryRow(ctx, "SELECT "+agentUpdateColumns+" FROM agent_updates WHERE id=$1 AND node=$2 AND writer_generation=$3 FOR UPDATE", id, node, s.writerGeneration))
	if err != nil {
		return out, err
	}
	if (telemetry && out.Request.TelemetryChange == nil) || (!telemetry && out.Request.ManagementChange == nil) || out.DispatchedAt != nil || (out.FinishedAt != nil && out.CancelledAt == nil) {
		return out, diagnostic.Known("agent_update.configuration_cancel", "conflict", ErrConflict)
	}
	if out.CancelledAt == nil {
		out, err = scanAgentUpdate(tx.QueryRow(ctx, "UPDATE agent_updates SET cancelled_at=now(),finished_at=now() WHERE id=$1 RETURNING "+agentUpdateColumns, id))
		if err != nil {
			return out, err
		}
	}
	if err = s.checkHumanRequest(ctx, tx); err != nil {
		return out, err
	}
	return out, diagnostic.Wrap("agent_update.configuration_cancel_commit", tx.Commit(ctx))
}
