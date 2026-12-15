package agent

import (
	"context"
	"errors"
	"log/slog"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type agentUpdateTicket struct {
	Request             protocol.AgentUpdateRequest
	Runtime             *protocol.AgentRuntimeIdentity
	ManagementPaths     *protocol.ManagementPathSelection
	Telemetry           *protocol.TelemetryConfiguration
	Route               int
	ResolutionSupported bool
}

func (s *Syncer) syncAgentUpdate(ctx context.Context, ticket agentUpdateTicket) error {
	req := ticket.Request
	if err := s.j.checkUpdateRequest(req); err != nil {
		return err
	}
	var reply protocol.AgentUpdateReply
	x := protocol.AgentUpdateExchange{Version: protocol.Version, Node: s.j.node, Epoch: s.j.epoch,
		WriterGeneration: s.j.writerGeneration, Runtime: ticket.Runtime}
	resolution, found, err := s.j.UpdateResolution(ctx, req)
	if err != nil {
		return err
	}
	if found {
		// Never reinterpret local closure as a rejection, activation or a
		// new attempt. An older Controller can continue ordinary management;
		// delivery awaits its negotiated support for this resolution type.
		if !ticket.ResolutionSupported {
			return nil
		}
		x.Resolution = &resolution
	} else {
		// Resolution-only polling never admits a new native effect when
		// evidence of the running Agent is unavailable.
		if ticket.Runtime == nil || ticket.Runtime.Validate() != nil {
			return nil
		}
		var report protocol.AgentUpdateReport
		if change := req.ManagementChange; change != nil {
			// A newer local runtime may have changed routes after the
			// Controller queued the request. Reject only a fresh intent;
			// a retained admission must be reconciled after its restart.
			_, admitted, e := s.j.UpdateAdmission(ctx, req)
			if e != nil {
				return e
			}
			if !admitted && (ticket.ManagementPaths == nil || ticket.ManagementPaths.Fingerprint() != change.ExpectedSHA256()) {
				if e = s.j.RejectUpdate(ctx, req, "management_selection_changed"); e != nil {
					return e
				}
				report = protocol.AgentUpdateReport{Operation: req.ID, Fingerprint: req.Fingerprint(), Phase: protocol.UpdateRejected, Failure: "management_selection_changed"}
			}
		}
		if change := req.TelemetryChange; change != nil {
			_, admitted, e := s.j.UpdateAdmission(ctx, req)
			if e != nil {
				return e
			}
			if !admitted && (ticket.Telemetry == nil || ticket.Telemetry.Fingerprint() != change.Previous.Fingerprint()) {
				if e = s.j.RejectUpdate(ctx, req, "telemetry_selection_changed"); e != nil {
					return e
				}
				report = protocol.AgentUpdateReport{Operation: req.ID, Fingerprint: req.Fingerprint(), Phase: protocol.UpdateRejected, Failure: "telemetry_selection_changed"}
			}
		}
		if report.Phase == "" {
			report, err = s.c.HandleUpdate(ctx, req, *ticket.Runtime)
		}
		if err != nil {
			return err
		}
		if err = report.ValidateFor(req); err != nil {
			return err
		}
		x.Report = &report
	}
	if err = s.requestVia(ctx, s.managementClientAt(ticket.Route), "POST", "/v1/agent-updates/exchange", x, &reply, nil); err != nil {
		return err
	}
	if reply.Version != protocol.Version || reply.Node != s.j.node || reply.Epoch != s.j.epoch || reply.WriterGeneration != s.j.writerGeneration {
		return errors.New("Agent update response identity differs")
	}
	return nil
}

func (s *Syncer) runAgentUpdates(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ticket := <-s.updateReady:
			if err := s.syncAgentUpdate(ctx, ticket); err != nil && ctx.Err() == nil {
				// Safe error projection, no local source locators or plan.
				slog.WarnContext(ctx, "Agent update reconciliation unavailable", append([]any{"node", s.j.node, "operation", ticket.Request.ID}, diagnostic.Describe(err).Attrs()...)...)
			}
		}
	}
}
