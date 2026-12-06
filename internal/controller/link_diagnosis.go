package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// LinkDiagnosisHistory is explicitly selected historical evidence. A
// completed job or recent receipt alone does not establish source age,
// current runtime health, direction-specific payload or repair eligibility.
type LinkDiagnosisHistory struct {
	OperationID     string
	State           string
	CancelRequested bool
	Attempt         *protocol.LinkDiagnosisAttempt
	Receipt         *evidence.ReceiptFreshness
	Source          evidence.SourceFreshness
}

func (s *Store) readLinkDiagnosisHistory(ctx context.Context, id string, e evidence.RuntimeExpectation, policy DiscoveryPolicy, allowHistory func(protocol.Command) bool) (LinkDiagnosisHistory, error) {
	out := LinkDiagnosisHistory{OperationID: id, State: "not_retained", Source: evidence.SourceFreshness{State: "unknown", Reason: "source_receipt_clock_unverified", MaxAge: policy.SourceMaxAge}}
	if !protocol.ValidID(id) {
		return out, diagnostic.Known("doctor.measurement_id", "validation", errors.New("valid diagnosis operation identity required"))
	}
	if protocol.TelemetryKind(e.Resource) != protocol.TelemetrySTL {
		out.State = "not_applicable"
		return out, nil
	}
	var command protocol.Command
	var state string
	var raw []byte
	var canceled bool
	var finished *time.Time
	var now time.Time
	err := s.db.QueryRow(ctx, "SELECT command,state,receipt,cancel_requested,finished_at,clock_timestamp() FROM jobs WHERE id=$1", id).Scan(&command, &state, &raw, &canceled, &finished, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, diagnostic.Wrap("doctor.measurement_read", err)
	}
	// An operation ID supplied to Doctor is a historical selection,
	// not permission to distinguish foreign retained jobs from absence.
	// Preserve ordinary owner history and authorized mismatch diagnostics.
	if allowHistory != nil && !allowHistory(command) {
		return out, nil
	}
	spec, err := json.Marshal(command.Resource)
	if err != nil {
		return out, diagnostic.Wrap("doctor.measurement_scope", err)
	}
	if command.ID != id || command.Action != "measure" || command.Node != e.Node || command.Epoch != e.Epoch ||
		command.Resource.Key() != e.Resource || command.Fence != e.Fence || protocol.Digest(spec) != e.SpecSHA256 || command.WriterGeneration != s.writerGeneration || command.Validate() != nil {
		out.State = "scope_unqualified"
		return out, nil
	}
	out.State, out.CancelRequested = state, canceled
	if len(raw) == 0 {
		if state != "queued" && state != "dispatched" {
			out.State = "receipt_unqualified"
		}
		return out, nil
	}
	var r protocol.Receipt
	if json.Unmarshal(raw, &r) != nil || r.ValidateFor(command, "remote") != nil || r.State != state {
		out.State = "receipt_unqualified"
		return out, nil
	}
	if finished != nil {
		freshness, err := evidence.AssessReceiptFreshness(*finished, now, policy.ReceiptMaxAge)
		if err != nil {
			return out, err
		}
		out.Receipt = &freshness
	}
	out.Attempt = r.LinkDiagnosis
	return out, nil
}

// Queue lightweight native diagnosis against exactly the selected current
// STL record. Generic path tests do not depend on this optional capability.
func (s *Store) QueueLinkDiagnosis(ctx context.Context, sel InspectSelection, actor string) error {
	if !protocol.ValidID(sel.ID) || sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration {
		return diagnostic.Known("doctor.diagnosis.selection", "validation", errors.New("exact current diagnosis selection required"))
	}
	record, err := s.readInspectionRecord(ctx, sel)
	if err != nil {
		return err
	}
	if !record.Present || record.RecordedFence != sel.Fence || record.Spec.Engine != "stl" {
		return diagnostic.Known("doctor.diagnosis.scope", "conflict", ErrConflict)
	}
	return s.Enqueue(ctx, protocol.Command{ID: sel.ID, Node: sel.Node, Action: "measure", Fence: sel.Fence, Resource: record.Spec}, actor)
}
