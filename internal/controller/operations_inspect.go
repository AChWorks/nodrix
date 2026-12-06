package controller

import (
	"context"
	"errors"
	"strings"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// InspectSelection identifies an exact displayed state record, not a
// new desired resource or a claim of its current presence.
type InspectSelection struct {
	ID               string `json:"id"`
	Node             string `json:"node"`
	Resource         string `json:"resource"`
	Source           string `json:"source"`
	OperationID      string `json:"operation_id"`
	Fence            int64  `json:"fence"`
	Epoch            string `json:"epoch,omitempty"`
	WriterGeneration string `json:"writer_generation,omitempty"`
}

type inspectionRecord struct {
	Spec                    protocol.Resource
	RecordedFence           int64
	Present, LocalAuthority bool
}

type rowReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (s *Store) readInspectionRecord(ctx context.Context, sel InspectSelection) (inspectionRecord, error) {
	return s.readInspectionRecordFrom(ctx, s.db, sel)
}

func (s *Store) readInspectionRecordFrom(ctx context.Context, reader rowReader, sel InspectSelection) (inspectionRecord, error) {
	var record inspectionRecord
	if (sel.Epoch != "" || sel.WriterGeneration != "") && (sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration) {
		return record, diagnostic.Known("operations.inspect.writer_changed", "conflict", ErrConflict)
	}
	engine, instance, ok := strings.Cut(sel.Resource, ":")
	if !ok || !protocol.ValidID(engine) || !protocol.ValidID(instance) || !protocol.ValidID(sel.Node) || !protocol.ValidID(sel.OperationID) || sel.Fence < 0 {
		return record, diagnostic.Known("operations.inspect.selection", "validation", errors.New("select a valid resource, state record and authority fence"))
	}
	var query string
	switch sel.Source {
	case "central":
		query = `SELECT d.spec,d.verified_fence,d.present,a.local_authority FROM desired d JOIN resource_authority a ON a.node=d.node AND a.resource=d.resource
          WHERE d.node=$1 AND d.resource=$2 AND d.operation_id=$3 AND a.fence=$4`
	case "returned":
		query = `SELECT r.spec,r.fence,r.present,a.local_authority FROM returned_state r JOIN resource_authority a ON a.node=r.node AND a.resource=r.resource
          WHERE r.node=$1 AND r.resource=$2 AND r.operation_id=$3 AND a.fence=$4`
	default:
		return record, diagnostic.Known("operations.inspect.source", "validation", errors.New("select central or returned state record"))
	}
	err := reader.QueryRow(ctx, query, sel.Node, sel.Resource, sel.OperationID, sel.Fence).Scan(&record.Spec, &record.RecordedFence, &record.Present, &record.LocalAuthority)
	if errors.Is(err, pgx.ErrNoRows) {
		return record, diagnostic.Known("operations.inspect.changed", "conflict", ErrConflict)
	}
	if err != nil {
		return record, diagnostic.Wrap("operations.inspect.read_spec", err)
	}
	if record.Spec.Key() != sel.Resource {
		return record, diagnostic.Known("operations.inspect.identity", "conflict", ErrConflict)
	}
	return record, nil
}

func (s *Store) QueueResourceInspection(ctx context.Context, sel InspectSelection, actor string) error {
	if !protocol.ValidID(sel.ID) {
		return diagnostic.Known("operations.inspect.selection", "validation", errors.New("valid operation identity required"))
	}
	record, err := s.readInspectionRecord(ctx, sel)
	if err != nil {
		return err
	}
	// Enqueue rechecks current writer, active node, authority fence and
	// immutable fingerprint. This is an inspection, not a desired change.
	return s.Enqueue(ctx, protocol.Command{ID: sel.ID, Node: sel.Node, Resource: record.Spec, Fence: sel.Fence, Action: "inspect"}, actor)
}
