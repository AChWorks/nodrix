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

func (s *Store) QueueResourceInspection(ctx context.Context, sel InspectSelection, actor string) error {
	// Web selections carry the observed writer/epoch. The existing
	// structured native API may still select the current generation
	// directly by omitting both fields.
	if (sel.Epoch != "" || sel.WriterGeneration != "") && (sel.Epoch != s.epoch || sel.WriterGeneration != s.writerGeneration) {
		return diagnostic.Known("operations.inspect.writer_changed", "conflict", ErrConflict)
	}
	engine, instance, ok := strings.Cut(sel.Resource, ":")
	if !ok || !protocol.ValidID(engine) || !protocol.ValidID(instance) ||
		!protocol.ValidID(sel.ID) || !protocol.ValidID(sel.Node) || !protocol.ValidID(sel.OperationID) || sel.Fence < 0 {
		return diagnostic.Known("operations.inspect.selection", "validation", errors.New("select a valid resource, state record and authority fence"))
	}
	// The two sources have different owners. Never choose silently.
	var query string
	switch sel.Source {
	case "central":
		query = `SELECT d.spec FROM desired d JOIN resource_authority a ON a.node=d.node AND a.resource=d.resource
          WHERE d.node=$1 AND d.resource=$2 AND d.operation_id=$3 AND a.fence=$4`
	case "returned":
		query = `SELECT r.spec FROM returned_state r JOIN resource_authority a ON a.node=r.node AND a.resource=r.resource
          WHERE r.node=$1 AND r.resource=$2 AND r.operation_id=$3 AND a.fence=$4`
	default:
		return diagnostic.Known("operations.inspect.source", "validation", errors.New("select central or returned state record"))
	}
	var spec protocol.Resource
	err := s.db.QueryRow(ctx, query, sel.Node, sel.Resource, sel.OperationID, sel.Fence).Scan(&spec)
	if errors.Is(err, pgx.ErrNoRows) {
		return diagnostic.Known("operations.inspect.changed", "conflict", ErrConflict)
	}
	if err != nil {
		return diagnostic.Wrap("operations.inspect.read_spec", err)
	}
	if spec.Key() != sel.Resource {
		return diagnostic.Known("operations.inspect.identity", "conflict", ErrConflict)
	}
	// Enqueue checks the current writer, active node, selected fence and
	// immutable operation fingerprint under native locks. An inspection
	// uses the exact selected configuration, never modifies desired state.
	return s.Enqueue(ctx, protocol.Command{ID: sel.ID, Node: sel.Node, Resource: spec, Fence: sel.Fence, Action: "inspect"}, actor)
}
