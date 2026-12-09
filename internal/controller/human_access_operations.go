package controller

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// HumanAccess is an in-process adapter for a verified human session.
// It uses exactly the existing typed API/MCP registry and scope checks.
// It is not a new listener, bearer path or browser-cookie implementation.
type HumanAccess struct {
	store      *Store
	operations accessRegistry
}

func (s *Store) NewHumanAccess(source AccessCatalogSource) (*HumanAccess, error) {
	reg, e := s.accessOperations(source)
	if e != nil {
		return nil, e
	}
	return &HumanAccess{store: s, operations: reg}, nil
}
func (h *HumanAccess) Invoke(ctx context.Context, session HumanAccessSession, name string, raw json.RawMessage) (int, accessResult) {
	id := diagnostic.NewRequestID()
	p, e := h.store.humanSessionPrincipal(ctx, session)
	if e != nil {
		return accessResultError(id, e, false)
	}
	op, ok := h.operations[name]
	if !ok {
		return http.StatusNotFound, accessResult{RequestID: id, Outcome: "request_rejected", Error: &accessFailure{Class: "not_found", Message: "Unknown typed operation."}}
	}
	return h.store.callAccessPrincipal(ctx, id, p, op, raw)
}

// Revalidate current account and selected credential inside the native
// transaction, after any native schema preparation and before commit.
// A concurrently changed grant document is an exact-selection conflict,
// not a permanent restriction. The caller can review/retry using current
// grants. Independent client and internal/native paths are unchanged.
type humanRequestKey struct{}

func (s *Store) checkHumanRequest(ctx context.Context, tx pgx.Tx) error {
	p, ok := ctx.Value(humanRequestKey{}).(accessPrincipal)
	if !ok {
		return nil
	}
	if p.human == nil {
		return accessDenied()
	}
	current, e := s.humanBoundPrincipal(ctx, tx, *p.human, true)
	if e != nil {
		return e
	}
	if p.credentialDigest != current.credentialDigest || p.passwordGeneration != current.passwordGeneration {
		return accessDenied()
	}
	// Use the exact effective grant document, not incidental revisions
	// such as a setting on another channel.
	old, _ := json.Marshal(p.Grants)
	now, _ := json.Marshal(current.Grants)
	if string(old) != string(now) {
		return diagnostic.Known("human.authority.grants_changed", "conflict", ErrConflict)
	}
	return nil
}

func hasHumanRequest(ctx context.Context) bool {
	_, ok := ctx.Value(humanRequestKey{}).(accessPrincipal)
	return ok
}

// Single-statement native mutations retain their existing direct path
// except when a human principal needs an atomic authority recheck.
func (s *Store) execHumanMutation(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if !hasHumanRequest(ctx) {
		return s.db.Exec(ctx, sql, args...)
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return pgconn.CommandTag{}, e
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, sql, args...)
	if e != nil {
		return tag, e
	}
	if e = s.checkHumanRequest(ctx, tx); e != nil {
		return pgconn.CommandTag{}, e
	}
	return tag, tx.Commit(ctx)
}
