package controller

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Central verification is against current retained intent, not a native
// reservation. Exact local incarnation and FIB are rechecked by the Agent.
func checkRouteTransitionIntent(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	t := c.RouteTransition
	if err := checkCurrentResourceIntent(ctx, tx, c.Node, c.Resource, c.Fence, t.Mode == "withdraw"); err != nil {
		return err
	}
	if err := checkCurrentResourceIntent(ctx, tx, c.Node, t.Guard, t.GuardFence, true); err != nil {
		return err
	}
	if c.Action == protocol.RoutePrepareAction {
		return nil
	}
	var p protocol.Command
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT command,receipt FROM jobs WHERE id=$1 AND state='verified'", t.PreparationID).Scan(&p, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return diagnostic.Known("route.transition.preparation", "conflict", ErrConflict)
	}
	if err != nil {
		return err
	}
	var r protocol.Receipt
	if json.Unmarshal(raw, &r) != nil || !protocol.MatchRoutePreparation(c, p, r, "remote") {
		return diagnostic.Known("route.transition.preparation", "conflict", ErrConflict)
	}
	return nil
}
