package controller

import (
	"context"
	"errors"
	"fmt"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// The caller holds the existing node writer lock. A coordinated switch
// owns the native destination scope of every member until all effects
// have a terminal, non-uncertain receipt. A completed local child does
// not release its scope while a peer can still apply its effect. Do not
// use reachability, elapsed time, cancellation intent, or FIB as a proxy
// for a terminal receipt. Current-writer admission is independent of
// historical writer isolation, which remains governed by handover.
func checkCompetingRouteEffects(ctx context.Context, tx pgx.Tx, c protocol.Command) error {
	plan, guard := "", ""
	if c.RouteTransition != nil {
		plan, guard = c.RouteTransition.PlanID, c.RouteTransition.Guard.Key()
	}
	var id, state string
	err := tx.QueryRow(ctx, `WITH overlapping AS (
 SELECT id,coalesce(command->'route_transition'->>'plan_id','') AS plan_id,state,command->>'action' AS action
 FROM jobs WHERE node=$1 AND resource LIKE 'route:%'
 AND (command->'resource'->'route'->>'destination'=$2 OR resource=$7 OR command->'route_transition'->'guard'->>'instance'=$8 OR ($9<>'' AND (resource=$9 OR 'route:'||(command->'route_transition'->'guard'->>'instance')=$9)))
 AND coalesce(command->>'writer_generation','')=$3 AND command->>'epoch'=$4
 AND command->>'action' IN ('ensure','adopt','remove','route_switch')
 ), conflicting AS (
 SELECT j.id,j.state,j.seq FROM overlapping o JOIN jobs j
 ON o.plan_id<>'' AND j.command->'route_transition'->>'plan_id'=o.plan_id
 WHERE o.action='route_switch' AND o.plan_id<>$5 AND j.command->>'action'='route_switch'
 AND coalesce(j.command->>'writer_generation','')=$3 AND j.command->>'epoch'=$4
 AND j.state IN ('queued','dispatched','uncertain')
 UNION ALL
 SELECT j.id,j.state,j.seq FROM overlapping o JOIN jobs j ON j.id=o.id
 WHERE o.plan_id='' AND ($6 OR o.action='route_switch') AND o.state IN ('queued','dispatched','uncertain')
 ) SELECT id,state FROM conflicting ORDER BY seq LIMIT 1`, c.Node, c.Resource.Route.Destination, c.WriterGeneration, c.Epoch, plan, c.Action == protocol.RouteSwitchAction, c.Resource.Key(), c.Resource.Instance, guard).Scan(&id, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return diagnostic.Wrap("route.effect.ownership", err)
	}
	return diagnostic.WithDetail("route.effect.ownership", "conflict", fmt.Sprintf("resolve outstanding route effect %s (%s) before a competing change", id, state), ErrConflict)
}
