package agent

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

// Inject malformed siblings into the response of a real authenticated poll
// of the disposable integration Controller. Never enqueue them centrally,
// call a native adapter for them, or manufacture a terminal receipt.
func testMalformedNegotiatedRoutePoll(t *testing.T, ctx context.Context, n *fixtureNode, recovery bool) {
	t.Helper()
	injected := false
	n.fault.pollTransform = func(result *protocol.PollResult) {
		for _, c := range result.Commands {
			if !c.IsRouteTransition() || c.RouteTransition == nil || (c.RouteTransition.RecoverySHA256 != "") != recovery {
				continue
			}
			missing := c
			missing.ID = "fixture-malformed-route-missing"
			missing.RouteTransition = nil
			invalid := c
			invalid.ID = "fixture-malformed-route-invalid"
			bad := *c.RouteTransition
			bad.GuardFence = -1
			invalid.RouteTransition = &bad
			result.Commands = append([]protocol.Command{missing, invalid}, result.Commands...)
			injected = true
			return
		}
	}
	defer func() { n.fault.pollTransform = nil }()
	if err := n.sync.cycle(ctx); err != nil {
		t.Fatal("negotiated malformed route lifecycle", err)
	}
	if !injected || !n.sync.peerCommands.RouteTransition || recovery && !n.sync.peerCommands.RouteRecovery {
		t.Fatal("fixture did not exercise negotiated route command", injected, recovery)
	}
	var count int
	if err := n.j.db.QueryRowContext(ctx, "SELECT count(*) FROM operations WHERE id IN (?,?)", operationKey("remote", "fixture-malformed-route-missing"), operationKey("remote", "fixture-malformed-route-invalid")).Scan(&count); err != nil || count != 0 {
		t.Fatal("malformed native command or receipt admitted", count, err)
	}
	t.Log("MALFORMED_NEGOTIATED_ROUTE_PASS", "recovery", recovery)
}
