package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Local addresses used by a resource without allocating them. Keep this
// separate from exclusive allocation: multiple paths can share a source,
// and multiple links can share an underlay.
func localAddressUses(v protocol.Resource) []string {
	switch {
	case v.Route != nil:
		return []string{v.Route.Source}
	case v.Link != nil:
		return []string{v.Link.UnderlayLocal}
	case v.Backhaul != nil && v.Backhaul.Role == "server":
		var out []string
		for _, endpoint := range []string{v.Backhaul.Tunnel, v.Backhaul.Entry} {
			if a, err := protocol.ParseBindEndpoint(endpoint); err == nil && a.Addr().Is4() && !a.Addr().IsUnspecified() {
				out = append(out, a.Addr().String())
			}
		}
		return out
	}
	return nil
}

func allocatedAddress(v protocol.Resource) string {
	if v.Address != nil {
		return v.Address.IP
	}
	if v.Link != nil {
		if p, err := netip.ParsePrefix(v.Link.Local); err == nil {
			return p.Addr().String()
		}
	}
	return ""
}

func pendingResourceDependency(ctx context.Context, tx *sql.Tx, key string) (bool, error) {
	var pending sql.NullString
	err := tx.QueryRowContext(ctx, "SELECT pending FROM resources WHERE key=?", key).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return pending.Valid, err
}

// The existing address claim index covers logical /32 allocations. STL
// independently owns its native address claims, so its journal has no
// LocalAddressClaim row. Project the exact current AND pending STL intents
// alongside the indexed claims without rewriting historical commands or
// introducing a second allocation registry.
type addressOwner struct {
	key     string
	pending bool
}

func localAddressOwners(ctx context.Context, tx *sql.Tx, ip string) ([]addressOwner, error) {
	rows, err := tx.QueryContext(ctx, `SELECT key,max(pending) FROM (
        SELECT r.key,r.pending IS NOT NULL AS pending
        FROM claims c JOIN resources r ON r.key=c.resource WHERE c.key=?
        UNION ALL
        SELECT r.key,r.pending IS NOT NULL
        FROM resources r WHERE r.key GLOB 'stl:*' AND r.managed=1
          AND json_extract(CAST(r.spec AS TEXT),'$.link.local') LIKE ?
        UNION ALL
        SELECT r.key,1
        FROM resources r JOIN operations o ON o.id=r.pending
        WHERE r.pending IS NOT NULL AND r.key GLOB 'stl:*'
          AND json_extract(CAST(o.command AS TEXT),'$.resource.link.local') LIKE ?
    ) GROUP BY key ORDER BY key`, engine.LocalAddressClaim(ip), ip+"/%", ip+"/%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var owners []addressOwner
	for rows.Next() {
		var owner addressOwner
		if err = rows.Scan(&owner.key, &owner.pending); err != nil {
			return nil, err
		}
		owners = append(owners, owner)
	}
	return owners, rows.Err()
}

// Passive observations only need unresolved dependencies, not an inventory
// of every healthy allocated address. Avoid decoding all managed links on
// each sample; the additive nonunique index covers only pending resources.
func pendingAddressDependency(ctx context.Context, tx *sql.Tx, ip string) (bool, error) {
	var pending bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(
        SELECT 1 FROM claims c JOIN resources r ON r.key=c.resource
        WHERE c.key=? AND r.pending IS NOT NULL
        UNION ALL
        SELECT 1 FROM resources r JOIN operations o ON o.id=r.pending
        WHERE r.pending IS NOT NULL AND r.key GLOB 'stl:*' AND (
            (r.managed=1 AND json_extract(CAST(r.spec AS TEXT),'$.link.local') LIKE ?)
            OR json_extract(CAST(o.command AS TEXT),'$.resource.link.local') LIKE ?
        )
    )`, engine.LocalAddressClaim(ip), ip+"/%", ip+"/%").Scan(&pending)
	return pending, err
}

// Include managed and unresolved route intents using either exact wire
// representation. Match the provider AND instance, not a bare LinkID.
// Do not rewrite historical JSON or infer ownership from native readback.
func routeAttachmentDependent(ctx context.Context, tx *sql.Tx, v protocol.Resource) (string, error) {
	var dependent string
	err := tx.QueryRowContext(ctx, `WITH refs AS (
		SELECT key, json_extract(CAST(spec AS TEXT),'$.route') AS route
		FROM resources WHERE managed=1 AND key LIKE 'route:%'
		UNION ALL
		SELECT r.key,json_extract(CAST(o.command AS TEXT),'$.resource.route')
		FROM resources r JOIN operations o ON o.id=r.pending
		WHERE r.key LIKE 'route:%'
	)
	SELECT key FROM refs WHERE key<>? AND (
		(json_extract(route,'$.attachment.engine')=? AND json_extract(route,'$.attachment.instance')=?) OR
		(?='stl' AND json_extract(route,'$.link_id')=?)
	) LIMIT 1`, v.Key(), v.Engine, v.Instance, v.Engine, v.Instance).Scan(&dependent)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return dependent, err
}

// Inspect current and unresolved specifications, not a possibly stale kernel
// snapshot, when removing an allocated address or admitting overlapping
// allocations. No additional state store or per-dependency lifecycle.
func checkAddressDependencies(ctx context.Context, tx *sql.Tx, c protocol.Command) (string, error) {
	v := c.Resource
	ip := allocatedAddress(v)
	if c.Action != "remove" {
		if v.Route != nil {
			owners, err := localAddressOwners(ctx, tx, v.Route.Destination)
			if err != nil {
				return "", err
			}
			if len(owners) != 0 {
				return "route destination is a managed or unresolved local address: " + owners[0].key, nil
			}
		}
		for _, dep := range localAddressUses(v) {
			pending, err := pendingAddressDependency(ctx, tx, dep)
			if err != nil {
				return "", err
			}
			if pending {
				return "local address dependency has unresolved effect: " + dep, nil
			}
		}
	}
	if ip == "" {
		return "", nil
	}
	// Only allocation and removal need the complete related intent set;
	// ordinary consumers use the targeted lookup above. Include retained
	// pending first allocations and old managed revisions with new effects.
	// The same address read/write locks cover all participating operations.
	rows, err := tx.QueryContext(ctx, `SELECT r.key,r.managed,r.spec,o.command
        FROM resources r LEFT JOIN operations o ON o.id=r.pending
        WHERE r.key<>? AND (r.managed=1 OR r.pending IS NOT NULL)
          AND (?='remove' OR r.key GLOB 'address:*' OR r.key GLOB 'stl:*' OR r.key GLOB 'route:*')`, v.Key(), c.Action)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	// Only allocating links can introduce an address-dependency cycle.
	// Build the existing provider adjacency once, then traverse only the
	// new link's reachable dependencies. External addresses are leaves.
	var providers map[string][]string
	if c.Action != "remove" && v.Link != nil {
		providers = make(map[string][]string)
	}
	for rows.Next() {
		var key string
		var managed bool
		var spec, pending []byte
		if err = rows.Scan(&key, &managed, &spec, &pending); err != nil {
			return "", err
		}
		var candidates []protocol.Resource
		if managed {
			var current protocol.Resource
			if err = json.Unmarshal(spec, &current); err != nil {
				return "", err
			}
			candidates = append(candidates, current)
		}
		if len(pending) > 0 {
			var inFlight protocol.Command
			if err = json.Unmarshal(pending, &inFlight); err != nil {
				return "", err
			}
			candidates = append(candidates, inFlight.Resource)
		}
		for _, other := range candidates {
			otherIP := allocatedAddress(other)
			// Actual native providers reserve unique local addresses.
			// Keep distinct consumers sharing the same provider legal.
			if otherIP == ip {
				return "local address allocation already owned or unresolved: " + key, nil
			}
			if c.Action != "remove" && other.Route != nil && other.Route.Destination == ip {
				return "local address conflicts with managed or unresolved route destination: " + key, nil
			}
			if c.Action == "remove" && slices.Contains(localAddressUses(other), ip) {
				return "dependent managed or unresolved resource: " + key, nil
			}
			if providers != nil && otherIP != "" {
				providers[otherIP] = append(providers[otherIP], localAddressUses(other)...)
			}
		}
	}
	if err = rows.Err(); err != nil {
		return "", err
	}
	if providers != nil && closesAddressCycle(ip, localAddressUses(v), providers) {
		return "local address dependency cycle: " + ip, nil
	}
	return "", nil
}

// Iterative traversal has no recursion depth assumption. Only a path back
// to the prospective allocation is a newly introduced cycle. Shared roots
// or a preexisting unrelated unresolved graph do not block sibling work.
func closesAddressCycle(ip string, dependencies []string, providers map[string][]string) bool {
	todo := append([]string(nil), dependencies...)
	seen := map[string]bool{}
	for len(todo) > 0 {
		last := len(todo) - 1
		dep := todo[last]
		todo = todo[:last]
		if dep == ip {
			return true
		}
		if seen[dep] {
			continue
		}
		seen[dep] = true
		todo = append(todo, providers[dep]...)
	}
	return false
}

// Check overlapping specific/wildcard bind claims within the same SQLite
// transaction as reservation. Retain the existing claims for uncertain
// effects and absent-but-managed instances; kernel preflight is additional.
func overlappingBindClaim(ctx context.Context, tx *sql.Tx, claim, resource string) (string, error) {
	network, endpoint, ok := engine.ParseBindClaim(claim)
	if !ok {
		return "", nil
	}
	if !endpoint.Addr().IsUnspecified() {
		// Specific binds only need an indexed wildcard lookup here; the
		// normal exact-key reservation immediately below handles aliases.
		wildcard := network + ":" + netip.AddrPortFrom(netip.IPv6Unspecified(), endpoint.Port()).String()
		var key string
		err := tx.QueryRowContext(ctx, "SELECT key FROM claims WHERE key=? AND resource<>?", wildcard, resource).Scan(&key)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return key, err
	}
	pattern := network + ":%:" + strconv.Itoa(int(endpoint.Port()))
	rows, err := tx.QueryContext(ctx, "SELECT key FROM claims WHERE key LIKE ? AND resource<>?", pattern, resource)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err = rows.Scan(&key); err != nil {
			return "", err
		}
		if engine.BindClaimsOverlap(claim, key) {
			return key, nil
		}
	}
	return "", rows.Err()
}
