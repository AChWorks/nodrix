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
			if a, err := protocol.ParseBindEndpoint(endpoint); err == nil && a.Addr().Is4() {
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

func pendingLinkDependency(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	var pending sql.NullString
	err := tx.QueryRowContext(ctx, "SELECT pending FROM resources WHERE key=?", "stl:"+id).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return pending.Valid, err
}

func pendingAddressDependency(ctx context.Context, tx *sql.Tx, ip string) (bool, error) {
	var pending sql.NullString
	err := tx.QueryRowContext(ctx, "SELECT r.pending FROM claims c JOIN resources r ON r.key=c.resource WHERE c.key=?", engine.LocalAddressClaim(ip)).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return pending.Valid, err
}

// Inspect current and unresolved specifications, not a possibly stale kernel
// snapshot, when removing an allocated address or admitting overlapping
// allocations. No additional state store or per-dependency lifecycle.
func checkAddressDependencies(ctx context.Context, tx *sql.Tx, c protocol.Command) (string, error) {
	v := c.Resource
	ip := allocatedAddress(v)
	if c.Action != "remove" {
		if v.Route != nil {
			var owner string
			err := tx.QueryRowContext(ctx, "SELECT resource FROM claims WHERE key=?", engine.LocalAddressClaim(v.Route.Destination)).Scan(&owner)
			if err == nil {
				return "route destination is a managed or unresolved local address: " + owner, nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return "", err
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
	rows, err := tx.QueryContext(ctx, "SELECT r.key,r.managed,r.spec,o.command FROM resources r LEFT JOIN operations o ON o.id=r.pending WHERE r.key<>? AND (r.managed=1 OR r.pending IS NOT NULL) AND (?='remove' OR r.key LIKE 'address:%' OR (?='address' AND (r.key LIKE 'stl:%' OR r.key LIKE 'route:%')))", v.Key(), c.Action, v.Engine)
	if err != nil {
		return "", err
	}
	defer rows.Close()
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
			// STL continues to own its native STL-to-STL allocation
			// contract; prevent cross-adapter aliasing of a logical /32.
			if allocatedAddress(other) == ip && (v.Address != nil || other.Address != nil) {
				return "local address allocation already owned or unresolved: " + key, nil
			}
			if c.Action != "remove" && v.Address != nil && other.Route != nil && other.Route.Destination == ip {
				return "logical address conflicts with managed or unresolved route destination: " + key, nil
			}
			if c.Action == "remove" && slices.Contains(localAddressUses(other), ip) {
				return "dependent managed or unresolved resource: " + key, nil
			}
		}
	}
	return "", rows.Err()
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
