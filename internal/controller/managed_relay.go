package controller

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ManagedRelayStatus joins the latest operation and retained ownership
// with recent authenticated listener evidence. Ready never asserts that
// the advertised address or the Controller is reachable from a consumer.
type ManagedRelayStatus struct {
	Node, ID, Operation, Action, State, Detail string
	Relay                                      protocol.ManagedRelay
	Managed, Ready                             bool
	Dependents                                 []string
	fence                                      int64
	local                                      bool
}

// HasReportedManagementPath distinguishes never-observed onboarding
// from a later poll without optional runtime evidence. It does not assert
// that the last reported route, credentials or capabilities are current.
func (s *Store) HasReportedManagementPath(ctx context.Context, node string) (bool, error) {
	var reported bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM nodes WHERE id=$1 AND enrolled AND last_management_paths IS NOT NULL)`, node).Scan(&reported)
	return reported, err
}

func (s *Store) ManagedRelays(ctx context.Context) ([]ManagedRelayStatus, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	items, err := s.relayInventory(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err = s.relayDependencies(ctx, tx, items, "", nil); err != nil {
		return nil, err
	}
	return items, tx.Commit(ctx)
}

func (s *Store) relayInventory(ctx context.Context, tx pgx.Tx) ([]ManagedRelayStatus, error) {
	rows, err := tx.Query(ctx, `WITH latest AS (
 SELECT DISTINCT ON (node,resource) node,resource,id,command,state,receipt,fingerprint,finished_at
 FROM jobs WHERE resource LIKE 'relay:%' ORDER BY node,resource,seq DESC)
 SELECT j.node,j.resource,j.id,j.command,j.state,COALESCE(j.receipt->>'detail',''),j.fingerprint,j.finished_at,
 a.fence,a.local_authority,
 COALESCE(d.present AND d.spec=j.command->'resource',r.present AND r.spec=j.command->'resource',false),
 EXISTS(SELECT 1 FROM jobs u WHERE u.node=j.node AND u.resource=j.resource AND u.state='uncertain'
 AND coalesce(u.command->>'writer_generation','')=$1),
 n.enrolled,n.revoked,CASE WHEN n.contact_generation=$1 THEN n.last_seen END,n.writer_generation,n.agent_runtime,statement_timestamp()
 FROM latest j JOIN resource_authority a USING(node,resource) JOIN nodes n ON n.id=j.node
 LEFT JOIN desired d ON d.node=a.node AND d.resource=a.resource AND d.verified_fence=a.fence
 LEFT JOIN returned_state r ON r.node=a.node AND r.resource=a.resource AND r.fence=a.fence
 ORDER BY j.node,j.resource`, s.writerGeneration)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []ManagedRelayStatus
	contactAge := s.DiscoveryPolicy().ContactMaxAge
	for rows.Next() {
		var v ManagedRelayStatus
		var key, fp string
		var c protocol.Command
		var n protocol.NodeInventory
		var raw []byte
		var now time.Time
		var finished *time.Time
		var unresolved bool
		if err := rows.Scan(&v.Node, &key, &v.Operation, &c, &v.State, &v.Detail, &fp, &finished, &v.fence, &v.local, &v.Managed, &unresolved, &n.Enrolled, &n.Revoked, &n.LastSeen, &n.WriterGeneration, &raw, &now); err != nil {
			return nil, err
		}
		if c.Validate() != nil || c.Resource.Relay == nil || c.ID != v.Operation || c.Node != v.Node || c.Epoch != s.epoch || c.Resource.Key() != key || c.Fingerprint() != fp {
			return nil, errors.New("inconsistent retained relay selection")
		}
		v.ID, v.Action, v.Relay = c.Resource.Instance, c.Action, *c.Resource.Relay
		n.Node, n.ControllerWriterGeneration = v.Node, s.writerGeneration
		runtime := decodeAgentRuntime(n, raw)
		pending := v.State == "queued" || v.State == "dispatched"
		if c.WriterGeneration != s.writerGeneration && pending {
			v.State = "unavailable"
			pending = false
		}
		if !pending && unresolved {
			v.State = "uncertain"
		}
		if !pending && !unresolved && v.Managed && !v.local && runtime != nil && runtime.ManagedRelay && runtime.RelayListeners[v.ID] == v.Relay.Fingerprint() &&
			finished != nil && !runtime.ReceivedAt.Before(*finished) && !runtime.ReceivedAt.After(now) && !runtime.ReceivedAt.Before(now.Add(-contactAge)) {
			v.Ready = true
		}
		if v.State == "verified" {
			switch {
			case v.local:
				v.State = "unavailable"
			case !v.Managed:
				v.State = "removed"
			case v.Ready:
				v.State = "ready"
			default:
				v.State = "unavailable"
			}
		}
		items = append(items, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// Match exact advertised and local locators in the latest loaded routes
// and admitted but unfinished management changes. Pending and stale users
// stay visible until independent recovery is observed. External DNS aliases
// or independently configured clients cannot be inferred here.
func (s *Store) relayDependencies(ctx context.Context, tx pgx.Tx, items []ManagedRelayStatus, checkNode string, proposed *protocol.ManagementPathSelection) error {
	if len(items) == 0 {
		return nil
	}
	providers := map[string][]string{}
	paths := map[string][]protocol.ManagementPathSelection{}
	index := map[string][]int{}
	for i, v := range items {
		for _, ep := range v.Relay.Endpoints() {
			for _, address := range []string{ep.Address, ep.Listen} {
				key := protocol.RelayLocator(address)
				index[key] = append(index[key], i)
				if checkNode != "" && v.reserved() {
					providers[key] = append(providers[key], v.Node)
				}
			}
		}
	}
	rows, err := tx.Query(ctx, `SELECT id,last_management_paths FROM nodes
 WHERE enrolled AND NOT revoked AND last_management_paths IS NOT NULL
 UNION ALL SELECT node,request#>'{management_change,desired}' FROM agent_updates
 WHERE writer_generation=$1 AND finished_at IS NULL AND request ? 'management_change'
 ORDER BY 1`, s.writerGeneration)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var node string
		var path protocol.ManagementPathSelection
		if err := rows.Scan(&node, &path); err != nil {
			return err
		}
		if path.Node != node || path.Epoch != s.epoch || path.Validate() != nil {
			return errors.New("invalid management path evidence")
		}
		// Until activation is observed, a pending route can fail or be
		// canceled. Keep each selection as a separate possible state.
		if checkNode != "" {
			paths[node] = append(paths[node], path)
		}
		for _, address := range append([]string{path.Primary}, path.Alternates...) {
			for _, i := range index[protocol.RelayLocator(address)] {
				d := items[i].Dependents
				if len(d) == 0 || d[len(d)-1] != node {
					items[i].Dependents = append(d, node)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// Test the requested correction, not the fault it is replacing.
	if proposed != nil {
		paths[checkNode] = []protocol.ManagementPathSelection{*proposed}
	}
	if checkNode != "" && relayCycle(checkNode, paths, providers) {
		return diagnostic.Known("relay.recovery_cycle", "conflict", ErrConflict)
	}
	return nil
}

// Each possible state needs one independent exit. An address may name
// multiple providers across NAT networks. It qualifies only once every
// matching provider has independent recovery in all its possible states.
// Propagate evidence backwards from direct/external exits in linear time.
func relayCycle(node string, paths map[string][]protocol.ManagementPathSelection, providers map[string][]string) bool {
	locators := map[string][]string{}
	remaining := map[string]int{}
	for addr, matches := range providers {
		for _, id := range matches {
			locators[id] = append(locators[id], addr)
			remaining[addr]++
		}
	}
	type state struct {
		node      string
		qualified bool
	}
	waiting := map[string][]*state{}
	unresolved := map[string]int{}
	var safe []string
	for id, choices := range paths {
		for _, path := range choices {
			var upstream []string
			for _, addr := range append([]string{path.Primary}, path.Alternates...) {
				key := protocol.RelayLocator(addr)
				if remaining[key] == 0 {
					upstream = nil
					break
				}
				upstream = append(upstream, key)
			}
			if len(upstream) == 0 {
				continue
			}
			unresolved[id]++
			choice := &state{node: id}
			for _, key := range upstream {
				waiting[key] = append(waiting[key], choice)
			}
		}
		if unresolved[id] == 0 {
			safe = append(safe, id)
		}
	}
	for len(safe) > 0 {
		provider := safe[0]
		safe = safe[1:]
		for _, key := range locators[provider] {
			remaining[key]--
			if remaining[key] != 0 {
				continue
			}
			for _, choice := range waiting[key] {
				if choice.qualified {
					continue
				}
				choice.qualified = true
				unresolved[choice.node]--
				if unresolved[choice.node] == 0 {
					safe = append(safe, choice.node)
				}
			}
		}
	}
	return unresolved[node] != 0
}

// Serialize only route and relay admissions with each other, not polls,
// telemetry, inventory or unrelated native effects.
func lockRelayChanges(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('nodrix:management-relays',0))")
	return err
}

func (v ManagedRelayStatus) reserved() bool {
	return v.Managed || v.local || v.State == "queued" || v.State == "dispatched" || v.State == "uncertain"
}

func (s *Store) checkRelayRoute(ctx context.Context, tx pgx.Tx, path protocol.ManagementPathSelection) error {
	items, err := s.relayInventory(ctx, tx)
	if err != nil {
		return err
	}
	if err = s.relayDependencies(ctx, tx, items, path.Node, &path); err != nil {
		return err
	}
	for _, v := range items {
		if !v.reserved() {
			continue
		}
		for _, ep := range v.Relay.Endpoints() {
			for _, addr := range append([]string{path.Primary}, path.Alternates...) {
				key := protocol.RelayLocator(addr)
				if key != protocol.RelayLocator(ep.Address) && key != protocol.RelayLocator(ep.Listen) {
					continue
				}
				if v.Node == path.Node || (v.Action == "remove" && (v.State == "queued" || v.State == "dispatched" || v.State == "uncertain")) {
					return diagnostic.Known("management_paths.relay", "conflict", ErrConflict)
				}
			}
		}
	}
	return nil
}

// EnqueueManagedRelay is the Controller Owner's internal admission path.
// The panel supplies targets from protected Controller configuration,
// never a form field or generic delegated resource command.
func (s *Store) EnqueueManagedRelay(ctx context.Context, node, id, operation, action string, relay protocol.ManagedRelay, expectedOperation, actor string) error {
	if ctx.Value(humanRequestKey{}) != nil || !strings.HasPrefix(actor, "panel-owner:") || strings.TrimPrefix(actor, "panel-owner:") == "" {
		return ErrDenied
	}
	if action != "ensure" && action != "remove" && action != "reconcile" {
		return ErrDenied
	}
	v := protocol.Resource{Engine: "relay", Instance: id, Relay: &relay}
	c, err := s.prepareEnqueue(protocol.Command{ID: operation, Node: node, Action: action, Resource: v}, actor)
	if err != nil {
		return err
	}
	tx, err := s.beginEffect(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = lockRelayChanges(ctx, tx); err != nil {
		return err
	}
	if err = s.lockActiveNode(ctx, tx, node); err != nil {
		return err
	}
	items, err := s.relayInventory(ctx, tx)
	if err != nil {
		return err
	}
	var current *ManagedRelayStatus
	for i := range items {
		if items[i].Node == node && items[i].ID == id {
			current = &items[i]
			c.Fence = current.fence
			break
		}
	}
	if exists, err := exactRetainedJob(ctx, tx, c); err != nil || exists {
		return err
	}
	conflict := func(stage string) error { return diagnostic.Known("relay."+stage, "conflict", ErrConflict) }
	if current == nil {
		if expectedOperation != "" || action != "ensure" {
			return conflict("missing")
		}
	} else {
		if current.Operation != expectedOperation || current.Relay.Fingerprint() != relay.Fingerprint() || current.local || current.State == "queued" || current.State == "dispatched" || (current.State == "uncertain") != (action == "reconcile") {
			return conflict("revision")
		}
		if action == "remove" {
			if err = s.relayDependencies(ctx, tx, items, "", nil); err != nil {
				return err
			}
		}
		if action == "remove" && (!current.Managed || len(current.Dependents) != 0) {
			return conflict("dependencies")
		}
	}
	if action == "ensure" {
		runtime, e := s.maintenanceRuntime(ctx, tx, node)
		if e != nil {
			return e
		}
		if runtime == nil || !runtime.ManagedRelay || runtime.ManagementPaths == nil {
			return conflict("capability")
		}
		target, e := protocol.RelayTarget(runtime.ManagementPaths.ControllerURL)
		if e != nil || target != protocol.RelayLocator(relay.Management.Target) {
			return conflict("controller")
		}
		candidate := append(items, ManagedRelayStatus{Node: node, Relay: relay, State: "queued"})
		if err = s.relayDependencies(ctx, tx, candidate, node, nil); err != nil {
			return err
		}
		if slices.Contains(candidate[len(items)].Dependents, node) {
			return conflict("self_dependency")
		}
		for _, item := range items {
			if !item.reserved() || item.Node == node && item.ID == id {
				continue
			}
			for _, a := range relay.Endpoints() {
				for _, b := range item.Relay.Endpoints() {
					if protocol.RelayLocator(a.Address) == protocol.RelayLocator(b.Address) || item.Node == node && protocol.RelayLocator(a.Listen) == protocol.RelayLocator(b.Listen) {
						return conflict("listener")
					}
				}
			}
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err = s.insertCommandTx(ctx, tx, c, raw); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
