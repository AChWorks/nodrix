package controller

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

type instanceGroupCountingTx struct {
	pgx.Tx
	queries int
}

func (tx *instanceGroupCountingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.queries++
	return tx.Tx.Query(ctx, sql, args...)
}

// Called by the isolated PostgreSQL fleet fixture after it has created
// many groups, including retired and shared selections.
func checkInstanceGroupBatch(t *testing.T, ctx context.Context, s *Store, nodes []string) {
	t.Helper()
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	counted := &instanceGroupCountingTx{Tx: tx}
	type entry struct {
		summary ConnectionSummary
		scope   []accessPair
		members []CreationPairMember
	}
	var batch, catalog []entry
	collect := func(dst *[]entry) func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error) {
		return func(c ConnectionSummary, scope []accessPair, members []CreationPairMember) (bool, error) {
			if c.Kind == connectionGroup {
				*dst = append(*dst, entry{c, scope, members})
			}
			return true, nil
		}
	}
	if err := visitInstanceConnectionGroups(ctx, counted, nodes, nil, collect(&batch)); err != nil {
		t.Fatal(err)
	}
	if counted.queries != 1 || len(batch) < 64 {
		t.Fatalf("group batch queries=%d groups=%d", counted.queries, len(batch))
	}
	if err := s.visitConnections(ctx, tx, "", "", nodes, "", 64, nil, collect(&catalog)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(batch, catalog) {
		t.Fatal("batched group summaries, scopes or selections differ from catalog")
	}
	page := MonitoringInstancePage{BrowsePage: BrowsePage[MonitoringInstance]{Items: []MonitoringInstance{{}}}}
	for i := len(catalog) - 1; i >= 0; i-- {
		c := catalog[i].summary
		page.Items[0].Connections = append(page.Items[0].Connections, MonitoringInstanceConnection{ID: c.ID, Kind: c.Kind})
	}
	if err := orderInstanceConnections(ctx, counted, &page); err != nil {
		t.Fatal(err)
	}
	for i, c := range page.Items[0].Connections {
		if c.ID != catalog[i].summary.ID || c.Kind != catalog[i].summary.Kind {
			t.Fatal("inventory ordering differs from database catalog ordering")
		}
	}
	allow := func(scope []accessPair) error {
		for _, pair := range scope {
			if pair.Node != nodes[0] {
				return ErrDenied
			}
		}
		return nil
	}
	batch, catalog = nil, nil
	if err := visitInstanceConnectionGroups(ctx, counted, nodes, allow, collect(&batch)); err != nil {
		t.Fatal(err)
	}
	if err := s.visitConnections(ctx, tx, "", "", nodes, "", 64, allow, collect(&catalog)); err != nil {
		t.Fatal(err)
	}
	if counted.queries != 3 || !reflect.DeepEqual(batch, catalog) {
		t.Fatal("batched authorization differs from catalog")
	}
}

func TestInstanceGroupRecordIntegrity(t *testing.T) {
	change := ConnectionChange{ID: "group", ConnectionDocument: ConnectionDocument{Name: "original", Members: []InspectSelection{}}}
	digest, err := catalogDigest(change, "owner")
	if err != nil {
		t.Fatal(err)
	}
	record := ConnectionRecord{ID: change.ID, Revision: 1, UpdatedBy: "owner", changeDigest: digest}
	raw, err := json.Marshal(change.ConnectionDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateConnectionRecord(record, raw); err != nil {
		t.Fatal(err)
	}
	change.Name = "tampered"
	raw, err = json.Marshal(change.ConnectionDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateConnectionRecord(record, raw); err == nil {
		t.Fatal("tampered group passed inventory validation")
	}
}

func TestMonitoringInstanceModeRole(t *testing.T) {
	for _, tc := range []struct {
		name, mode, role string
		resource         protocol.Resource
	}{
		{"stl", "wireguard", "", protocol.Resource{Link: &protocol.Link{Backend: "wireguard"}}},
		{"backhaul", "wss", "client", protocol.Resource{Backhaul: &protocol.Backhaul{Role: "client", Transport: "wss"}}},
		{"frp server", "", "server", protocol.Resource{FRP: &protocol.FRP{Server: &protocol.FRPServer{}}}},
		{"frp client", "", "client", protocol.Resource{FRP: &protocol.FRP{Client: &protocol.FRPClient{}}}},
		{"unknown", "", "", protocol.Resource{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode, role := monitoringInstanceModeRole(tc.resource)
			if mode != tc.mode || role != tc.role {
				t.Fatalf("mode/role = %q/%q, want %q/%q", mode, role, tc.mode, tc.role)
			}
		})
	}
}

func TestMonitoringInstanceMemberExactSelection(t *testing.T) {
	current := InspectSelection{Node: "node-a", Resource: "frp:one", Source: "central", OperationID: "operation-two", Fence: 2, Epoch: "epoch", WriterGeneration: "writer"}
	key := accessPair{current.Node, current.Resource}
	positions := map[accessPair]int{key: 3}
	selections := map[accessPair]InspectSelection{key: current}
	for _, tc := range []struct {
		name  string
		edit  func(*InspectSelection)
		match bool
	}{
		{"matching", func(*InspectSelection) {}, true},
		{"inspection flags are not identity", func(s *InspectSelection) { s.ID = "inspect"; s.Lifecycle = true }, true},
		{"recreated fence", func(s *InspectSelection) { s.Fence = 1 }, false},
		{"different operation", func(s *InspectSelection) { s.OperationID = "operation-one" }, false},
		{"different source", func(s *InspectSelection) { s.Source = "returned" }, false},
		{"different epoch", func(s *InspectSelection) { s.Epoch = "old" }, false},
		{"different writer", func(s *InspectSelection) { s.WriterGeneration = "old" }, false},
		{"different resource", func(s *InspectSelection) { s.Resource = "frp:other" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			member := current
			tc.edit(&member)
			i, ok := monitoringInstanceMemberPosition(member, positions, selections)
			if ok != tc.match || ok && i != 3 {
				t.Fatalf("position = %d, %v; want match %v", i, ok, tc.match)
			}
		})
	}
	if _, ok := monitoringInstanceMemberPosition(current, positions, nil); ok {
		t.Fatal("unobserved current record matched")
	}
}
