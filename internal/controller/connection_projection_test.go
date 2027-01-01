package controller

import (
	"context"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
)

type projectionCountingTx struct {
	pgx.Tx
	queries int
}

func (tx *projectionCountingTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx.queries++
	return tx.Tx.Query(ctx, sql, args...)
}

func (tx *projectionCountingTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	tx.queries++
	return tx.Tx.QueryRow(ctx, sql, args...)
}

func projectionQueryCounts(t *testing.T, ctx context.Context, s *Store, node, resource string) (int, int) {
	t.Helper()
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	counted := &projectionCountingTx{Tx: tx}
	if err = s.overviewConnectionCounts(ctx, counted, &MonitoringOverview{}, false); err != nil {
		t.Fatal(err)
	}
	overview := counted.queries
	counted.queries = 0
	err = s.visitProjectedWorkflows(ctx, counted, []string{node}, []accessPair{{node, resource}}, nil, func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error) {
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return overview, counted.queries
}

// Compare the bounded membership projection and count path with the exact
// catalog, including a reader authorized for only one participant.
func assertWorkflowProjectionParity(t *testing.T, ctx context.Context, s *Store, node, resource string) {
	t.Helper()
	tx, _, err := beginBrowse(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	type entry struct {
		ID, Name, State string
		Retired         bool
		Scope           []accessPair
		Members         []CreationPairMember
	}
	for _, restricted := range []bool{false, true} {
		var allow connectionAuthorize
		if restricted {
			allow = func(scope []accessPair) error {
				for _, p := range scope {
					if p.Node != node {
						return ErrDenied
					}
				}
				return nil
			}
		}
		projected, catalog := map[string]entry{}, map[string]entry{}
		collect := func(dst map[string]entry) func(ConnectionSummary, []accessPair, []CreationPairMember) (bool, error) {
			return func(c ConnectionSummary, scope []accessPair, members []CreationPairMember) (bool, error) {
				if c.Kind != connectionWorkflow {
					return true, nil
				}
				for _, m := range members {
					if m.Selection.Node == node && m.Selection.Resource == resource {
						dst[c.ID] = entry{c.ID, c.Name, c.Progress.State, c.Retired, scope, members}
						break
					}
				}
				return true, nil
			}
		}
		if err = s.visitProjectedWorkflows(ctx, tx, []string{node}, []accessPair{{node, resource}}, allow, collect(projected)); err != nil {
			t.Fatal(err)
		}
		if err = s.visitConnections(ctx, tx, "", "", []string{node}, "", 64, allow, collect(catalog)); err != nil {
			t.Fatal(err)
		}
		if !restricted && len(catalog) == 0 {
			t.Fatal("fixture has no matching catalog workflow")
		}
		if !reflect.DeepEqual(projected, catalog) {
			t.Fatalf("restricted=%v projection=%+v catalog=%+v", restricted, projected, catalog)
		}
	}
	var snapshot MonitoringOverview
	err = s.overviewConnectionCounts(ctx, tx, &snapshot, false)
	kinds, progress := snapshot.Connections, snapshot.WorkflowProgress
	if err != nil {
		t.Fatal(err)
	}
	gotKinds, gotProgress := map[string]int64{}, map[string]int64{}
	for _, c := range kinds {
		gotKinds[c.State] = c.Count
	}
	for _, c := range progress {
		gotProgress[c.State] = c.Count
	}
	wantKinds, wantProgress := map[string]int64{}, map[string]int64{}
	err = s.visitConnections(ctx, tx, "", "", nil, "", 64, nil, func(c ConnectionSummary, _ []accessPair, _ []CreationPairMember) (bool, error) {
		if !c.Retired {
			wantKinds[c.Kind]++
			if c.Progress != nil {
				wantProgress[c.Progress.State]++
			}
		}
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotKinds, wantKinds) || !reflect.DeepEqual(gotProgress, wantProgress) {
		t.Fatalf("overview=%v %v catalog=%v %v", gotKinds, gotProgress, wantKinds, wantProgress)
	}
}
