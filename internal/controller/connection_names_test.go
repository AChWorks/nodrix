package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestWorkflowConnectionNamesPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_NAMES_DSN")
	if dsn == "" {
		t.Skip("requires new private PostgreSQL database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_connection_names" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select dedicated empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, err := Open(ctx, dsn, "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&n))
	if n != 0 {
		t.Fatal("fixture not empty")
	}
	pair := CreationPair{"node-a", "node-b"}
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		cert := protocol.Digest([]byte(node + "-cert"))
		secret := node + "-fixture-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, Secret: secret})
		must(err)
	}
	owner := "fixture-owner"
	actor := creationPanelActor(owner)
	draft := PairCreationDraft{WorkflowID: "native-pair", Name: "Original link", Pair: pair, Transfer: []PairEndpoint{{Node: pair.NodeA, Resource: protocol.Resource{Engine: "frp", Instance: "frp-a", FRP: &protocol.FRP{Credential: "fixture", Server: &protocol.FRPServer{Control: "127.0.0.1:24001"}}}}}}
	review, err := s.PreviewPanelCreationPair(ctx, draft, owner)
	must(err)
	if review.Plan.Name != draft.Name {
		t.Fatal("name lost from review")
	}
	changed := review
	changed.Plan.Name = "tampered"
	if _, err = s.ConfirmPanelCreation(ctx, changed, owner); err == nil {
		t.Fatal("tampered name admitted")
	}
	_, err = s.ConfirmPanelCreation(ctx, review, owner)
	must(err)
	status, err := s.ReadPanelCreation(ctx, draft.WorkflowID, owner)
	must(err)
	if len(status.History.Stages) == 0 || len(status.History.Stages[0].Children) == 0 || status.History.Stages[0].Children[0].Job == nil {
		t.Fatal("expected admitted pair job")
	}
	command := status.History.Stages[0].Children[0].Job.Command
	if s.PanelJobConnection(ctx, command, owner) != draft.WorkflowID || s.PanelJobConnection(ctx, command, "") != "" {
		t.Fatal("missing owner link or unauthenticated link exposed")
	}
	command.Actor = "different-actor"
	if s.PanelJobConnection(ctx, command, owner) != "" {
		t.Fatal("operation ID alone matched a workflow")
	}
	var schema, jobs int
	must(s.db.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&schema))
	if schema != ControllerSchemaCurrent {
		t.Fatalf("expected name-aware schema, got %d", schema)
	}
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs").Scan(&jobs))
	selection := ConnectionSelection{Kind: connectionWorkflow, ID: draft.WorkflowID}
	checkName := func(name string, rev int64) {
		t.Helper()
		d, e := s.ReadConnectionDetail(ctx, selection)
		must(e)
		if d.Name != name || d.NameRevision != rev || d.CurrentRevision != review.Plan.Revision {
			t.Fatalf("wrong detail: %+v", d.ConnectionSummary)
		}
	}
	detail, combined, err := s.ReadPanelConnectionDetail(ctx, selection, owner)
	must(err)
	if combined == nil || !reflect.DeepEqual(*combined, status) || detail.CurrentRevision != combined.Plan.Revision || !reflect.DeepEqual(detail.Progress, &combined.Progress) {
		t.Fatal("owner detail diverged from admitted workflow")
	}
	if _, v, err := s.ReadPanelConnectionDetail(ctx, selection, ""); !errors.Is(err, ErrDenied) || v != nil {
		t.Fatal("empty owner received status", err)
	}
	checkName(draft.Name, 0)
	checkSearch := func(name string, expected int) {
		t.Helper()
		page, e := s.ListConnections(ctx, BrowseQuery{Search: name, Limit: 10})
		must(e)
		if len(page.Items) != expected {
			t.Fatalf("search %q: got %+v", name, page.Items)
		}
		if expected == 1 && (page.Items[0].ID != draft.WorkflowID || page.Items[0].Kind != connectionWorkflow) {
			t.Fatal(page.Items)
		}
	}
	checkSearch("original LINK", 1)
	change := ConnectionChange{Kind: connectionWorkflow, ID: draft.WorkflowID, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "Renamed link"}}
	_, err = s.saveConnection(ctx, change, actor, func(scope []accessPair) error {
		// Both native membership and pair-only participants must be
		// authorized from the retained plan, not the caller's request.
		if !reflect.DeepEqual(scope, []accessPair{{pair.NodeA, "frp:frp-a"}, {pair.NodeB, "connection:" + draft.WorkflowID}}) {
			t.Fatalf("wrong rename scope: %+v", scope)
		}
		return ErrDenied
	})
	if !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	checkName(draft.Name, 0)
	invalid := change
	invalid.Pair = &pair
	if _, err = s.SaveConnection(ctx, invalid, actor); err == nil {
		t.Fatal("rename accepted membership change")
	}
	first, err := s.SaveConnection(ctx, change, actor)
	must(err)
	if first.Kind != connectionWorkflow || first.Revision != 1 {
		t.Fatal(first)
	}
	replay, err := s.SaveConnection(ctx, change, actor)
	must(err)
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("exact replay changed receipt")
	}
	checkName(change.Name, 1)
	checkSearch("original LINK", 0)
	checkSearch("renamed LINK", 1)
	stale := change
	stale.Name = "stale overwrite"
	if _, err = s.SaveConnection(ctx, stale, actor); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	// Same identifier in the group namespace remains independent.
	group := ConnectionChange{ID: draft.WorkflowID, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "Independent group", Pair: &pair, Members: []InspectSelection{}}}
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	checkName(change.Name, 1)
	g, e := s.ReadConnectionDetail(ctx, ConnectionSelection{Kind: connectionGroup, ID: group.ID})
	must(e)
	if g.Name != group.Name {
		t.Fatal(g.Name)
	}
	change.ExpectedRevision = 1
	change.Name = "Final display name"
	_, err = s.SaveConnection(ctx, change, actor)
	must(err)
	checkName(change.Name, 2)
	_, err = s.ConfirmPanelCreation(ctx, review, owner)
	must(err)
	checkName(change.Name, 2)
	var after int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs").Scan(&after))
	if after != jobs {
		t.Fatalf("metadata changes admitted jobs: %d -> %d", jobs, after)
	}
	s.Close()
	s, err = Open(ctx, dsn, "epoch-a")
	must(err)
	checkName(change.Name, 2)
	checkSearch("Final display", 1)
	retained, err := s.ReadCreationPlan(ctx, draft.WorkflowID)
	must(err)
	if !reflect.DeepEqual(retained.Plan, review.Plan) {
		t.Fatal("rename mutated original review")
	}
	// Older unnamed workflow remains a single logical connection, and
	// may be named without manufacturing an association.
	draft.WorkflowID, draft.Name = "unnamed-pair", ""
	draft.Transfer[0].Resource.Instance = "frp-other"
	draft.Transfer[0].Resource.FRP.Server.Control = "127.0.0.1:24002"
	legacy, err := s.PreviewPanelCreationPair(ctx, draft, owner)
	must(err)
	_, err = s.ConfirmPanelCreation(ctx, legacy, owner)
	must(err)
	d, err := s.ReadConnectionDetail(ctx, ConnectionSelection{Kind: connectionWorkflow, ID: draft.WorkflowID})
	must(err)
	if d.Name != draft.WorkflowID || d.NameRevision != 0 {
		t.Fatal(d)
	}
	change.ID, change.ExpectedRevision, change.Name = draft.WorkflowID, 0, "Named later"
	_, err = s.SaveConnection(ctx, change, actor)
	must(err)
	checkSearch("Named later", 1)
}
