package main

import (
	"context"
	"encoding/json"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// This fixture owns an empty private database. A selectively failing history
// view proves that an eligible, unrelated first row really reaches the list's
// traffic query, while the Owner's metadata-only preview must not reach it.
func TestOwnerExistingOnlyPreviewWithoutConnectionHistoryPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CONNECTION_PREVIEW_HISTORY_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL connection preview fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_connection_preview_history" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select the empty private socket fixture database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	defer conn.Close(context.Background())
	var tables int
	must(conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables))
	if tables != 0 {
		t.Fatal("fixture database is not empty")
	}
	const epoch = "preview-history-fixture"
	store, err := controller.Open(ctx, dsn, epoch)
	must(err)
	defer store.Close()

	for _, node := range []string{"history-node", "selected-node", "peer-node"} {
		secret := "synthetic-preview-secret-" + node
		cert := protocol.Digest([]byte(node))
		must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, e := store.Inventory(ctx, node)
		must(e)
		_, e = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(e)
	}
	retain := func(node, id string, resource protocol.Resource) controller.InspectSelection {
		t.Helper()
		must(store.Enqueue(ctx, protocol.Command{ID: id, Node: node, Action: "ensure", Resource: resource}, "fixture-owner"))
		inv, e := store.Inventory(ctx, node)
		must(e)
		poll, e := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{resource.Engine}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		if len(poll.Commands) != 1 || poll.Commands[0].ID != id {
			t.Fatal("missing fixture command", poll)
		}
		command := poll.Commands[0]
		receipt := protocol.NewReceipt(command, "verified", "synthetic fixture")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, node, receipt))
		return controller.InspectSelection{Node: node, Resource: resource.Key(), Source: "central", OperationID: id, Fence: command.Fence, Epoch: epoch, WriterGeneration: inv.WriterGeneration}
	}
	link := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "198.18.10.1/30", Peer: "198.18.10.2/30"}}
	unrelated := retain("history-node", "history-link", link)
	selected := retain("selected-node", "selected-address", protocol.Resource{Engine: "address", Instance: "selected", Address: &protocol.LogicalAddress{IP: "192.0.2.10"}})
	_, err = store.SaveConnection(ctx, controller.ConnectionChange{ID: "a-unrelated", CatalogEdit: controller.CatalogEdit{WriterGeneration: unrelated.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "Unrelated STL", Members: []controller.InspectSelection{unrelated}}}, "fixture-owner")
	must(err)

	dep, err := store.ResolvePathDependency(ctx, unrelated.Node, unrelated.Resource)
	must(err)
	poll, err := store.Poll(ctx, unrelated.Node, protocol.PollRequest{Version: protocol.Version, Node: unrelated.Node, Epoch: epoch, WriterGeneration: unrelated.WriterGeneration, ConfiguredAdapters: []string{"stl"}})
	must(err)
	now := time.Now().UTC()
	sample := evidence.ManagedLinkEvidence{Node: unrelated.Node, Epoch: epoch, Resource: unrelated.Resource, Fence: &dep.Fence, SpecSHA256: dep.SpecSHA256, LocalState: "verified", Backend: "gre", Local: link.Link.Local, Peer: link.Link.Peer, PeerState: "unmeasured", SourceAnchor: poll.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-history", Sequence: 1}, StartedAt: now, ObservedAt: now, Reading: &engine.NativeLinkReading{Source: engine.LinuxStats64Source, ArtifactSHA256: protocol.Digest([]byte("fixture-stl")), Interface: "stl-fixture", IfIndex: 7, AdminUp: opsPtr(true), OperState: "UNKNOWN"}}
	payload, err := json.Marshal(sample)
	must(err)
	_, err = store.AcceptTelemetry(ctx, unrelated.Node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: unrelated.Node, Epoch: epoch, Stream: "fixture-history", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(payload)}, Observation: payload})
	must(err)

	// The view fails only the traffic enrichment query, not the native
	// evidence query. A normal list below confirms the failure is reachable.
	_, err = conn.Exec(ctx, `ALTER TABLE telemetry_observations RENAME TO fixture_history_observations;
CREATE FUNCTION fixture_history_guard() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
BEGIN
 IF position('CROSS JOIN LATERAL (SELECT stream,sequence,observed_at' in current_query()) > 0 THEN
  RAISE EXCEPTION 'fixture traffic history unavailable';
 END IF;
 RETURN true;
END $$;
CREATE VIEW telemetry_observations AS SELECT * FROM fixture_history_observations WHERE fixture_history_guard()`)
	must(err)
	defer func() {
		_, e := conn.Exec(context.Background(), `DROP VIEW telemetry_observations; ALTER TABLE fixture_history_observations RENAME TO telemetry_observations; DROP FUNCTION fixture_history_guard()`)
		if e != nil {
			t.Error(e)
		}
	}()
	_, err = store.ListConnections(ctx, controller.BrowseQuery{Limit: 1})
	if err == nil || !strings.Contains(err.Error(), "fixture traffic history unavailable") {
		t.Fatalf("unrelated STL did not reach failing traffic history: %v", err)
	}

	client := openPanelTestClient(t, ctx, panelTestConfig(t, t.TempDir()), &backupManager{store: store, requestTimeout: 5 * time.Second}, "", nil)
	client.login()
	values := url.Values{"workflow_id": {"preview-association"}, "name": {"Selected association"}, "node_a": {"selected-node"}, "node_b": {"peer-node"}, "connectivity": {"existing"}, "transfer": {"none"}, "reuse": {selectionJSON(selected)}}
	page, _ := client.post("/connectivity/connections/preview?lang=en", values, 200)
	for _, text := range []string{"Selected association", "selected-node", "peer-node", html.EscapeString(selectionJSON(selected))} {
		requirePanelText(t, page, text)
	}
	if got := opsValue(t, page, "writer_generation"); got != selected.WriterGeneration {
		t.Fatalf("wrong writer generation: %q", got)
	}
}
