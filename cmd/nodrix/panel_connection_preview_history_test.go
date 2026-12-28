package main

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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
	storeApp := "preview-store-" + diagnostic.NewRequestID()
	storeDSN := dsn
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, e := url.Parse(dsn)
		must(e)
		q := u.Query()
		q.Set("application_name", storeApp)
		u.RawQuery = q.Encode()
		storeDSN = u.String()
	} else {
		storeDSN += " application_name=" + storeApp
	}
	store, err := controller.Open(ctx, storeDSN, epoch)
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
	_, err = store.SaveConnection(ctx, controller.ConnectionChange{ID: "b-unrelated", CatalogEdit: controller.CatalogEdit{WriterGeneration: unrelated.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "Second STL", Members: []controller.InspectSelection{unrelated}}}, "fixture-owner")
	must(err)
	_, err = store.SaveConnection(ctx, controller.ConnectionChange{ID: "z-hidden", CatalogEdit: controller.CatalogEdit{WriterGeneration: selected.WriterGeneration}, ConnectionDocument: controller.ConnectionDocument{Name: "Hidden association", Members: []controller.InspectSelection{selected}}}, "fixture-owner")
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

	// Only this private Store's sessions have a statement timeout. The guard
	// below delays only the optional history statement, not the catalog reads.
	timeoutDSN := storeDSN
	if strings.HasPrefix(storeDSN, "postgres://") || strings.HasPrefix(storeDSN, "postgresql://") {
		u, e := url.Parse(storeDSN)
		must(e)
		q := u.Query()
		q.Set("statement_timeout", "3s")
		u.RawQuery = q.Encode()
		timeoutDSN = u.String()
	} else {
		timeoutDSN += " statement_timeout=3s"
	}
	timeoutStore, err := controller.Open(ctx, timeoutDSN, epoch)
	must(err)
	defer timeoutStore.Close()

	// The view fails only the traffic enrichment query, not the native
	// evidence query. Session advisory locks survive savepoint rollback and
	// are allowed in read-only transactions. Each attempt takes a distinct key
	// in this private database's reserved fixture namespace.
	_, err = conn.Exec(ctx, `ALTER TABLE telemetry_observations RENAME TO fixture_history_observations;
CREATE FUNCTION fixture_history_guard() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
DECLARE attempt integer;
 BEGIN
 IF position('CROSS JOIN LATERAL (SELECT stream,sequence,observed_at' in current_query()) > 0 THEN
  LOOP
   SELECT coalesce(max(objid::bigint),0)::integer + 1 INTO attempt FROM pg_locks
   WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
    AND classid=1313813576 AND objsubid=2;
   EXIT WHEN pg_try_advisory_lock(1313813576, attempt);
  END LOOP;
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
	attempts := func() int64 {
		t.Helper()
		var count int64
		must(conn.QueryRow(ctx, `SELECT count(*) FROM pg_locks
 WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
  AND classid=1313813576 AND objsubid=2 AND granted`).Scan(&count))
		return count
	}
	if attempts() != 0 {
		t.Fatal("fixture advisory-lock namespace is not empty")
	}
	first, err := store.ListConnections(ctx, controller.BrowseQuery{Limit: 1})
	must(err)
	if len(first.Items) != 1 || first.Items[0].ID != "a-unrelated" || first.NextCursor == "" || !first.Items[0].ManageAllowed ||
		len(first.Items[0].Traffic) != 1 || first.Items[0].Traffic[0].State != "unavailable" ||
		first.Items[0].Traffic[0].Ingress != nil || first.Items[0].Traffic[0].Egress != nil || attempts() == 0 {
		t.Fatalf("failed traffic affected first list page: %+v", first)
	}
	firstAttempts := attempts()
	second, err := store.ListConnections(ctx, controller.BrowseQuery{Limit: 1, Cursor: first.NextCursor})
	must(err)
	if len(second.Items) != 1 || second.Items[0].ID != "b-unrelated" || second.NextCursor == "" ||
		!second.Items[0].ManageAllowed || len(second.Items[0].Traffic) != 1 || second.Items[0].Traffic[0].State != "unavailable" ||
		second.Items[0].Traffic[0].Ingress != nil || second.Items[0].Traffic[0].Egress != nil || attempts() <= firstAttempts {
		t.Fatalf("failed traffic affected second list page: %+v", second)
	}

	panelCfg := panelTestConfig(t, t.TempDir())
	client := openPanelTestClient(t, ctx, panelCfg, &backupManager{store: store, requestTimeout: 5 * time.Second}, "")
	client.login()
	ownerList := client.get("/connectivity/connections?lang=en&limit=1", 200)
	requirePanelText(t, ownerList, "Unrelated STL")
	requirePanelText(t, ownerList, `href="/connectivity/connections/group/a-unrelated"`)
	requirePanelText(t, ownerList, panelText("en", "connection_list_traffic_unavailable"))
	excludeConnectionText(t, ownerList, "bit/s", "Second STL", "Hidden association", "fixture traffic history unavailable")
	account := func(id string, history bool) *panelTestClient {
		t.Helper()
		grants := []controller.AccessGrant{
			{Operation: "connections", Node: unrelated.Node, Resource: unrelated.Resource},
			{Operation: "connection_detail", Node: unrelated.Node, Resource: unrelated.Resource},
		}
		if history {
			grants = append(grants, controller.AccessGrant{Operation: "history", Node: unrelated.Node, Resource: unrelated.Resource})
		}
		_, e := store.SaveHumanAccount(ctx, controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: id, Revision: diagnostic.NewRequestID(), Enabled: true, Grants: grants}, PasswordHash: panelCfg.PasswordHash}, "fixture-owner")
		must(e)
		c := panelClientAt(t, client.server)
		c.post("/login", url.Values{"owner": {id}, "password": {panelTestPassword}}, 303)
		c.csrf = opsValue(t, c.get("/human/settings?lang=en", 200), "csrf")
		return c
	}
	scoped := account("history-reader", true)
	withoutHistory := account("catalog-reader", false)
	for _, lang := range []string{"en", "fa"} {
		body := scoped.get("/human/connections?lang="+lang+"&limit=1", 200)
		requirePanelText(t, body, "Unrelated STL")
		requirePanelText(t, body, `href="/human/connections/group/a-unrelated"`)
		requirePanelText(t, body, panelText(lang, "connection_list_traffic_unavailable"))
		excludeConnectionText(t, body, "bit/s", "Second STL", "Hidden association", "selected-node", "fixture traffic history unavailable")
		m := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(body)
		if len(m) != 2 {
			t.Fatal("missing scoped continuation")
		}
		next := scoped.get("/human/connections"+html.UnescapeString(string(m[1])), 200)
		requirePanelText(t, next, "Second STL")
		requirePanelText(t, next, `href="/human/connections/group/b-unrelated"`)
		excludeConnectionText(t, next, "Unrelated STL", "Hidden association", "selected-node", "bit/s")
		before := attempts()
		noHistory := withoutHistory.get("/human/connections?lang="+lang+"&limit=1", 200)
		requirePanelText(t, noHistory, panelText(lang, "connection_list_not_read"))
		requirePanelText(t, noHistory, `href="/human/connections/group/a-unrelated"`)
		excludeConnectionText(t, noHistory, "Hidden association", "selected-node", "bit/s")
		if attempts() != before {
			t.Fatal("history without a grant was queried")
		}
	}
	beforePreview := attempts()
	values := url.Values{"workflow_id": {"preview-association"}, "name": {"Selected association"}, "node_a": {"selected-node"}, "node_b": {"peer-node"}, "connectivity": {"existing"}, "transfer": {"none"}, "reuse": {selectionJSON(selected)}}
	page, _ := client.post("/connectivity/connections/preview?lang=en", values, 200)
	for _, text := range []string{"Selected association", "selected-node", "peer-node", html.EscapeString(selectionJSON(selected))} {
		requirePanelText(t, page, text)
	}
	if got := opsValue(t, page, "writer_generation"); got != selected.WriterGeneration {
		t.Fatalf("wrong writer generation: %q", got)
	}
	if attempts() != beforePreview {
		t.Fatal("unrelated connection traffic was queried by metadata preview")
	}

	// Keep the ordinary failure assertions above, then switch the same
	// history-only fault to a bounded delay longer than the private session
	// timeout. Session advisory locks survive the timeout and prove entry.
	_, err = conn.Exec(ctx, `CREATE OR REPLACE FUNCTION fixture_history_guard() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$
DECLARE attempt integer;
BEGIN
 IF position('CROSS JOIN LATERAL (SELECT stream,sequence,observed_at' in current_query()) > 0 THEN
  SELECT coalesce(max(objid::bigint),0)::integer + 1 INTO attempt FROM pg_locks
  WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
   AND classid=1313813576 AND objsubid=2;
  IF NOT pg_try_advisory_lock(1313813576, attempt) THEN
   RAISE EXCEPTION 'fixture advisory lock contention';
  END IF;
  PERFORM pg_sleep(5);
 END IF;
 RETURN true;
END $$`)
	must(err)

	// Independently prove this is PostgreSQL's real statement timeout, rather
	// than a synthetic 57014 or a request deadline. The probe owns its locks.
	probe, err := pgx.ConnectConfig(ctx, cfg)
	must(err)
	defer probe.Close(context.Background())
	probeTx, err := probe.Begin(ctx)
	must(err)
	_, err = probeTx.Exec(ctx, "SET LOCAL statement_timeout = '3s'")
	must(err)
	var guard bool
	err = probeTx.QueryRow(ctx, `SELECT fixture_history_guard() /* CROSS JOIN LATERAL (SELECT stream,sequence,observed_at */`).Scan(&guard)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "57014" || ctx.Err() != nil {
		t.Fatalf("history timeout probe = %v, context = %v", err, ctx.Err())
	}
	must(probeTx.Rollback(ctx))
	_, err = probe.Exec(ctx, "SELECT pg_advisory_unlock_all()")
	must(err)
	must(probe.Close(ctx))
	if got := attempts(); got != beforePreview {
		t.Fatalf("probe left fixture advisory locks: got=%d expected=%d", got, beforePreview)
	}

	timeoutFirstAttempts := attempts()
	timeoutFirst, err := timeoutStore.ListConnections(ctx, controller.BrowseQuery{Limit: 1})
	must(err)
	if len(timeoutFirst.Items) != 1 || timeoutFirst.Items[0].ID != "a-unrelated" || timeoutFirst.NextCursor == "" ||
		!timeoutFirst.Items[0].ManageAllowed || len(timeoutFirst.Items[0].Traffic) != 1 ||
		timeoutFirst.Items[0].Traffic[0].State != "unavailable" || timeoutFirst.Items[0].Traffic[0].Ingress != nil ||
		timeoutFirst.Items[0].Traffic[0].Egress != nil || !timeoutFirst.Items[0].Traffic[0].ReceivedAt.IsZero() || attempts() <= timeoutFirstAttempts {
		t.Fatalf("timed-out history affected first list page: %+v", timeoutFirst)
	}
	timeoutSecondAttempts := attempts()
	timeoutSecond, err := timeoutStore.ListConnections(ctx, controller.BrowseQuery{Limit: 1, Cursor: timeoutFirst.NextCursor})
	must(err)
	if len(timeoutSecond.Items) != 1 || timeoutSecond.Items[0].ID != "b-unrelated" || timeoutSecond.NextCursor == "" ||
		!timeoutSecond.Items[0].ManageAllowed || len(timeoutSecond.Items[0].Traffic) != 1 ||
		timeoutSecond.Items[0].Traffic[0].State != "unavailable" || timeoutSecond.Items[0].Traffic[0].Ingress != nil ||
		timeoutSecond.Items[0].Traffic[0].Egress != nil || !timeoutSecond.Items[0].Traffic[0].ReceivedAt.IsZero() || attempts() <= timeoutSecondAttempts {
		t.Fatalf("timed-out history affected second list page: %+v", timeoutSecond)
	}
	timeoutClient := openPanelTestClient(t, ctx, panelCfg, &backupManager{store: timeoutStore, requestTimeout: 8 * time.Second}, "")
	timeoutScoped := panelClientAt(t, timeoutClient.server)
	timeoutScoped.post("/login", url.Values{"owner": {"history-reader"}, "password": {panelTestPassword}}, 303)
	trafficDisclosure := func(body []byte, lang string) {
		t.Helper()
		pattern := `(?s)<h4>` + regexp.QuoteMeta(html.EscapeString(panelText(lang, "connection_list_traffic"))) + `</h4>(.*?)</details>`
		m := regexp.MustCompile(pattern).FindSubmatch(body)
		if len(m) != 2 {
			t.Fatal("missing traffic disclosure")
		}
		requirePanelText(t, m[1], panelText(lang, "connection_list_traffic_unavailable"))
		excludeConnectionText(t, m[1], "bit/s", panelText(lang, "received_at"))
	}
	for _, lang := range []string{"en", "fa"} {
		before := attempts()
		body := timeoutScoped.get("/human/connections?lang="+lang+"&limit=1", 200)
		requirePanelText(t, body, "Unrelated STL")
		requirePanelText(t, body, `href="/human/connections/group/a-unrelated"`)
		excludeConnectionText(t, body, "Second STL", "Hidden association", "selected-node")
		trafficDisclosure(body, lang)
		m := regexp.MustCompile(`href="(\?[^"]*cursor=[^"]*)"`).FindSubmatch(body)
		if len(m) != 2 || attempts() <= before {
			t.Fatal("missing scoped continuation or timed-out history attempt")
		}
		before = attempts()
		next := timeoutScoped.get("/human/connections"+html.UnescapeString(string(m[1])), 200)
		requirePanelText(t, next, "Second STL")
		requirePanelText(t, next, `href="/human/connections/group/b-unrelated"`)
		excludeConnectionText(t, next, "Unrelated STL", "Hidden association", "selected-node")
		trafficDisclosure(next, lang)
		if attempts() <= before {
			t.Fatal("second scoped page did not reach timed-out history")
		}
	}
	// Both Stores use storeApp. Count and verify their locks before closing
	// either pool, since backend session shutdown can finish asynchronously.
	lastAttempts := attempts()
	var locks, foreignLocks int64
	must(conn.QueryRow(ctx, `SELECT count(*), count(*) FILTER (
 WHERE a.pid IS NULL OR a.pid=pg_backend_pid() OR a.application_name IS DISTINCT FROM $1)
 FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid=l.pid
 WHERE l.locktype='advisory' AND l.database=(SELECT oid FROM pg_database WHERE datname=current_database())
  AND l.classid=1313813576 AND l.objsubid=2 AND l.granted`, storeApp).Scan(&locks, &foreignLocks))
	if locks != lastAttempts || locks == 0 || foreignLocks != 0 {
		t.Fatalf("fixture locks not exclusively held by Store sessions: total=%d foreign=%d expected=%d", locks, foreignLocks, lastAttempts)
	}
	timeoutStore.Close()
	store.Close()
	waitCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var remaining int64
		err := conn.QueryRow(waitCtx, `SELECT count(*) FROM pg_locks
 WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
  AND classid=1313813576 AND objsubid=2 AND granted`).Scan(&remaining)
		if err != nil {
			t.Fatalf("query fixture advisory locks after Store close: %v", err)
		}
		if remaining == 0 {
			break
		}
		select {
		case <-waitCtx.Done():
			t.Fatalf("fixture advisory locks survived Store close: %d remaining: %v", remaining, waitCtx.Err())
		case <-ticker.C:
		}
	}
}
