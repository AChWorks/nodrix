package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestPanelAddressReviewPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_ADDRESS_PANEL_DSN")
	if dsn == "" {
		t.Skip("requires private PostgreSQL address panel fixture")
	}
	db, err := pgx.ParseConfig(dsn)
	if err != nil || db.Database != "nodrix_stage_b_test_address_panel" || !filepath.IsAbs(db.Host) || db.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	var tables int
	err = conn.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables)
	conn.Close(ctx)
	if err != nil || tables != 0 {
		t.Fatal("fixture not empty", err)
	}
	s, err := controller.Open(ctx, dsn, "address-panel-epoch")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	const node = "address-panel-node"
	const addr = "192.0.2.18"
	cert, secret := protocol.Digest([]byte(node)), "fixture-only-enrollment-secret-long"
	must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	n, err := s.Inventory(ctx, node)
	must(err)
	_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: "address-panel-epoch", WriterGeneration: n.ControllerWriterGeneration, Secret: secret})
	must(err)
	r := protocol.Resource{Engine: "frp", Instance: "address-panel-local", FRP: &protocol.FRP{Credential: "private-fixture-reference", Server: &protocol.FRPServer{Control: addr + ":7000"}}}
	c := protocol.Command{Version: protocol.Version, ID: "address-panel-take", Node: node, Epoch: "address-panel-epoch", Actor: "local-uid:0", Resource: r, Action: "takeover"}
	receipt := protocol.NewReceipt(c, "verified", "fixture authority")
	receipt.CurrentFence, receipt.LocalAuthority = 1, true
	must(s.AcceptLocal(ctx, node, protocol.LocalEvidence{Command: c, Receipt: receipt}))
	c.ID, c.Action, c.Fence = "address-panel-local-ensure", "ensure", 1
	receipt = protocol.NewReceipt(c, "verified", "fixture configuration")
	receipt.LocalAuthority, receipt.Observed = true, "present"
	must(s.AcceptLocal(ctx, node, protocol.LocalEvidence{Command: c, Receipt: receipt}))
	_, err = s.SaveService(ctx, controller.ServiceChange{ID: "address-panel-service", Name: "Fixture service", CatalogEdit: controller.CatalogEdit{WriterGeneration: n.ControllerWriterGeneration}, Endpoints: []controller.ServiceEndpoint{{ID: "web", Address: addr, Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBindingSelection{}, PathRunIDs: []string{}}, "panel-owner:fixture-owner")
	must(err)
	owner := openPanelTestClient(t, ctx, panelTestConfig(t, t.TempDir()), &backupManager{store: s, requestTimeout: 5 * time.Second}, "")
	path := "/nodes/" + node + "/management"
	owner.get(path+"?address="+addr, 303)
	owner.login()
	for _, lang := range []string{"en", "fa"} {
		q := url.Values{"address": {addr}, "replacement": {"192.0.2.19"}, "lang": {lang}}
		raw := string(owner.get(path+"?"+q.Encode(), 200))
		for _, want := range []string{"address-panel-service", "endpoint.web.address", "192.0.2.19", panelText(lang, "address_review_match_current"), panelText(lang, "address_review_kind_service"), "frp:address-panel-local", "address-panel-local-ensure", panelText(lang, "address_review_kind_local_evidence"), panelText(lang, "address_review_state_local_present")} {
			if !strings.Contains(raw, want) {
				t.Fatalf("%s: missing %q", lang, want)
			}
		}
		if strings.Contains(raw, "private-fixture-reference") || strings.Contains(raw, "address-panel-take") {
			t.Fatal("unqualified or protected local details appeared in review")
		}
	}
	raw := string(owner.get(path+"?address="+addr+"&address=192.0.2.19", 422))
	if !strings.Contains(raw, addr) {
		t.Fatal("attempted filter lost")
	}
	raw = string(owner.get(path+"?address=192.0.2.99", 200))
	if !strings.Contains(raw, panelText("en", "address_review_empty")) && !strings.Contains(raw, panelText("fa", "address_review_empty")) {
		t.Fatal("missing advisory empty state")
	}
}
