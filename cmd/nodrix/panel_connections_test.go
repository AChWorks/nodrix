package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func connectionFixtureForm() url.Values {
	return url.Values{"workflow_id": {"web-pair"}, "node_a": {"fixture-node-a"}, "node_b": {"fixture-node-b"}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "underlay_a": {"192.0.2.11"}, "underlay_b": {"192.0.2.12"}, "prefix_a": {"10.211.0.1/30"}, "prefix_b": {"10.211.0.2/30"}, "control_port": {"19941"}, "credential_a": {"fixture"}, "credential_b": {"fixture"}, "entry": {"192.0.2.11:19942"}, "end_port": {""}, "backend": {"127.0.0.1:18888"}}
}
func TestConnectionFormAndTemplate(t *testing.T) {
	v := connectionFixtureForm()
	d, err := connectionFormDraft(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Connectivity) != 2 || len(d.Transfer) != 2 || d.Transfer[0].Resource.Backhaul.Tunnel != "10.211.0.1:19941" || d.Connectivity[0].Resource.Link.Peer != "10.211.0.2/30" {
		t.Fatal("invalid complementary pair", d)
	}
	v.Set("server_side", "b")
	d, err = connectionFormDraft(v)
	if err != nil || d.Transfer[0].Node != "fixture-node-b" || d.Transfer[0].Resource.Backhaul.Tunnel != "10.211.0.2:19941" {
		t.Fatal("role swap", d, err)
	}
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, transfer := range append([]string{"none", "frp"}, protocol.NativeBackhaulTransports()...) {
			if transfer != "none" && transfer != "frp" {
				transfer = "backhaul:" + transfer
			}
			v.Set("transfer", transfer)
			for _, method := range []string{"direct", "new", "existing"} {
				v.Set("connectivity", method)
				p := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
				var out bytes.Buffer
				if err = tpl.ExecuteTemplate(&out, "panel.html", p); err != nil {
					t.Fatalf("%s/%s/%s: %v", lang, method, transfer, err)
				}
			}
		}
		p := panelPage{Page: "connection_detail", Lang: lang, CSRF: "fixture", Ops: &panelOperations{Connection: &controller.ConnectionDetail{ConnectionSummary: controller.ConnectionSummary{Kind: "group", ID: "fixture", Name: "fixture", Revision: 1}, CurrentRevision: 1, Group: &controller.ConnectionRecord{ID: "fixture", Revision: 1, ConnectionDocument: controller.ConnectionDocument{Name: "fixture", Members: []controller.InspectSelection{}}}}}}
		var out bytes.Buffer
		if err = tpl.ExecuteTemplate(&out, "panel.html", p); err != nil {
			t.Fatal(err)
		}
	}
}

// Real PostgreSQL, authenticated HTTP review/confirmation and the production
// creation worker; receipts stand in for isolated native engine effects.
func testPanelConnectionRuntime(t *testing.T, ctx context.Context, p *panelTestClient, s *controller.Store, epoch string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v := connectionFixtureForm()
	nodes := []string{"fixture-web-pair-a", "fixture-web-pair-b"}
	for _, node := range nodes {
		secret := strings.Repeat("pair-fixture-", 4)
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := s.Inventory(ctx, node)
		must(err)
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
	}
	v.Set("node_a", nodes[0])
	v.Set("node_b", nodes[1])
	raw := p.get("/connectivity/connections/new?"+url.Values{"node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "workflow_id": {"web-pair"}, "lang": {"en"}}.Encode(), 200)
	requirePanelText(t, raw, "Configure selected connection")
	raw, _ = p.post("/connectivity/connections/preview", v, 200)
	var review controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, raw, "prepared")), &review))
	if review.Plan.Origin != "panel-owner" || review.Plan.Actor != "panel-owner:fixture-owner" || len(review.Plan.Stages) != 2 {
		t.Fatal("incorrect Web review provenance", review.Plan)
	}
	noJob := func(id string) {
		t.Helper()
		if _, err := s.Job(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("unexpected admitted effect", id, err)
		}
	}
	for _, stage := range review.Plan.Stages {
		for _, c := range stage.Commands {
			noJob(c.ID)
		}
	}
	form := url.Values{"prepared": {opsValue(t, raw, "prepared")}, "signature": {opsValue(t, raw, "signature")}, "confirm": {"yes"}}
	tampered := url.Values{"prepared": {form.Get("prepared") + " "}, "signature": {form.Get("signature")}, "confirm": {"yes"}}
	p.post("/connectivity/connections/confirm", tampered, 422)
	noJob(review.Plan.Stages[0].Commands[0].ID)
	_, location := p.post("/connectivity/connections/confirm", form, 303)
	if location != "/connectivity/connections/workflow/web-pair" {
		t.Fatal(location)
	}
	p.post("/connectivity/connections/confirm", form, 303)
	requirePanelText(t, p.get(location, 200), "web-pair")
	requirePanelText(t, p.get("/connectivity/connections?q=web-pair", 200), "web-pair")
	p.post("/logout", nil, 303)
	p.get(location, 303)
	for _, c := range review.Plan.Stages[0].Commands {
		inv, err := s.Inventory(ctx, c.Node)
		must(err)
		polled, err := s.Poll(ctx, c.Node, protocol.PollRequest{Version: protocol.Version, Node: c.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(polled.Commands) != 1 || polled.Commands[0].ID != c.ID {
			t.Fatal("unexpected first stage", polled.Commands)
		}
		receipt := protocol.NewReceipt(polled.Commands[0], "verified", "fixture native effect")
		receipt.Observed = "present"
		must(s.AcceptReceipt(ctx, c.Node, receipt))
	}
	run := func(owner string) func() {
		worker, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); s.RunHumanCreationPlans(worker, nil, owner, 3*time.Second) }()
		return func() { cancel(); <-done }
	}
	stop := run("replacement-owner")
	time.Sleep(1250 * time.Millisecond)
	stop()
	for _, c := range review.Plan.Stages[1].Commands {
		noJob(c.ID)
	}
	stop = run("fixture-owner")
	defer stop()
	deadline := time.Now().Add(6 * time.Second)
	for {
		job, err := s.Job(ctx, review.Plan.Stages[1].Commands[0].ID)
		if err == nil && job.State == "queued" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("logged-out reviewed plan did not advance", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	p.login()
	requirePanelText(t, p.get(location+"?lang=fa", 200), `lang="fa" dir="rtl"`)
	t.Log("CONNECTION_WEB_RUNTIME_PG_PASS authenticated review, exact confirmation/replay, logout, replacement principal blocked, same configured owner automatically advances; synthetic receipts")
}
