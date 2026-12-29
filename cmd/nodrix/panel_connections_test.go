package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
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
				if transfer != "none" {
					requirePanelText(t, out.Bytes(), panelText(lang, connectionFieldLabelKey(v, "server_host")))
					requirePanelText(t, out.Bytes(), panelText(lang, connectionEndpointHelpKey(v)))
					for _, fragment := range []string{`id="connection-endpoint-help"`, `name="server_side" aria-describedby="connection-endpoint-help"`, `name="server_host" value="`, `name="control_port" value="`} {
						if !strings.Contains(out.String(), fragment) {
							t.Fatalf("%s/%s/%s: missing %s", lang, method, transfer, fragment)
						}
					}
					for _, name := range []string{"server_host", "control_port"} {
						start := strings.Index(out.String(), `name="`+name+`"`)
						end := strings.Index(out.String()[start:], ">")
						if end < 0 || !strings.Contains(out.String()[start:start+end], `aria-describedby="connection-endpoint-help"`) {
							t.Fatalf("%s/%s/%s: %s help not associated in SSR", lang, method, transfer, name)
						}
					}
					if method == "existing" {
						excludeConnectionText(t, out.Bytes(), panelText(lang, "server_host"))
					}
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

func TestExistingConnectionEndpointGuidance(t *testing.T) {
	for _, transfer := range []string{"backhaul:tcp", "frp"} {
		t.Run(transfer, func(t *testing.T) {
			v := connectionFixtureForm()
			v.Set("connectivity", "existing")
			v.Set("transfer", transfer)
			v.Set("reuse", selectionJSON(controller.InspectSelection{Node: v.Get("node_a"), Resource: "stl:fixture", Source: "central", OperationID: "fixture-link"}))
			checkMissing := func() {
				t.Helper()
				_, err := connectionFormDraft(v)
				d := diagnostic.Describe(err)
				if err == nil || !connectionExistingEndpointMissing(d.Stage, d.Class) {
					t.Fatal("missing existing-path endpoint not explained", err)
				}
			}
			checkMissing()
			v.Set("control_bind", "192.0.2.11:19941")
			checkMissing()
			v.Set("control_dial", "192.0.2.11:19941")
			d, err := connectionFormDraft(v)
			if err != nil || len(d.Transfer) != 2 || len(d.Reuse) != 1 {
				t.Fatal("advanced endpoint pair was constrained", err)
			}
			v.Del("control_bind")
			v.Del("control_dial")
			v.Set("server_host", "192.0.2.11")
			v.Del("control_port")
			checkMissing()
			v.Set("control_port", "19941")
			if d, err = connectionFormDraft(v); err != nil || len(d.Transfer) != 2 {
				t.Fatal("ordinary explicit endpoint rejected", err)
			}
			v.Set("transfer", "none")
			v.Del("server_host")
			v.Del("control_port")
			if d, err = connectionFormDraft(v); err != nil || connectionHasEffects(d) || len(d.Reuse) != 1 {
				t.Fatal("metadata-only reuse became constrained", err)
			}
		})
	}
	for _, lang := range []string{"en", "fa"} {
		v := panelPage{Lang: lang, Page: "connection_new", Ops: &panelOperations{}, FailureStage: "panel.connections.preview/" + connectionExistingEndpointStage, FailureClass: "validation"}
		want := panelText(lang, "connection_endpoint_help_existing")
		if got := viewFailureGuidance(v); got != want {
			t.Fatal("owner guidance not localized", lang, got)
		}
		setHumanCatalogFailure(&v, &humanCatalogFailure{Status: 422, Stage: connectionExistingEndpointStage, Class: "validation"})
		if v.ErrorGuidance != want || v.Error != panelText(lang, "connection_existing_endpoint_missing") {
			t.Fatal("human guidance not localized", lang, v.Error, v.ErrorGuidance)
		}
	}
}

func TestOperatorBackhaulEntryRecovery(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		for _, answer := range []string{"/back\n", "\n19945\nno\n"} {
			v := connectionFixtureForm()
			v.Set("name", "Keep selections")
			before := v.Encode()
			var out bytes.Buffer
			c := &operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader("yes\n\n19947\n\n" + answer)), out: &out, lang: lang}
			err := c.connectionRows(v, backhaulMappingFields)
			if !strings.Contains(out.String(), missingBackhaulEntry(2).message(lang)) {
				t.Fatal(out.String())
			}
			if strings.HasPrefix(answer, "/back") {
				if !errors.Is(err, errConsoleBack) || v.Encode() != before {
					t.Fatal("cancel mutated selection", err)
				}
				continue
			}
			want, _ := url.ParseQuery(before)
			want.Add("entry", "19945")
			want.Add("end_port", "19947")
			want.Add("backend", "")
			if err != nil || want.Encode() != v.Encode() {
				t.Fatal("row recovery", err, v)
			}
			if _, err = c.connectionDraftForReview(v); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestOperatorExistingConnectionEndpointRecovery(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		for _, transfer := range []string{"backhaul:tcp", "frp"} {
			for _, tc := range []struct {
				name, host, port, bind, dial, input    string
				wantHost, wantPort, wantBind, wantDial string
				cancel, invalid                        bool
			}{
				{name: "missing-host", port: "19941", input: "192.0.2.11\n", wantHost: "192.0.2.11", wantPort: "19941"},
				{name: "missing-port", host: "192.0.2.11", input: "19941\n", wantHost: "192.0.2.11", wantPort: "19941"},
				{name: "missing-both", input: "192.0.2.11\n19941\n", wantHost: "192.0.2.11", wantPort: "19941"},
				{name: "preserve-bind", port: "19941", bind: "0.0.0.0:19941", input: "192.0.2.11\n", wantHost: "192.0.2.11", wantPort: "19941", wantBind: "0.0.0.0:19941"},
				{name: "explicit-pair", bind: "0.0.0.0:19941", dial: "192.0.2.11:19941", wantBind: "0.0.0.0:19941", wantDial: "192.0.2.11:19941"},
				{name: "correct-explicit-pair", bind: "0.0.0.0:19941", input: "\n192.0.2.11:19941\n", wantBind: "0.0.0.0:19941", wantDial: "192.0.2.11:19941"},
				{name: "cancel", port: "19941", input: "/back\n", wantPort: "19941", cancel: true},
				{name: "unrelated-invalid", port: "19941", input: "unused\n", wantPort: "19941", invalid: true},
			} {
				t.Run(lang+"/"+transfer+"/"+tc.name, func(t *testing.T) {
					v := connectionFixtureForm()
					v.Set("connectivity", "existing")
					v.Set("transfer", transfer)
					v.Set("name", "Retained task")
					v.Set("reuse", selectionJSON(controller.InspectSelection{Node: v.Get("node_a"), Resource: "stl:fixture", Source: "central", OperationID: "fixture-link"}))
					v.Set("server_host", tc.host)
					v.Set("control_port", tc.port)
					v.Set("control_bind", tc.bind)
					v.Set("control_dial", tc.dial)
					if tc.invalid {
						v.Set("node_b", v.Get("node_a"))
					}
					want, _ := url.ParseQuery(v.Encode())
					want.Set("server_host", tc.wantHost)
					want.Set("control_port", tc.wantPort)
					want.Set("control_bind", tc.wantBind)
					want.Set("control_dial", tc.wantDial)
					var out bytes.Buffer
					c := &operatorConsole{ctx: context.Background(), in: bufio.NewReader(strings.NewReader(tc.input)), out: &out, lang: lang}
					d, err := c.connectionDraftForReview(v)
					if v.Encode() != want.Encode() {
						t.Fatalf("draft changed unexpectedly: %v", v)
					}
					if tc.cancel {
						if !errors.Is(err, errConsoleBack) {
							t.Fatal("cancellation lost", err)
						}
						return
					}
					if tc.invalid {
						if err == nil || out.Len() != 0 {
							t.Fatal("unrelated validation intercepted", err, out.String())
						}
						return
					}
					if err != nil || len(d.Reuse) != 1 || len(d.Transfer) != 2 || len(d.Connectivity) != 0 || d.Name != "Retained task" {
						t.Fatal("invalid corrected review", d, err)
					}
					expected, err := connectionFormDraft(want)
					if err != nil {
						t.Fatal(err)
					}
					a, _ := json.Marshal(d)
					b, _ := json.Marshal(expected)
					if !bytes.Equal(a, b) {
						t.Fatal("review differs from shared compiler")
					}
					if tc.name == "explicit-pair" {
						if out.Len() != 0 {
							t.Fatal("valid override unexpectedly prompted")
						}
					} else if !strings.Contains(out.String(), panelText(lang, "connection_endpoint_help_existing")) {
						t.Fatal("missing localized correction guidance")
					}
				})
			}
		}
	}
}

func TestConnectionQuickPairingFormAndTemplate(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{protocol.STLModeWireGuard, protocol.STLModeIPsecESP, protocol.STLModeIPsecNATT} {
		for _, side := range []string{"a", "b"} {
			t.Run(mode+"/"+side, func(t *testing.T) {
				v := connectionFixtureForm()
				v.Set("mode", mode)
				v.Set("creator_side", side)
				v.Set("udp_port_a", "51820")
				v.Set("udp_port_b", "51821")
				v.Set("keepalive_a", "10")
				v.Set("keepalive_b", "20")
				v.Set("routed_prefixes_a", "10.10.0.0/24")
				v.Set("routed_prefixes_b", "10.20.0.0/24")
				d, err := connectionFormDraft(v)
				if err != nil {
					t.Fatal(err)
				}
				if !connectionHasEffects(d) || len(d.Connectivity) != 0 || len(d.QuickPairings) != 1 || len(d.Transfer) != 2 {
					t.Fatal("pairing was not compiled as a native effect")
				}
				q := d.QuickPairings[0]
				local, peer := "a", "b"
				if side == "b" {
					local, peer = peer, local
				}
				if q.Handoff.Sender != v.Get("node_"+local) || q.Handoff.Recipient != v.Get("node_"+peer) ||
					q.Handoff.ID != controller.PairCreationHandoffID(d.WorkflowID, q.Handoff.Sender, q.Handoff.LinkID) {
					t.Fatal("unstable or reversed transfer identity", q.Handoff)
				}
				if mode == protocol.STLModeWireGuard {
					if q.WireGuard == nil || q.IPsec != nil ||
						q.WireGuard.Local != v.Get("prefix_"+local) || q.WireGuard.Peer != v.Get("prefix_"+peer) ||
						q.WireGuard.UnderlayLocal != v.Get("underlay_"+local) || q.WireGuard.UnderlayPeer != v.Get("underlay_"+peer) ||
						len(q.WireGuard.LocalRoutedPrefixes) != 1 || q.WireGuard.LocalRoutedPrefixes[0] != v.Get("routed_prefixes_"+local) {
						t.Fatal("WireGuard inputs lost or reversed", q)
					}
				} else if q.IPsec == nil || q.WireGuard != nil || q.IPsec.Local != v.Get("prefix_"+local) || q.IPsec.Peer != v.Get("prefix_"+peer) {
					t.Fatal("IPsec inputs lost or reversed", q)
				}
				for _, lang := range []string{"en", "fa"} {
					page := panelPage{Page: "connection_new", Lang: lang, CSRF: "fixture", Ops: &panelOperations{ConnectionDraft: newPanelConnectionDraft(v)}}
					var out bytes.Buffer
					if err := tpl.ExecuteTemplate(&out, "panel.html", page); err != nil {
						t.Fatal(err)
					}
					html := out.String()
					if !strings.Contains(html, `name="creator_side"`) {
						t.Fatal("creator control missing")
					}
					if mode == protocol.STLModeWireGuard {
						for _, field := range []string{"udp_port_a", "udp_port_b", "keepalive_a", "keepalive_b", "routed_prefixes_a", "routed_prefixes_b"} {
							if strings.Count(html, `name="`+field+`"`) != 1 {
								t.Fatalf("%s/%s: %s missing or duplicated", mode, lang, field)
							}
						}
					} else if strings.Contains(html, `name="keepalive_a"`) {
						t.Fatal("unrelated WireGuard options shown")
					}
				}
				v.Set("transfer", "none")
				only, err := connectionFormDraft(v)
				if err != nil || !connectionHasEffects(only) || len(only.Transfer) != 0 || len(only.QuickPairings) != 1 {
					t.Fatal("standalone pairing not supported", err)
				}
			})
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
	v.Set("name", "Owner named connection")
	raw := p.get("/connectivity/connections/new?"+url.Values{"node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"new"}, "mode": {"gre"}, "transfer": {"backhaul:tcp"}, "workflow_id": {"web-pair"}, "lang": {"en"}}.Encode(), 200)
	requirePanelText(t, raw, "Configure selected connection")
	raw, _ = p.post("/connectivity/connections/preview", v, 200)
	var review controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, raw, "prepared")), &review))
	if review.Plan.Origin != "panel-owner" || review.Plan.Actor != "panel-owner:fixture-owner" || review.Plan.Name != "Owner named connection" || len(review.Plan.Stages) != 2 {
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
	requirePanelText(t, p.get(location, 200), "Owner named connection")
	rename := url.Values{"kind": {"workflow"}, "id": {review.Plan.WorkflowID}, "writer_generation": {review.Plan.WriterGeneration}, "expected_revision": {"0"}, "name": {"Owner renamed connection"}, "confirm": {"yes"}}
	_, renamedLocation := p.post("/connectivity/connections/group/save?lang=en", rename, 303)
	if renamedLocation != location {
		t.Fatal(renamedLocation)
	}
	requirePanelText(t, p.get(location, 200), "Owner renamed connection")
	requirePanelText(t, p.get("/connectivity/connections?q=Owner+renamed+connection", 200), "Owner renamed connection")
	t.Log("OWNER_WEB_CONNECTION_RENAME_PASS")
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
		go func() { defer close(done); s.RunCreationPlans(worker, nil, owner, 3*time.Second) }()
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
	// The owner corrects the rejected member through the existing
	// browser review form, preserving the independently verified sibling.
	var good, rejected protocol.Command
	for i, c := range review.Plan.Stages[1].Commands {
		inv, err := s.Inventory(ctx, c.Node)
		must(err)
		polled, err := s.Poll(ctx, c.Node, protocol.PollRequest{Version: protocol.Version, Node: c.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(polled.Commands) != 1 || polled.Commands[0].ID != c.ID {
			t.Fatal("unexpected transfer dispatch")
		}
		state := "verified"
		if i == 0 {
			good = c
		} else {
			rejected = c
			state = "rejected"
		}
		r := protocol.NewReceipt(polled.Commands[0], state, "fixture transfer")
		if state == "verified" {
			r.Observed = "present"
		}
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	field := correctionFieldName(rejected.ID, "tunnel", 0)
	correction := url.Values{"workflow_id": {"web-pair"}, "plan_revision": {"1"}, "stage_revision": {"2"}, "retry": {rejected.ID}, field: {"bad-endpoint"}}
	page := p.get(location+"?lang=en", 200)
	requirePanelText(t, page, field)
	requirePanelText(t, page, "Correct endpoint settings")
	correction.Set("correction_view", opsValue(t, page, "correction_view"))
	correction.Set("correction_signature", opsValue(t, page, "correction_signature"))
	excludeConnectionText(t, page, correctionFieldPrefix+good.ID+".")
	page, _ = p.post("/connectivity/connections/correction", correction, 422)
	requirePanelText(t, page, "bad-endpoint")
	requirePanelText(t, page, field)
	correction.Set(field, "10.211.0.1:29942")
	page, _ = p.post("/connectivity/connections/correction", correction, 200)
	var fixed controller.CreationOwnerReview
	must(json.Unmarshal([]byte(opsValue(t, page, "prepared")), &fixed))
	if len(fixed.RetainedJobs) != 1 || fixed.RetainedJobs[good.ID] != "verified" {
		t.Fatal("review did not distinguish the exact retained member", fixed.RetainedJobs)
	}
	requirePanelText(t, page, panelText("en", "connection_review_retained_verified"))
	if len(fixed.Plan.Stages) != 1 || len(fixed.Plan.Stages[0].Commands) != 2 {
		t.Fatal("unexpected correction plan")
	}
	for _, c := range fixed.Plan.Stages[0].Commands {
		if c.Node == good.Node {
			if c.Fingerprint() != good.Fingerprint() {
				t.Fatal("verified sibling changed")
			}
		} else {
			if c.ID == rejected.ID || c.Resource.Key() != rejected.Resource.Key() || c.Resource.Backhaul.Tunnel != "10.211.0.1:29942" {
				t.Fatal("incorrect correction field")
			}
			noJob(c.ID)
		}
	}
	p.post("/connectivity/connections/confirm", url.Values{"prepared": {opsValue(t, page, "prepared")}, "signature": {opsValue(t, page, "signature")}, "confirm": {"yes"}}, 303)
	t.Log("OWNER_WEB_CONNECTION_TYPED_FIELD_CORRECTION_PASS")
	testConnectionOperatorParity(t, ctx, p, s, epoch)
	current, err := s.ReadCreationPlan(ctx, "web-pair")
	must(err)
	inv, err := s.Inventory(ctx, current.Plan.Pair.NodeA)
	must(err)
	retireURL := location + "/retirement"
	page, _ = p.post(retireURL, url.Values{"action": {"review"}, "plan_revision": {strconv.FormatInt(current.Plan.Revision, 10)}, "stage_revision": {strconv.FormatInt(current.History.Revision, 10)}, "writer_generation": {inv.WriterGeneration}}, 200)
	requirePanelText(t, page, "Detach association only")
	excludeConnectionText(t, page, `name="mode" value="verified_cleanup"`)
	retireForm := url.Values{"action": {"confirm"}, "prepared": {opsValue(t, page, "prepared")}, "signature": {opsValue(t, page, "signature")}, "confirm": {"yes"}, "mode": {"verified_cleanup"}}
	p.post(retireURL, retireForm, 422)
	retireForm.Set("mode", "detach")
	validSig := retireForm.Get("signature")
	retireForm.Set("signature", "invalid")
	p.post(retireURL, retireForm, 422)
	retireForm.Set("signature", validSig)
	p.post(retireURL, retireForm, 303)
	p.post(retireURL, retireForm, 303)
	requirePanelText(t, p.get(location+"?lang=en", 200), "Association detached; native removal was not requested.")
	excludeConnectionText(t, p.get("/connectivity/connections?state=active&lang=en", 200), location)
	requirePanelText(t, p.get("/connectivity/connections?state=retired&lang=en", 200), location)
	t.Log("OWNER_WEB_CONNECTION_RETIREMENT_PASS")
	t.Log("CONNECTION_WEB_RUNTIME_PG_PASS authenticated review, exact confirmation/replay, logout, replacement principal blocked, same configured owner automatically advances; synthetic receipts")
}

// Real Web + Unix-owner TUI against the same PostgreSQL catalog, not a
// second application implementation. Native effects remain fixture receipts.
func testConnectionOperatorParity(t *testing.T, ctx context.Context, p *panelTestClient, s *controller.Store, epoch string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	nodes := []string{"fixture-tui-pair-a", "fixture-tui-pair-b"}
	for _, node := range nodes {
		secret := strings.Repeat("pair-fixture-", 4)
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := s.Inventory(ctx, node)
		must(err)
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
	}
	owner := func(uid uint32) bool { return uid == uint32(os.Geteuid()) }
	socket := filepath.Join(t.TempDir(), "connection.sock")
	srv, l, err := localapi.Listen(socket, s.LocalWithOwnerCreation(5*time.Second, owner), owner)
	must(err)
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(l) }()
	defer func() { srv.Close(); <-done }()
	// A direct association must not create Jobs or require a service.
	direct := url.Values{"workflow_id": {"web-direct-no-effect"}, "node_a": {nodes[0]}, "node_b": {nodes[1]}, "connectivity": {"direct"}, "transfer": {"none"}, "name": {"Direct without managed engine"}}
	page, _ := p.post("/connectivity/connections/preview", direct, 200)
	requirePanelText(t, page, nodes[0])
	groupForm := url.Values{"id": {opsValue(t, page, "id")}, "expected_revision": {opsValue(t, page, "expected_revision")}, "writer_generation": {opsValue(t, page, "writer_generation")}, "node_a": {opsValue(t, page, "node_a")}, "node_b": {opsValue(t, page, "node_b")}, "name": {"Direct without managed engine"}, "confirm": {"yes"}}
	// No metadata or effect at preview.
	_, err = s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: "web-direct-no-effect"})
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("preview persisted metadata", err)
	}
	_, loc := p.post("/connectivity/connections/group/save", groupForm, 303)
	p.post("/connectivity/connections/group/save", groupForm, 303)
	if loc != "/connectivity/connections/group/web-direct-no-effect" {
		t.Fatal(loc)
	}
	requirePanelText(t, p.get(loc+"?lang=en", 200), nodes[1])
	group, err := s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: "web-direct-no-effect"})
	must(err)
	if group.Group.Pair == nil || group.Group.Pair.NodeA != nodes[0] || group.Group.Revision != 1 || len(group.Nodes) != 2 || group.Members != 0 {
		t.Fatal("incorrect metadata-only pair", group)
	}
	filtered, err := s.ListConnections(ctx, controller.BrowseQuery{Node: nodes[1], Search: "Direct without", Limit: 10})
	must(err)
	if len(filtered.Items) != 1 || filtered.Items[0].ID != group.ID {
		t.Fatal("pair filtering", filtered)
	}
	// Existing group edit must preserve explicit pair and no effects.
	groupForm.Set("expected_revision", "1")
	groupForm.Set("name", "Direct renamed")
	p.post("/connectivity/connections/group/save", groupForm, 303)
	group, err = s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: group.ID})
	must(err)
	if group.Group.Revision != 2 || group.Group.Pair == nil || group.Group.Name != "Direct renamed" {
		t.Fatal("lost pair during edit", group)
	}
	var out bytes.Buffer
	console := func(input string, action func(*operatorConsole) error) error {
		out.Reset()
		c := &operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: "en", role: "controller", socket: socket}
		return action(c)
	}
	must(console(strings.Join([]string{nodes[0], nodes[1], "direct", "none", "TUI Direct", "yes", ""}, "\n"), (*operatorConsole).guidedConnection))
	tuiGroups, err := s.ListConnections(ctx, controller.BrowseQuery{Search: "TUI Direct", Limit: 10})
	must(err)
	if len(tuiGroups.Items) != 1 || tuiGroups.Items[0].Members != 0 || len(tuiGroups.Items[0].Nodes) != 2 {
		t.Fatal("TUI group missing", tuiGroups)
	}
	// The catalog remains the authority if the writer changes after the
	// node page used by the console was read.
	staleGroup := controller.ConnectionChange{ID: "tui-stale-writer-fixture", CatalogEdit: controller.CatalogEdit{WriterGeneration: protocol.Digest([]byte("stale-writer"))}, ConnectionDocument: controller.ConnectionDocument{Name: "stale", Pair: &controller.CreationPair{NodeA: nodes[0], NodeB: nodes[1]}, Members: []controller.InspectSelection{}}}
	c := &operatorConsole{ctx: ctx, out: &out, lang: "en", role: "controller", socket: socket}
	if err := c.connectionRequest("connection-save", nil, staleGroup, nil); err == nil {
		t.Fatal("stale writer accepted")
	}
	if _, err := s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: staleGroup.ID}); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("stale writer persisted association", err)
	}
	for _, node := range nodes {
		jobs, err := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
		must(err)
		if len(jobs.Items) != 0 {
			t.Fatal("metadata-only created Jobs", jobs)
		}
	}
	// New plain link is the same typed pair compiler used by Web. Cancel
	// after a real preview and then confirm a separate deliberate task.
	base := []string{nodes[0], nodes[1], "new", "gre", "192.0.2.41", "192.0.2.42", "10.211.1.1/30", "10.211.1.2/30", "", "native-default", "no", "none", "TUI Native", ""}
	err = console(strings.Join(append(append([]string{}, base...), "no", ""), "\n"), (*operatorConsole).guidedConnection)
	if !errors.Is(err, errConsoleBack) {
		t.Fatal("cancel failed", err, out.String())
	}
	for _, node := range nodes {
		jobs, err := s.ListJobs(ctx, controller.BrowseQuery{Node: node})
		must(err)
		if len(jobs.Items) != 0 {
			t.Fatal("canceled preview created effects", jobs)
		}
	}
	must(console(strings.Join(append(append([]string{}, base...), "yes", ""), "\n"), (*operatorConsole).guidedConnection))
	list, err := s.ListConnections(ctx, controller.BrowseQuery{Node: nodes[0], Limit: 25})
	must(err)
	var id string
	for _, r := range list.Items {
		if r.Kind == "workflow" {
			if id != "" {
				t.Fatal("unexpected duplicate workflow")
			}
			id = r.ID
		}
	}
	if id == "" {
		t.Fatal("no TUI workflow", out.String())
	}
	view, err := s.ReadCreationPlan(ctx, id)
	must(err)
	if view.Plan.Origin != "local-owner" || view.Plan.Name != "TUI Native" || len(view.Plan.Stages) != 1 || len(view.Plan.Stages[0].Commands) != 2 {
		t.Fatal("incorrect TUI plan", view)
	}
	for i, command := range view.Plan.Stages[0].Commands {
		inv, err := s.Inventory(ctx, command.Node)
		must(err)
		poll, err := s.Poll(ctx, command.Node, protocol.PollRequest{Version: protocol.Version, Node: command.Node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(poll.Commands) != 1 || poll.Commands[0].ID != command.ID {
			t.Fatal("unexpected TUI dispatch", poll.Commands)
		}
		state, observed := "verified", "present"
		if i == 1 {
			state, observed = "rejected", "absent"
		}
		receipt := protocol.NewReceipt(poll.Commands[0], state, "fixture native result")
		receipt.Observed = observed
		must(s.AcceptReceipt(ctx, command.Node, receipt))
	}
	failed, err := s.ReadCreationPlan(ctx, id)
	must(err)
	if failed.Progress.State != "partial" {
		t.Fatal("expected partial", failed.Progress)
	}
	// Only the rejected endpoint is retried; successful sibling identity
	// and the original exact resources remain retained.
	must(console(strings.Join([]string{id, "/edit", "192.0.2.43", "", "", "", "", "yes", ""}, "\n"), (*operatorConsole).guidedConnectionCorrection))
	if !strings.Contains(out.String(), panelText("en", "connection_review_retained_verified")) {
		t.Fatal("TUI correction review missing retained member label", out.String())
	}
	corrected, err := s.ReadCreationPlan(ctx, id)
	must(err)
	if corrected.Plan.Revision != 2 || len(corrected.Plan.Stages[0].Commands) != 2 {
		t.Fatal("missing correction", corrected)
	}
	old := view.Plan.Stages[0].Commands
	next := corrected.Plan.Stages[0].Commands
	if next[0].Fingerprint() != old[0].Fingerprint() || next[1].ID == old[1].ID || next[1].Resource.Key() != old[1].Resource.Key() || next[1].Resource.Link.UnderlayLocal != "192.0.2.43" {
		t.Fatal("correction replaced verified sibling, changed resource identity or lost field edit")
	}
	t.Log("TUI_CONNECTION_TYPED_FIELD_CORRECTION_PASS")
	must(console(strings.Join([]string{"workflow", id, "rename", "TUI Renamed", "yes", ""}, "\n"), (*operatorConsole).guidedConnectionDetail))
	detail, err := s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "workflow", ID: id})
	must(err)
	if detail.Name != "TUI Renamed" || detail.NameRevision != 1 {
		t.Fatal("missing TUI name revision", detail.Name)
	}
	t.Log("TUI_CONNECTION_RENAME_PASS")
	must(console(strings.Join([]string{"workflow", id, "retire", "yes", "detach", "yes", ""}, "\n"), (*operatorConsole).guidedConnectionDetail))
	closed, err := s.ReadCreationPlan(ctx, id)
	must(err)
	if closed.Progress.State != "retired" || closed.History.Retirement == nil || closed.History.Retirement.Mode != controller.ConnectionRetirementDetach {
		t.Fatal("console did not retain retirement", closed)
	}
	t.Log("TUI_CONNECTION_RETIREMENT_PASS")

	// The console must validate the reviewed future import reference,
	// not require a dispatchable command before native material exists.
	for _, mode := range []string{protocol.STLModeWireGuard, protocol.STLModeIPsecNATT, protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE} {
		args := []string{nodes[0], nodes[1], "new", mode, "192.0.2.41", "192.0.2.42", "10.213.1.1/30", "10.213.1.2/30", "b", ""}
		switch mode {
		case protocol.STLModeWireGuard:
			args = append(args, "51830", "51831", "0", "20", "", "")
		case protocol.STLModeWSS:
			args = append(args, "a", "1443", "fixture.invalid", "51900", "51840", "51841", "12", "24", "false")
		case protocol.STLModeQUIC:
			args = append(args, "a", "1444", "fixture.invalid", "51901", "51850", "51851", "12", "24", "plain", "false")
		case protocol.STLModeMASQUE:
			args[6], args[7] = "10.213.2.1/32", "10.213.2.2/32"
			args = append(args, "a", "1445", "fixture.invalid", "h3", "true", "system", "cert-"+strings.Repeat("a", 64), "120", "native-default")
		default:
			args = append(args, "native-default")
		}
		args = append(args, "none", "TUI "+mode, "")
		previous, err := s.ListConnections(ctx, controller.BrowseQuery{Node: nodes[0], Limit: 25})
		must(err)
		err = console(strings.Join(append(append([]string{}, args...), "no", ""), "\n"), (*operatorConsole).guidedConnection)
		if !errors.Is(err, errConsoleBack) {
			t.Fatal("protected review cancellation", err)
		}
		unchanged, err := s.ListConnections(ctx, controller.BrowseQuery{Node: nodes[0], Limit: 25})
		must(err)
		if len(previous.Items) != len(unchanged.Items) {
			t.Fatal("canceled protected preview persisted workflow")
		}
		must(console(strings.Join(append(append([]string{}, args...), "yes", ""), "\n"), (*operatorConsole).guidedConnection))
		current, err := s.ListConnections(ctx, controller.BrowseQuery{Node: nodes[0], Limit: 25})
		must(err)
		known := map[string]bool{}
		for _, x := range previous.Items {
			known[x.ID] = true
		}
		var workflow string
		for _, x := range current.Items {
			if !known[x.ID] {
				if workflow != "" {
					t.Fatal("duplicate protected workflow")
				}
				workflow = x.ID
			}
		}
		if workflow == "" {
			t.Fatal("protected workflow missing")
		}
		v, err := s.ReadCreationPlan(ctx, workflow)
		must(err)
		if v.Plan.Origin != "local-owner" || len(v.Plan.Stages) != 2 || v.History.Revision != 1 {
			t.Fatal("protected console workflow")
		}
		create, receive := v.Plan.Stages[0].Commands[0], v.Plan.Stages[1].Commands[0]
		if create.Node != nodes[1] || receive.Node != nodes[0] || receive.ValidateReviewedPairing() != nil || receive.Validate() == nil || receive.QuickPairing.SourceOperation != create.ID {
			t.Fatal("console lost selected direction or exact reference")
		}
		if connectionCarrierMode(mode) {
			c := create.QuickPairing.Selection.Carrier
			if c == nil || create.Resource.Link.Backend != mode {
				t.Fatal("carrier console input lost")
			}
			switch mode {
			case protocol.STLModeWSS:
				if c.WSS.Role != "dial" || c.WSS.ForwardUDPPort != 51900 || c.WireGuard.ListenPort != 51841 {
					t.Fatal("WSS console selected different listener/ports")
				}
			case protocol.STLModeQUIC:
				if c.QUIC.Role != "dial" || c.QUIC.ForwardUDPPort != 51901 || c.WireGuard.ListenPort != 51851 {
					t.Fatal("QUIC console selected different listener/ports")
				}
			case protocol.STLModeMASQUE:
				if c.MASQUE.Role != "dial" || c.MASQUE.Transport != "h3" || c.MASQUE.UDPPort != 1445 || c.ListenerCertificateGeneration != "cert-"+strings.Repeat("a", 64) {
					t.Fatal("MASQUE console selected different transport/certificate")
				}
			}
		}
		job, err := s.Job(ctx, create.ID)
		must(err)
		if job.State != "queued" || job.Command.Fingerprint() != create.Fingerprint() {
			t.Fatal("incorrect creator admission")
		}
		if _, err = s.Job(ctx, receive.ID); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("premature import admission", err)
		}
	}
	// The Web form uses the identical compiler and retained review. No
	// carrier-specific confirmation or alternate admission is introduced.
	for _, mode := range []string{protocol.STLModeWSS, protocol.STLModeQUIC, protocol.STLModeMASQUE} {
		v := connectionFixtureForm()
		v.Set("node_a", nodes[0])
		v.Set("node_b", nodes[1])
		v.Set("workflow_id", "web-carrier-"+mode)
		v.Set("mode", mode)
		v.Set("transfer", "none")
		v.Set("creator_side", "b")
		v.Set("carrier_listener_side", "a")
		v.Set("carrier_port", "2443")
		v.Set("carrier_tls_server_name", "fixture.invalid")
		v.Set("carrier_forward_udp_port", "52900")
		v.Set("udp_port_a", "52820")
		v.Set("udp_port_b", "52821")
		if mode == protocol.STLModeMASQUE {
			v.Set("prefix_a", "10.214.0.1/32")
			v.Set("prefix_b", "10.214.0.2/32")
			v.Set("carrier_transport", "h3")
			v.Set("carrier_public_tls", "true")
			v.Set("carrier_server_trust", "system")
			v.Set("carrier_certificate_generation", "cert-"+strings.Repeat("b", 64))
		}
		page, _ := p.post("/connectivity/connections/preview", v, 200)
		var review controller.CreationOwnerReview
		must(json.Unmarshal([]byte(opsValue(t, page, "prepared")), &review))
		if len(review.Plan.Stages) != 2 {
			t.Fatal("carrier Web stage count")
		}
		create, receive := review.Plan.Stages[0].Commands[0], review.Plan.Stages[1].Commands[0]
		d, e := connectionFormDraft(v)
		must(e)
		if len(d.QuickPairings) != 1 || !create.QuickPairing.Selection.Equal(d.QuickPairings[0]) || receive.QuickPairing.SourceOperation != create.ID {
			t.Fatal("Web signed review changed carrier input")
		}
		if _, e = s.Job(ctx, create.ID); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("preview admitted creator", e)
		}
		form := url.Values{"prepared": {opsValue(t, page, "prepared")}, "signature": {opsValue(t, page, "signature")}, "confirm": {"yes"}}
		p.post("/connectivity/connections/confirm", form, 303)
		p.post("/connectivity/connections/confirm", form, 303)
		job, e := s.Job(ctx, create.ID)
		must(e)
		if job.Command.Fingerprint() != create.Fingerprint() || job.State != "queued" {
			t.Fatal("Web review/admission mismatch")
		}
		if _, e = s.Job(ctx, receive.ID); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("premature carrier import", e)
		}
	}
	t.Log("CARRIER_CONNECTION_WEB_TUI_REVIEW_PASS")
	t.Log("QUICK_PAIRING_CONSOLE_REVIEW_PASS")
	t.Log("CONNECTION_OPERATOR_PARITY_PG_PASS metadata-only direct Web/TUI, exact node filtering and revision, cancel without effects, real Unix reviewed creation, synthetic partial receipt, selective correction preserving verified sibling")
}

func TestConnectionNativeOptions(t *testing.T) {
	for _, mode := range protocol.STLPlainModes() {
		v := connectionFixtureForm()
		v.Set("mode", mode)
		v.Set("transfer", "none")
		if stlModeUDPPorts(mode) {
			v.Set("udp_port_a", "18301")
			v.Set("udp_port_b", "18302")
		}
		v.Set("mtu_mode", "auto")
		v.Set("mtu_mode_b", "manual")
		v.Set("mtu_bytes_b", "1300")
		v.Set("tx_queue_mode_a", "managed")
		v.Set("tx_queue_packets_a", "0")
		if stlModeGRE(mode) {
			v.Set("gre_ttl_a", "64")
			v.Set("gre_checksum_a", "yes")
		}
		d, e := connectionFormDraft(v)
		if e != nil {
			t.Fatal(mode, e)
		}
		a, b := d.Connectivity[0].Resource.Link, d.Connectivity[1].Resource.Link
		if a.Native.MTU.Mode != "auto" || b.Native.MTU.Bytes != 1300 || !a.Native.TXQueue.Managed || a.Native.TXQueue.Packets != 0 || b.Native.TXQueue != nil {
			t.Fatal("lost per-end tuning", mode, a, b)
		}
		if stlModeGRE(mode) && (a.Native.GRE.TTL != 64 || !a.Native.GRE.Checksum || b.Native.GRE != nil) {
			t.Fatal("lost per-end GRE", mode)
		}
	}
	for _, mode := range protocol.NativeBackhaulTransports() {
		v := connectionFixtureForm()
		v.Set("connectivity", "direct")
		v.Set("server_host", "192.0.2.11")
		v.Set("transfer", "backhaul:"+mode)
		v.Set("certificate", "fixture-cert")
		v.Set("private_key", "fixture-key")
		for _, role := range []string{"server", "client"} {
			for _, field := range connectionBackhaulFields(v.Get("transfer"), role) {
				switch field.Type {
				case "boolean":
					v.Set(field.Key, "false")
				case "integer", "uint16":
					v.Set(field.Key, "0")
				case "string":
					v.Set(field.Key, "fixture")
				}
			}
		}
		d, e := connectionFormDraft(v)
		if e != nil {
			t.Fatal(mode, e)
		}
		for _, end := range d.Transfer {
			b := end.Resource.Backhaul
			if b.Native == nil {
				t.Fatal("lost native options", mode, b.Role)
			}
			for _, o := range b.Native.Options.Entries(*b) {
				if o.Present != o.Applicable {
					t.Fatal("lost native omission or explicit option", mode, b.Role, o)
				}
			}
		}
		v.Set("bh_server_not_a_native_field", "true")
		if _, e = connectionFormDraft(v); e == nil {
			t.Fatal("silently ignored unknown option")
		}
	}
	v := connectionFixtureForm()
	v.Set("transfer", "frp")
	v.Set("proxy_bind", "192.0.2.11")
	v.Set("client_id", "client-fixture")
	v.Set("client_user", "user-fixture")
	v.Set("registration_bind", "127.0.0.1:7500")
	v.Set("registration_credential", "registration")
	v.Set("client_certificate", "client-cert")
	v.Set("client_private_key", "client-key")
	v.Set("server_trusted_ca", "server-ca")
	v.Set("frp_port_start", "20000")
	v.Set("frp_port_end", "20010")
	v.Set("proxy_name", "app")
	v.Set("proxy_protocol", "udp")
	v.Set("proxy_backend", "127.0.0.1:9999")
	v.Set("proxy_port", "0")
	v.Set("login_fail_exit", "no")
	d, e := connectionFormDraft(v)
	if e != nil {
		t.Fatal(e)
	}
	server, client := d.Transfer[0].Resource.FRP.Server, d.Transfer[1].Resource.FRP.Client
	if server.Registration == nil || server.TLS.TrustedCA != "server-ca" || len(server.AllowPorts) != 1 || server.AllowPorts[0].End != 20010 || client.ClientID != "client-fixture" || client.User != "user-fixture" || client.TLS.Certificate != "client-cert" || client.LoginFailExit == nil || *client.LoginFailExit || client.Proxies[0].RemotePort != 0 {
		t.Fatal("FRP pair mapping lost native settings", server, client)
	}
}

func TestConnectionSelectionPrecedence(t *testing.T) {
	// Match readCurrentResourceRecord: a current central record has
	// precedence even when absent. Never silently reuse an old returned
	// resource that has a different effective authority incarnation.
	page := controller.BrowsePage[controller.ResourceInventory]{Epoch: "fixture", WriterGeneration: "fixture", Items: []controller.ResourceInventory{
		{Node: "a", Resource: "stl:one", Fence: 2, CentralDesired: &controller.ResourceSnapshot{Fence: 2, Present: false, OperationID: "gone"}, ReturnedState: &controller.ResourceSnapshot{Fence: 2, Present: true, OperationID: "stale"}},
		{Node: "a", Resource: "stl:two", Fence: 2, CentralDesired: &controller.ResourceSnapshot{Fence: 1, Present: true, OperationID: "old"}, ReturnedState: &controller.ResourceSnapshot{Fence: 2, Present: true, OperationID: "returned"}},
	}}
	got := controller.ConnectionSelectableMembers(page)
	if len(got) != 1 || got[0].Resource != "stl:two" || got[0].Source != "returned" {
		t.Fatal(got)
	}
}
