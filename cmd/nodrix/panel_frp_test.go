package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func frpFixtureForms() (url.Values, url.Values) {
	server := url.Values{"engine": {"frp"}, "node": {"fixture-frp-server"}, "instance": {"registry"}, "action": {"ensure"}, "role": {"server"}, "credential": {"local-token"},
		"frp_control": {"192.0.2.10:7000"}, "frp_proxy_bind": {"192.0.2.10"}, "frp_force_tls": {"yes"}, "frp_certificate": {"edge-cert"}, "frp_key": {"edge-key"},
		"frp_registration_bind": {"127.0.0.1:7500"}, "frp_registration_credential": {"local-admin"},
		"frp_port_start": {"58000", "59000"}, "frp_port_end": {"58999", "59009"}}
	client := url.Values{"engine": {"frp"}, "node": {"fixture-frp-client"}, "instance": {"connector"}, "action": {"ensure"}, "role": {"client"}, "credential": {"local-token"},
		"frp_server": {"192.0.2.10:7000"}, "frp_source": {"192.0.2.11"}, "frp_enable_tls": {"yes"}, "frp_server_name": {"edge.example"},
		"frp_trusted_ca": {"edge-ca"}, "frp_client_id": {"stable"}, "frp_user": {"fixture"}, "frp_login_fail_exit": {"no"},
		"frp_proxy_name": {"web", "dns"}, "frp_proxy_protocol": {"tcp", "udp"}, "frp_proxy_backend": {"127.0.0.1:8080", "127.0.0.1:5353"}, "frp_proxy_port": {"0", "59001"}}
	return server, client
}

func parseFixtureOperation(t *testing.T, values url.Values) (protocol.Command, *panelOperations, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/operations/preview", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	o := &panelOperations{Form: map[string]string{}}
	c, err := parseOperationForm(o, r)
	return c, o, err
}

func TestFRPOperationForm(t *testing.T) {
	server, client := frpFixtureForms()
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []url.Values{server, client} {
		c, o, err := parseFixtureOperation(t, form)
		if err != nil || c.Resource.Validate() != nil {
			t.Fatal("valid form", err, c.Resource.Validate())
		}
		c.Version = c.WireVersion()
		if c.Version != protocol.CommandFRPRegistrationVersion {
			t.Fatal("lost optional codec")
		}
		fresh := &panelOperations{Form: map[string]string{}}
		fillOperationForm(fresh, c)
		encoded := url.Values{"engine": {fresh.Engine}, "draft_id": {c.ID}}
		for k, v := range fresh.Form {
			encoded.Set(k, v)
		}
		for _, rows := range [][]map[string]string{fresh.FRPProxyRows, fresh.FRPPortRows} {
			for _, row := range rows {
				for k, v := range row {
					encoded.Add(k, v)
				}
			}
		}
		back, _, err := parseFixtureOperation(t, encoded)
		if err != nil || !reflect.DeepEqual(c.Resource, back.Resource) {
			t.Fatalf("roundtrip changed resource: %v", err)
		}
		for _, lang := range []string{"en", "fa"} {
			var b bytes.Buffer
			v := panelPage{Lang: lang, Dir: "ltr", Page: "operation_new", CSRF: "fixture", Ops: o}
			if lang == "fa" {
				v.Dir = "rtl"
			}
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatal(err)
			}
			requirePanelText(t, b.Bytes(), "frp_registration_bind")
			requirePanelText(t, b.Bytes(), panelText(lang, "frp_add_proxy"))
		}
	}
	client.Set("frp_proxy_port", "65536")
	if _, o, err := parseFixtureOperation(t, client); err == nil || len(o.FRPProxyRows) != 2 || o.FRPProxyRows[0]["frp_proxy_port"] != "65536" {
		t.Fatal("incomplete or invalid row lost")
	}
	_, client = frpFixtureForms()
	client.Del("frp_client_id")
	client.Del("frp_user")
	client.Del("frp_proxy_name")
	client.Del("frp_proxy_protocol")
	client.Del("frp_proxy_backend")
	client.Del("frp_proxy_port")
	c, _, err := parseFixtureOperation(t, client)
	if err != nil || c.Resource.Validate() != nil || c.WireVersion() != protocol.Version || len(c.Resource.FRP.Client.Proxies) != 0 {
		t.Fatal("optional identity or proxies made mandatory", err)
	}
	server, _ = frpFixtureForms()
	server.Del("frp_registration_bind")
	server.Del("frp_registration_credential")
	server.Del("frp_port_start")
	server.Del("frp_port_end")
	c, _, err = parseFixtureOperation(t, server)
	if err != nil || c.Resource.Validate() != nil || c.Resource.FRP.Server.Registration != nil || c.WireVersion() != protocol.Version {
		t.Fatal("registration or port ranges made mandatory", err)
	}
}

func TestFRPLoginFailureChoices(t *testing.T) {
	for _, choice := range []string{"", "yes", "no"} {
		_, form := frpFixtureForms()
		form.Set("frp_login_fail_exit", choice)
		c, _, err := parseFixtureOperation(t, form)
		if err != nil {
			t.Fatal(err)
		}
		got := c.Resource.FRP.Client.LoginFailExit
		if (got == nil) != (choice == "") || got != nil && *got != (choice == "yes") {
			t.Fatal("login failure choice changed", choice, got)
		}
		o := &panelOperations{Form: map[string]string{}}
		fillOperationForm(o, c)
		if o.Form["frp_login_fail_exit"] != choice {
			t.Fatal("login failure choice lost in edit", choice, o.Form["frp_login_fail_exit"])
		}
	}
	if panelText("en", "frp_login_default") != "Engine default" {
		t.Fatal("native default label still promises manager retry")
	}
}

func TestGREFouOperationForm(t *testing.T) {
	form := url.Values{"engine": {"stl"}, "node": {"fixture-node"}, "action": {"ensure"}, "backend": {"gre-fou"}, "underlay_local": {"192.0.2.1"}, "underlay_peer": {"192.0.2.2"}, "local": {"198.18.1.1/30"}, "peer": {"198.18.1.2/30"}, "udp_port": {"55347"}}
	c, _, err := parseFixtureOperation(t, form)
	if err != nil || c.Resource.Validate() != nil || c.Resource.Link.UDPPort != 55347 {
		t.Fatal("GRE/FOU form lost port", err)
	}
	o := &panelOperations{Form: map[string]string{}}
	fillOperationForm(o, c)
	if o.Form["udp_port"] != "55347" {
		t.Fatal("GRE/FOU edit lost port")
	}
	form.Del("udp_port")
	c, _, err = parseFixtureOperation(t, form)
	if err != nil || c.Resource.Validate() == nil {
		t.Fatal("missing port accepted")
	}
	form.Set("backend", "gre")
	form.Set("udp_port", "55347")
	c, _, err = parseFixtureOperation(t, form)
	if err != nil || c.Resource.Validate() == nil {
		t.Fatal("port on plain GRE accepted")
	}
	form.Del("udp_port")
	c, _, err = parseFixtureOperation(t, form)
	if err != nil || c.Resource.Validate() != nil {
		t.Fatal("ordinary GRE regressed")
	}
}

// The native workspace owns the isolated database and owner socket. Only
// synthetic enrollment, receipts and observations are generated here.
func testFRPOperatorWorkspace(t *testing.T, ctx context.Context, store *controller.Store, p *panelTestClient, epoch, generation, socket, bin string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	serverForm, clientForm := frpFixtureForms()
	for _, node := range []string{serverForm.Get("node"), clientForm.Get("node")} {
		cert, secret := protocol.Digest([]byte(node)), "synthetic-only-"+node
		must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		_, err := store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: generation, Secret: secret})
		must(err)
	}
	poll := func(node string) protocol.PollResult {
		t.Helper()
		v, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: generation, ConfiguredAdapters: []string{"frp", "stl"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		return v
	}
	prepare := func(form url.Values) protocol.Command {
		t.Helper()
		draft := p.get("/operations/new?engine="+form.Get("engine")+"&node="+form.Get("node")+"&lang=en", 200)
		form.Set("draft_id", opsValue(t, draft, "draft_id"))
		body, _ := p.post("/operations/preview", form, 200)
		raw := opsValue(t, body, "prepared")
		translated := switchFixtureView(t, p, body, "fa", 200)
		if opsValue(t, translated, "prepared") != raw {
			t.Fatal("localized FRP preview lost identity")
		}
		body = switchFixtureView(t, p, translated, "en", 200)
		var c protocol.Command
		must(json.Unmarshal([]byte(raw), &c))
		submit := url.Values{"prepared": {raw}, "signature": {opsValue(t, body, "signature")}, "confirm": {"yes"}}
		_, loc := p.post("/operations/submit", submit, 303)
		if loc != "/operations/"+c.ID {
			t.Fatal("incorrect job identity")
		}
		p.post("/operations/submit", submit, 303)
		sent := poll(c.Node)
		if len(sent.Commands) != 1 || sent.Commands[0].Fingerprint() != c.Fingerprint() {
			t.Fatal("exact operation dispatch lost")
		}
		receipt := protocol.NewReceipt(c, "verified", "synthetic FRP workspace effect")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, c.Node, receipt))
		return c
	}
	invalid := url.Values{}
	for k, v := range clientForm {
		invalid[k] = append([]string{}, v...)
	}
	invalid["frp_proxy_port"] = []string{"65536", "59001"}
	failed, _ := p.post("/operations/preview", invalid, 422)
	failed = switchFixtureView(t, p, failed, "fa", 422)
	requirePanelText(t, failed, "65536")
	requirePanelText(t, failed, "59001")
	server, client := prepare(serverForm), prepare(clientForm)
	if server.Version != protocol.CommandFRPRegistrationVersion || client.Version != protocol.CommandFRPRegistrationVersion || len(client.Resource.FRP.Client.Proxies) != 2 {
		t.Fatal("FRP form lost typed intent")
	}
	edit := p.get("/operations/new?job="+client.ID+"&lang=en", 200)
	requirePanelText(t, edit, "127.0.0.1:5353")
	requirePanelText(t, edit, "59001")
	fou := prepare(url.Values{"engine": {"stl"}, "node": {server.Node}, "action": {"ensure"}, "backend": {"gre-fou"}, "underlay_local": {"192.0.2.10"}, "underlay_peer": {"192.0.2.11"}, "local": {"198.18.2.1/30"}, "peer": {"198.18.2.2/30"}, "udp_port": {"55347"}})
	if fou.Resource.Link.UDPPort != 55347 {
		t.Fatal("FOU typed intent lost")
	}
	requirePanelText(t, p.get("/operations/new?job="+fou.ID+"&lang=en", 200), `name="udp_port" value="55347"`)
	sel := func(c protocol.Command) controller.InspectSelection {
		return controller.InspectSelection{Node: c.Node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration}
	}
	serverSel, clientSel := sel(server), sel(client)
	doc := url.Values{"node": {server.Node}, "resource": {server.Resource.Key()}, "source": {"central"}, "operation": {server.ID}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {generation}, "lang": {"en"}}
	requirePanelText(t, p.get("/connectivity?engine=frp&node="+server.Node+"&lang=en", 200), "Diagnosis")
	requirePanelText(t, p.get("/connectivity/diagnosis?"+doc.Encode(), 200), "FRP registration")
	choice := p.get(frpSelectionURL(serverSel)+"&lang=en", 200)
	requirePanelText(t, choice, client.Node)
	requirePanelText(t, p.get(frpSelectionURL(clientSel)+"&lang=en", 200), server.Node)
	q := url.Values{"anchor": {encodeFRPSelection(serverSel)}, "other": {encodeFRPSelection(clientSel)}, "lang": {"en"}}
	route := func() string { return frpRegistrationPath + "?" + q.Encode() }
	proxy := p.get(route(), 200)
	requirePanelText(t, proxy, `value="web"`)
	requirePanelText(t, proxy, `value="dns"`)
	q.Set("proxy", "web")
	requirePanelText(t, p.get(route(), 200), "Observation unavailable")
	spec, err := json.Marshal(server.Resource)
	must(err)
	at := time.Now()
	port, pid := uint16(58191), 123
	sample := evidence.ManagedFRPEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: server.Node, Epoch: epoch, Resource: server.Resource.Key(), StartedAt: at, ObservedAt: at, SourceAnchor: poll(server.Node).SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-frp-series", Sequence: 1}}, Fence: opsPtr(int64(0)), SpecSHA256: protocol.Digest(spec), PeerState: "unmeasured", ServiceState: "unmeasured", Reading: &engine.FRPRuntimeReading{Role: "server", ConfigurationState: "verified", ProcessState: "verified", MainPID: &pid, Registration: &engine.FRPRegistrationReading{Source: engine.FRPRegistrationSource, State: "observed", Listener: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, Clients: []engine.FRPRegisteredClient{{Key: "fixture.stable", User: "fixture", ClientID: "stable", RunID: "fixture-run", Online: true}}, Proxies: []engine.FRPRegisteredProxy{{Name: "fixture.web", User: "fixture", ClientID: "stable", Protocol: "tcp", Phase: "online", RemotePort: &port}}}}}
	publish := func(seq int64) controller.SourceObservationQuery {
		t.Helper()
		raw, err := json.Marshal(sample)
		must(err)
		pos := protocol.TelemetryPosition{Version: protocol.Version, Node: server.Node, Epoch: epoch, Stream: "fixture-frp-stream", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}
		_, err = store.AcceptTelemetry(ctx, server.Node, protocol.TelemetryPublication{TelemetryPosition: pos, Observation: raw, ResourceFeature: protocol.ResourceFeatureFRPRegistration})
		must(err)
		return controller.SourceObservationQuery{Node: server.Node, Epoch: epoch, Resource: server.Resource.Key(), Stream: pos.Stream, Sequence: seq, PayloadSHA256: pos.PayloadSHA256}
	}
	exact := publish(1)
	for _, lang := range []string{"en", "fa"} {
		q.Set("lang", lang)
		b := p.get(route(), 200)
		requirePanelText(t, b, panelText(lang, "frp_state_matched"))
		requirePanelText(t, b, "58191")
		requirePanelText(t, b, exact.PayloadSHA256)
		requirePanelText(t, b, panelText(lang, "frp_unmeasured"))
	}
	sample.RuntimeOrder.Sequence++
	sample.Reading.Registration.Clients[0].Online = false
	sample.Reading.Registration.Clients[0].RunID = ""
	sample.Reading.Registration.Proxies[0].Phase = "offline"
	sample.Reading.Registration.Proxies[0].RemotePort = nil
	publish(2)
	q.Set("lang", "en")
	requirePanelText(t, p.get(route(), 200), "Historical / offline registration")
	q.Set("stream", exact.Stream)
	q.Set("sequence", fmt.Sprint(exact.Sequence))
	q.Set("sha256", exact.PayloadSHA256)
	q.Set("receipt_age", "1ns")
	b := p.get(route(), 200)
	requirePanelText(t, b, "Exact historical observation")
	requirePanelText(t, b, "Matched registration")
	requirePanelText(t, b, "Stale")
	q.Set("sha256", protocol.Digest([]byte("wrong")))
	p.get(route(), 422)
	query := controller.FRPRegistrationQuery{Server: serverSel, Client: clientSel, Proxy: "web", Observation: &exact}
	raw, err := json.Marshal(query)
	must(err)
	var cli bytes.Buffer
	must(runOpsCommand(ctx, []string{"-socket", socket, "frp-registration"}, bytes.NewReader(raw), &cli, &cli))
	checkCLI := func(raw []byte) {
		t.Helper()
		var out struct {
			State       string
			Assessment  *evidence.FRPProxyRegistrationAssessment
			Observation struct {
				Reference controller.CounterObservationRef
			}
		}
		must(json.Unmarshal(raw, &out))
		if out.State != "matched" || out.Assessment == nil || out.Assessment.RemotePort == nil || *out.Assessment.RemotePort != port || out.Observation.Reference.PayloadSHA256 != exact.PayloadSHA256 {
			t.Fatal("CLI correlation diverged")
		}
	}
	checkCLI(cli.Bytes())
	if bin != "" {
		cmd := exec.CommandContext(ctx, bin, "ops", "-socket", socket, "frp-registration")
		cmd.Stdin = bytes.NewReader(raw)
		b, err := cmd.Output()
		must(err)
		checkCLI(b)
	}
	anon, err := http.Get(p.server.URL + frpSelectionURL(serverSel))
	must(err)
	anon.Body.Close()
	if anon.Request.URL.Path != "/login" {
		t.Fatal("unauthenticated FRP read")
	}
	if bin != "" {
		var failure *opsFailure
		cli.Reset()
		err = runOpsCommand(ctx, []string{"-socket", filepath.Join(filepath.Dir(socket), "denied.sock"), "frp-registration"}, bytes.NewReader(raw), &cli, &cli)
		if !errors.As(err, &failure) || failure.status != 403 || failure.outcome != "request_rejected" {
			t.Fatal("FRP owner authorization regression", err)
		}
		cli.Reset()
		err = runOpsCommand(ctx, []string{"-socket", filepath.Join(filepath.Dir(socket), "missing.sock"), "frp-registration"}, bytes.NewReader(raw), &cli, &cli)
		if !errors.As(err, &failure) || failure.outcome != "read_failed" {
			t.Fatal("FRP read reported as uncertain mutation", err)
		}
	}
	for _, c := range []protocol.Command{server, client, fou} {
		j, err := store.Job(ctx, c.ID)
		must(err)
		if j.State != "verified" || j.Receipt == nil || !j.Receipt.Match(c) {
			t.Fatal("read changed receipt")
		}
	}
	t.Log("FRP_OPERATOR_WORKSPACE_PASS exact typed preview/submit/edit, multi-node selection, dynamic and historical correlation, bilingual views, Unix CLI")
}
