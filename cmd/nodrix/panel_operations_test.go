package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/localapi"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func opsValue(t *testing.T, b []byte, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]*)"`).FindSubmatch(b)
	if len(m) != 2 {
		t.Fatalf("missing %s", name)
	}
	return html.UnescapeString(string(m[1]))
}
func switchFixtureView(t *testing.T, p *panelTestClient, body []byte, lang string, status int) []byte {
	t.Helper()
	data := url.Values{"view_state": {opsValue(t, body, "view_state")}, "view_signature": {opsValue(t, body, "view_signature")}}
	next, _ := p.post("/view-language?lang="+lang, data, status)
	return next
}
func opsPtr[T any](v T) *T { return &v }
func opsReading[T any](v T) evidence.ResourceReading[T] {
	return evidence.ResourceReading[T]{State: "observed", Value: &v}
}

func operationalTemplateFixture(lang, page string) panelPage {
	now := time.Now().UTC()
	n := protocol.NodeInventory{Node: "fixture-node", Enrolled: true, LastSeen: &now, ConfiguredAdapters: []string{"stl", "address"}}
	c := protocol.Command{ID: "fixture-op", Node: n.Node, Action: "ensure", Resource: protocol.Resource{Engine: "address", Instance: "one", Address: &protocol.LogicalAddress{IP: "198.18.0.1"}}}
	v := panelPage{Lang: lang, Dir: "ltr", Page: page, CSRF: "fixture-csrf", Ops: &panelOperations{ReadComplete: true, Form: map[string]string{"node": n.Node, "action": "ensure"}, Engine: "address", Node: &n}}
	if lang == "fa" {
		v.Dir = "rtl"
	}
	o := v.Ops
	o.Overview = &controller.OperationalOverview{AsOf: now, Nodes: []controller.OperationalCount{{State: "enrolled", Count: 1}}, Resources: []controller.OperationalCount{{State: "route", Count: 2}}, Jobs: []controller.OperationalCount{{State: "uncertain", Count: 3}}}
	o.Nodes = []protocol.NodeInventory{n}
	o.NodeMetadata = metadataDraft(n)
	o.Services = []controller.ServiceSummary{{ID: "svc", Name: "Fixture service", Revision: 1}}
	o.Service = &controller.ServiceView{Record: controller.ServiceRecord{ID: "svc", Revision: 1, ServiceDocument: controller.ServiceDocument{Name: "Fixture service", Endpoints: []controller.ServiceEndpoint{{ID: "entry", Address: "example.test", Protocol: "tcp", Port: 443}}, Bindings: []controller.ServiceBinding{{ServiceBindingSelection: controller.ServiceBindingSelection{Selection: controller.InspectSelection{Node: n.Node, Resource: "address:one", OperationID: c.ID}, Endpoints: []string{"entry"}}}}, Paths: []controller.ServicePathEvidence{{RunID: "run", PlanID: "plan", Revision: 1}}}}, CurrentRevision: 1, Bindings: []controller.ServiceBindingState{{Node: n.Node, Resource: "address:one", State: "retained_match"}}}
	o.ServiceDraft = retainedServiceDraft(*o.Service)

	o.Resources = []controller.ResourceInventory{{Node: n.Node, Resource: "address:one", CentralDesired: &controller.ResourceSnapshot{Present: true, OperationID: c.ID, At: &now}, ReturnedState: &controller.ResourceSnapshot{Present: false, Fence: 1, OperationID: "returned-op", At: &now}}}
	o.Jobs = []controller.OperationSummary{{ID: c.ID, Node: n.Node, Resource: "address:one", Action: "ensure", State: "uncertain", CreatedAt: now}}
	o.Job = &controller.Job{Command: c, State: "rejected", Receipt: &protocol.Receipt{State: "rejected", Detail: "synthetic failure"}}
	o.Prepared = &c
	o.Capacity = []controller.CapacityObservation{{ObservedAt: now, ReceivedAt: now, Filesystems: []string{"/fixture"}, Capacity: evidence.NodeCapacitySnapshot{MemoryUnavailable: evidence.CapacityUsage{State: "observed", UsedFraction: opsPtr(.3), UsedBytes: opsPtr(uint64(30)), TotalBytes: opsPtr(uint64(100))}, SwapUsed: evidence.CapacityUsage{State: "unknown", Reason: "unavailable"}, Filesystems: []evidence.NodeFilesystemUsage{{Used: evidence.CapacityUsage{State: "unknown", Reason: "unavailable"}}}}}}
	o.Streams = []controller.TelemetryStreamState{{Stream: "fixture-stream", AcceptedSequence: 2, LastSequence: 3, ReportedAt: now}}
	return v
}

func TestOperationalTemplateStates(t *testing.T) {
	tpl, err := newPanelTemplate()
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, page := range []string{"overview", "nodes", "node", "capabilities", "register", "connectivity", "monitoring", "reachability", "probe_detail", "diagnosis", "operations", "job", "operation_new", "path_runs", "path_new", "path_detail", "services", "service_edit"} {
			v := operationalTemplateFixture(lang, page)
			var b bytes.Buffer
			if err = tpl.ExecuteTemplate(&b, "panel.html", v); err != nil {
				t.Fatalf("%s %s: %v", lang, page, err)
			}
			if page == "monitoring" {
				requirePanelText(t, b.Bytes(), "/fixture")
				requirePanelText(t, b.Bytes(), "30.0%")
			}
			if page == "connectivity" {
				requirePanelText(t, b.Bytes(), "returned-op")
			}
			if page == "job" {
				requirePanelText(t, b.Bytes(), "synthetic failure")
			}
		}
	}
}

func TestNativeOperationalWorkspace(t *testing.T) {
	root := os.Getenv("NODRIX_OPS_FIXTURE")
	if root == "" {
		t.Skip("requires validation/stage-b/operational-workspace.sh")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "nodrix-ops-") {
		t.Fatal("select private operational fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	q := url.Values{"host": {filepath.Join(root, "sock")}, "sslmode": {"disable"}}
	dsn := "postgresql://fixture_app@/nodrix_ops?" + q.Encode()
	dir := filepath.Join(root, "config")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	epoch := "ops-fixture"
	path := installRecoveryRuntimeMaterial(t, dir, recoveryRuntimeMaterial(t, dir, epoch, dsn))
	r, err := openControllerRuntime(ctx, path)
	if err != nil {
		t.Fatal(diagnostic.Describe(err))
	}
	defer r.store.Close()
	store := r.store
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(diagnostic.Describe(e))
		}
	}
	const node = "fixture-node-a"
	secret := strings.Repeat("fixture-secret-", 4)
	for i, name := range []string{node, "fixture-node-b", "fixture-node-revoked", "fixture-node-pending"} {
		cert := protocol.Digest([]byte(name))
		must(store.Register(ctx, protocol.NodeRegistration{Node: name, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		n, e := store.Inventory(ctx, name)
		must(e)
		if i < 3 {
			_, e = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: name, Epoch: epoch, WriterGeneration: n.WriterGeneration, Secret: secret})
			must(e)
		}
		if i == 2 {
			must(store.Revoke(ctx, name))
		}
	}
	inv, e := store.Inventory(ctx, node)
	must(e)
	poll := func() protocol.PollResult {
		v, e := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"stl", "backhaul", "address", "route"}})
		must(e)
		return v
	}
	poll()
	n, e := store.ListNodes(ctx, controller.BrowseQuery{Limit: 2})
	must(e)
	if len(n.Items) != 2 || n.NextCursor == "" || n.Items[0].Node != node || len(n.Items[0].ConfiguredAdapters) != 4 {
		t.Fatal("node listing or pagination")
	}
	n2, e := store.ListNodes(ctx, controller.BrowseQuery{Limit: 2, Cursor: n.NextCursor})
	must(e)
	if len(n2.Items) != 2 || n2.NextCursor != "" {
		t.Fatal("node next page")
	}
	if _, e = store.ListNodes(ctx, controller.BrowseQuery{Search: "other", Cursor: n.NextCursor}); e == nil {
		t.Fatal("cross-query cursor accepted")
	}
	c := panelTestConfig(t, root)
	manager := newBackupManager(r, path)
	mctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); manager.run(mctx) }()
	defer func() { stop(); <-done }()
	<-manager.ready
	var interrupt, cancelRequest, cancelRead atomic.Bool
	p := openPanelTestClient(t, ctx, c, manager, "", func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/operations/submit" && interrupt.Swap(false) {
				// Real native commit through the actual owner handler,
				// then lose the HTTP response on the fixture connection.
				recorded := httptest.NewRecorder()
				next.ServeHTTP(recorded, r)
				if recorded.Code != 303 {
					t.Error("expected committed redirect")
				}
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
				return
			}
			if (r.URL.Path == "/operations/submit" && cancelRequest.Swap(false)) ||
				(r.URL.Path == "/nodes" && cancelRead.Swap(false)) {
				child, cancel := context.WithCancel(r.Context())
				cancel()
				r = r.WithContext(child)
			}
			next.ServeHTTP(w, r)
		})
	})
	p.login()
	testPanelAccessLifecycle(t, ctx, p, store)
	requirePanelText(t, p.get("/overview", 200), "Recent operations")
	requirePanelText(t, p.get("/nodes?lang=en", 200), node)
	p.get("/nodes/"+node+"?lang=fa", 200)
	p.get("/nodes?lang=en", 200)
	requirePanelText(t, p.get("/nodes?node="+url.QueryEscape(node), 200), node)
	if bytes.Contains(p.get("/nodes?node=unused", 200), []byte("/nodes/"+node+"\"")) {
		t.Fatal("node filter ignored")
	}
	// The node picker always carries a data-empty translation, even on
	// read failure. Check the rendered result, excluding just that attribute.
	hasEmptyResult := func(doc []byte) bool {
		doc = bytes.ReplaceAll(doc, []byte(`data-empty="No matching records."`), nil)
		return bytes.Contains(doc, []byte("No matching records.")) ||
			bytes.Contains(doc, []byte("No nodes in this selection. Add a node or change your filters."))
	}
	for _, path := range []string{"/nodes?q=%zz", "/nodes?q=&q=duplicate", "/nodes?engine=", "/nodes?limit=0", "/nodes?unsupported=unused", "/nodes?cursor=" + url.QueryEscape(n.NextCursor) + "&q=other", "/monitoring?node=" + node + "&resource=%zz"} {
		failed := p.get(path, 422)
		requirePanelText(t, failed, "Read unavailable")
		if hasEmptyResult(failed) {
			t.Fatalf("failed read rendered absence on %s", path)
		}
	}
	failed := p.get("/nodes?q=%zz&lang=en", 422)
	requirePanelText(t, failed, "q=%zz")
	localized := switchFixtureView(t, p, failed, "fa", 422)
	requirePanelText(t, localized, "q=%zz")
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	p.get("/nodes?lang=en", 200)
	empty := p.get("/nodes?q=does-not-exist", 200)
	requirePanelText(t, empty, ">No matching records.<")
	if bytes.Contains(empty, []byte("No nodes in this selection. Add a node or change your filters.")) {
		t.Fatal("filtered empty result rendered unfiltered empty prompt")
	}
	requirePanelText(t, empty, `href="/node-onboarding"`)
	cancelRead.Store(true)
	failed = p.get("/nodes?q=fixture", 422)
	requirePanelText(t, failed, "Read unavailable")
	if hasEmptyResult(failed) {
		t.Fatal("unavailable query rendered absence")
	}
	rejected, _ := p.post("/operations/preview", url.Values{"node": {node}, "engine": {"address"}, "action": {"ensure"}, "ip": {"invalid-address"}, "draft_id": {"invalid-draft"}}, 422)
	requirePanelText(t, rejected, "Correct the operation or node fields")
	rejected = switchFixtureView(t, p, rejected, "fa", 422)
	requirePanelText(t, rejected, `lang="fa" dir="rtl"`)
	requirePanelText(t, rejected, `name="ip" value="invalid-address"`)
	if opsValue(t, rejected, "draft_id") != "invalid-draft" {
		t.Fatal("draft ID changed")
	}
	p.get("/nodes?lang=en", 200)
	// Real preview and queue via the owner Web UI, duplicate submit uses same identity.
	draft := p.get("/operations/new?node="+node+"&engine=address", 200)
	draftID := opsValue(t, draft, "draft_id")
	form := url.Values{"node": {node}, "engine": {"address"}, "action": {"ensure"}, "instance": {"fixture-address"}, "ip": {"198.18.0.20"}, "draft_id": {draftID}}
	body, _ := p.post("/operations/preview", form, 200)
	same, _ := p.post("/operations/preview", form, 200)
	if opsValue(t, same, "prepared") != opsValue(t, body, "prepared") {
		t.Fatal("same draft changed prepared identity")
	}
	localized = switchFixtureView(t, p, body, "fa", 200)
	requirePanelText(t, localized, `lang="fa" dir="rtl"`)
	if opsValue(t, localized, "prepared") != opsValue(t, body, "prepared") {
		t.Fatal("locale changed prepared identity")
	}
	body = switchFixtureView(t, p, localized, "en", 200)
	raw, sig := opsValue(t, body, "prepared"), opsValue(t, body, "signature")
	var op protocol.Command
	must(json.Unmarshal([]byte(raw), &op))
	_, _ = p.post("/operations/submit", url.Values{"prepared": {raw + " "}, "signature": {sig}, "confirm": {"yes"}}, 422)
	params := url.Values{"prepared": {raw}, "signature": {sig}, "confirm": {"yes"}}
	cancelRequest.Store(true)
	uncertain, _ := p.post("/operations/submit", params, 422)
	requirePanelText(t, uncertain, "Submission outcome unknown")
	requirePanelText(t, uncertain, op.ID)
	if opsValue(t, uncertain, "prepared") != raw || opsValue(t, uncertain, "signature") != sig {
		t.Fatal("uncertain submission lost exact prepared request")
	}
	if bytes.Contains(uncertain, []byte(`action="/operations/preview"`)) {
		t.Fatal("uncertain submit offered incidental re-preparation")
	}
	localized = switchFixtureView(t, p, uncertain, "fa", 422)
	requirePanelText(t, localized, op.ID)
	if opsValue(t, localized, "prepared") != raw {
		t.Fatal("uncertain locale lost request")
	}
	// Simulate actual HTTP response interruption after the native job
	// has committed. Resubmit the identical prepared request.
	interrupt.Store(true)
	params.Set("csrf", p.csrf)
	req, e := http.NewRequest("POST", p.server.URL+"/operations/submit", strings.NewReader(params.Encode()))
	must(e)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, e := p.client.Do(req)
	if e == nil {
		resp.Body.Close()
		t.Fatal("expected lost HTTP response")
	}
	committed, e := store.Job(ctx, op.ID)
	must(e)
	if committed.Command.Fingerprint() != op.Fingerprint() {
		t.Fatal("committed request changed")
	}
	p.get("/operations/"+op.ID+"?lang=en", 200)
	filtered := p.get("/operations?engine=address", 200)
	requirePanelText(t, filtered, `href="/operations?engine=address&amp;state=follow_up"`)
	requirePanelText(t, p.get("/operations?engine=address&state=follow_up", 200), op.ID)
	requirePanelText(t, filtered, "/operations/"+op.ID+"?history=engine%3daddress")
	back := p.get("/operations/"+op.ID+"?history=engine%3daddress", 200)
	requirePanelText(t, back, "/operations?engine=address")
	requirePanelText(t, back, "/operations/"+op.ID+"?history=engine%3daddress")
	_, loc := p.post("/operations/submit", params, 303)
	if loc != "/operations/"+op.ID {
		t.Fatal("unexpected queue identity")
	}
	requirePanelText(t, p.get(loc+"?lang=en", 200), "Operation queued")
	if bytes.Contains(p.get(loc, 200), []byte("Operation queued; wait")) {
		t.Fatal("notice repeated")
	}
	p.post("/operations/submit", params, 303)
	jobs, e := store.ListJobs(ctx, controller.BrowseQuery{Node: node})
	must(e)
	if len(jobs.Items) != 1 || jobs.Items[0].State != "queued" {
		t.Fatal("duplicate or wrong queue state")
	}
	// Explicit synthetic Agent-side receipts through the real Store protocol:
	// these test UI/management evidence transitions, not native network effects.
	sent := poll()
	if len(sent.Commands) != 1 {
		t.Fatal("not dispatched")
	}
	rec := protocol.NewReceipt(sent.Commands[0], "verified", "synthetic fixture verified")
	rec.Observed = "present"
	must(store.AcceptReceipt(ctx, node, rec))
	if bytes.Contains(p.get("/operations?engine=address&state=follow_up", 200), []byte(op.ID)) {
		t.Fatal("verified job still requires follow-up")
	}
	a, e := store.ListResources(ctx, controller.BrowseQuery{Node: node, Engine: "address"})
	must(e)
	if len(a.Items) != 1 || a.Items[0].CentralDesired == nil || !a.Items[0].CentralDesired.Present || a.Items[0].ReturnedState != nil {
		t.Fatal("resource inventory semantics")
	}
	requirePanelText(t, p.get("/connectivity?node="+node+"&engine=address", 200), "address:fixture-address")
	testPanelCatalog(t, ctx, p, store, a)
	// Prepare a different explicit draft before the authority changes.
	fresh := p.get("/operations/new?node="+node+"&engine=address", 200)
	freshID := opsValue(t, fresh, "draft_id")
	if freshID == op.ID {
		t.Fatal("deliberate new draft reused ID")
	}
	form.Set("draft_id", freshID)
	stalePreview, _ := p.post("/operations/preview", form, 200)
	staleRaw, staleSig := opsValue(t, stalePreview, "prepared"), opsValue(t, stalePreview, "signature")
	// Return local authority independently of the historic desired state.
	for i, action := range []string{"takeover", "release"} {
		cmd := protocol.Command{Version: protocol.Version, ID: fmt.Sprintf("local-fixture-%d", i), Node: node, Epoch: epoch, Actor: "fixture-local", Action: action, Fence: int64(i), Resource: op.Resource}
		receipt := protocol.NewReceipt(cmd, "verified", "synthetic local handover")
		receipt.CurrentFence = int64(i + 1)
		receipt.LocalAuthority = i == 0
		receipt.Observed = "present"
		must(store.AcceptLocal(ctx, node, protocol.LocalEvidence{Command: cmd, Receipt: receipt}))
	}
	a, e = store.ListResources(ctx, controller.BrowseQuery{Node: node})
	must(e)
	if a.Items[0].Fence != 2 || a.Items[0].ReturnedState == nil || a.Items[0].CentralDesired.Fence != 0 {
		t.Fatal("returned state overwrote intent")
	}
	if e = store.SubmitPrepared(ctx, op, "panel-owner:"+c.Owner); e == nil {
		// Replaying already queued exact fingerprint is idempotent even after
		// authority changes; it must not enqueue a second operation.
		jobs, e = store.ListJobs(ctx, controller.BrowseQuery{Node: node})
		must(e)
		if len(jobs.Items) != 1 {
			t.Fatal("stale replay requeued")
		}
	}
	staleBody, _ := p.post("/operations/submit", url.Values{"prepared": {staleRaw}, "signature": {staleSig}, "confirm": {"yes"}}, 422)
	requirePanelText(t, staleBody, "This request was rejected")
	requirePanelText(t, staleBody, freshID)
	staleBody = switchFixtureView(t, p, staleBody, "fa", 422)
	if opsValue(t, staleBody, "prepared") != staleRaw {
		t.Fatal("stale locale lost identity")
	}
	requirePanelText(t, staleBody, "نسخه")
	p.get("/operations/"+freshID+"?lang=en", 422)
	wrongWriter := op
	wrongWriter.ID = "stale-writer-fixture"
	wrongWriter.WriterGeneration = "previous-writer"
	if e = store.SubmitPrepared(ctx, wrongWriter, "panel-owner:"+c.Owner); e == nil {
		t.Fatal("stale writer admitted")
	}
	bad := op
	bad.ID = "stale-fence-fixture"
	if e = store.SubmitPrepared(ctx, bad, "panel-owner:"+c.Owner); e == nil {
		t.Fatal("stale new operation admitted")
	}
	s := controller.InspectSelection{ID: "inspect-fixture", Node: node, Resource: op.Resource.Key(), Source: "returned", OperationID: "local-fixture-1", Fence: 2}
	must(store.QueueResourceInspection(ctx, s, "fixture-owner"))
	s.ID = "stale-inspect"
	s.Fence = 0
	inspectBody, _ := p.post("/connectivity/inspect", url.Values{"id": {s.ID}, "node": {node}, "resource": {s.Resource}, "source": {s.Source}, "operation": {s.OperationID}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}}, 422)
	requirePanelText(t, inspectBody, s.ID)
	requirePanelText(t, inspectBody, "Retry exact request")
	inspectBody = switchFixtureView(t, p, inspectBody, "fa", 422)
	requirePanelText(t, inspectBody, s.ID)
	p.get("/operations/"+s.ID+"?lang=en", 422)
	staleWriterSelection := s
	staleWriterSelection.Fence = 2
	staleWriterSelection.Epoch = epoch
	staleWriterSelection.WriterGeneration = "previous-writer"
	if e = store.QueueResourceInspection(ctx, staleWriterSelection, "fixture-owner"); e == nil {
		t.Fatal("stale inspection writer admitted")
	}
	if e = store.QueueResourceInspection(ctx, s, "fixture-owner"); e == nil {
		t.Fatal("stale selection accepted")
	}
	for _, state := range []string{"rejected", "uncertain"} {
		cmd := op
		cmd.ID = "fixture-" + state
		cmd.Action = "inspect"
		prepared, e := store.PreviewOperation(ctx, cmd, "fixture-owner")
		must(e)
		must(store.SubmitPrepared(ctx, prepared, "fixture-owner"))
	}
	for _, state := range []string{"verified", "rejected", "uncertain"} {
		sent = poll()
		if len(sent.Commands) != 1 {
			t.Fatal("dispatch order")
		}
		receipt := protocol.NewReceipt(sent.Commands[0], state, "synthetic "+state)
		if state == "verified" {
			receipt.Observed = "present"
		}
		must(store.AcceptReceipt(ctx, node, receipt))
	}
	// Real typed publication admission, not direct database insertion.
	now := time.Now().UTC()
	sample := evidence.NodeResourceEvidence{Node: node, Epoch: epoch, Resource: protocol.TelemetryNodeResource, StartedAt: now.Add(-time.Second), ObservedAt: now, BootID: opsReading("fixture-boot"), MountNamespace: opsReading("mnt:[1]"), NetworkNamespace: opsReading("net:[2]"), TimeNamespace: opsReading("time:[3]"), Memory: opsReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: opsPtr(uint64(100_000_000)), Available: opsPtr(uint64(70_000_000))}), CPU: evidence.ResourceReading[evidence.NodeCPUReading]{State: "unknown", Reason: "synthetic_no_cpu"}, Network: evidence.ResourceReading[evidence.NodeNetworkReading]{State: "unknown", Reason: "synthetic_no_network"}, Filesystems: []evidence.NodeFilesystemObservation{}}
	data, e := json.Marshal(sample)
	must(e)
	_, e = store.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-stream", Sequence: 1, LastSequence: 1, PayloadSHA256: protocol.Digest(data)}, Observation: data})
	must(e)
	requirePanelText(t, p.get("/monitoring?node="+node+"&lang=en", 200), "30.0%")
	capURL := "/nodes/" + node + "/capabilities"
	requirePanelText(t, p.get(capURL+"?lang=en", 200), "No retained report")
	requirePanelText(t, p.get("/nodes/fixture-node-b/capabilities?lang=en", 200), "No retained report")
	// A real native address inventory observer plus the actual typed
	// Controller admission and read path (not a fabricated readiness state).
	ip, err := exec.LookPath("ip")
	must(err)
	anchor := poll().SourceAnchor
	capStart := time.Now().UTC()
	registry := engine.Registry{"address": engine.LogicalAddress{IP: ip}}
	reports, err := registry.ObserveCapabilities(ctx)
	must(err)
	if len(reports) != 1 || len(reports[0].Checks) == 0 {
		t.Fatal("missing native address discovery")
	}
	capReport := evidence.CapabilityEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: protocol.TelemetryCapabilityResource, StartedAt: capStart, ObservedAt: time.Now().UTC(), SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-capability-series", Sequence: 1}}, Configured: registry.Configured(), Adapters: reports, State: "complete"}
	for i := range capReport.Adapters {
		for j := range capReport.Adapters[i].Checks {
			capReport.Adapters[i].Checks[j].Detail = ""
		}
	}
	capRaw, err := json.Marshal(capReport)
	must(err)
	capPublication := protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-stream", Sequence: 2, LastSequence: 2, PayloadSHA256: protocol.Digest(capRaw)}, Observation: capRaw}
	_, err = store.AcceptTelemetry(ctx, node, capPublication)
	must(err)
	discovery, err := store.ReadNodeDiscovery(ctx, node, controller.DefaultDiscoveryPolicy())
	must(err)
	if discovery.Selection.State != "unique_retained" || discovery.Report == nil || discovery.Source.State != "recent" || discovery.Receipt.State != "recent" || discovery.Management.State != "recent" || discovery.Reference.PayloadSHA256 != protocol.Digest(capRaw) {
		t.Fatalf("unexpected discovery evidence %+v", discovery)
	}
	requirePanelText(t, p.get(capURL+"?lang=en", 200), "Unique among retained reports")
	requirePanelText(t, p.get(capURL+"?lang=fa", 200), "قابلیت‌های موتور")
	requirePanelText(t, p.get(capURL+"?lang=en&receipt_age=1ns", 200), "Stale")
	invalidDiscovery := p.get(capURL+"?lang=en&source_age=bad", 422)
	requirePanelText(t, invalidDiscovery, "read")
	requirePanelText(t, switchFixtureView(t, p, invalidDiscovery, "fa", 422), "bad")
	p.get(capURL+"?source_age=1m&source_age=2m", 422)
	p.get("/nodes/fixture-node-missing/capabilities", 422)
	t.Log("CAPABILITY_NATIVE_READ_PASS native address inventory, typed admission, exact reference, advisory windows, no evidence, bilingual validation")
	// Synthetic declared regions and native state; actual PostgreSQL
	// admission, exact record resolution and operator views.
	link := protocol.Resource{Engine: "stl", Instance: "lnk_11111111111111111111111111111111", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "198.18.10.1/30", Peer: "198.18.10.2/30"}}
	const doctorOp = "fixture-doctor-link"
	must(store.Enqueue(ctx, protocol.Command{ID: doctorOp, Node: node, Resource: link, Action: "ensure", Fence: 0}, "fixture-owner"))
	sent = poll()
	if len(sent.Commands) != 1 || sent.Commands[0].ID != doctorOp {
		t.Fatal("doctor fixture dispatch")
	}
	rr := protocol.NewReceipt(sent.Commands[0], "verified", "synthetic native effect")
	rr.Observed = "present"
	must(store.AcceptReceipt(ctx, node, rr))
	anchor = poll().SourceAnchor
	linkRaw, err := json.Marshal(link)
	must(err)
	dep := evidence.ProbeDependency{Node: node, Epoch: epoch, Resource: link.Key(), Fence: 0, SpecSHA256: protocol.Digest(linkRaw)}
	doctorTime := time.Now().UTC()
	nativeReport := evidence.ManagedLinkEvidence{Node: node, Epoch: epoch, Resource: link.Key(), Fence: opsPtr(int64(0)), SpecSHA256: dep.SpecSHA256, LocalState: "absent", PeerState: "unmeasured", SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-doctor-native", Sequence: 1}, StartedAt: doctorTime, ObservedAt: doctorTime}
	admitDoctor := func(seq int64, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		must(err)
		_, err = store.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: epoch, Stream: "fixture-doctor-stream", Sequence: seq, LastSequence: seq, PayloadSHA256: protocol.Digest(raw)}, Observation: raw})
		must(err)
	}
	admitDoctor(1, nativeReport)
	probe := evidence.NativeProbeSpec{ID: "fixture-ir-foreign", Kind: "tcp", Layer: "overlay", Address: "192.0.2.21", Port: 443, SourceLocation: evidence.ProbeLocation{Group: "fixture-region-a"}, TargetLocation: evidence.ProbeLocation{Group: "fixture-region-b"}, Dependency: &dep}
	obs := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: epoch, Resource: probe.Resource(), StartedAt: doctorTime, ObservedAt: doctorTime, SourceAnchor: anchor, RuntimeOrder: protocol.RuntimeOrder{Series: "fixture-doctor-probe", Sequence: 1}}, Spec: probe, SpecSHA256: probe.Revision(), Outcome: "success", Stage: "connect", Reason: "observed_response", Connected: true, LocalEndpoint: "192.0.2.1:40000"}
	admitDoctor(2, obs)
	rev := obs
	rev.Spec = probe.Clone()
	rev.Spec.ID = "fixture-foreign-ir"
	rev.Spec.SourceLocation.Group, rev.Spec.TargetLocation.Group = probe.TargetLocation.Group, probe.SourceLocation.Group
	rev.Resource, rev.SpecSHA256 = rev.Spec.Resource(), rev.Spec.Revision()
	rev.Outcome, rev.Reason, rev.Connected, rev.LocalEndpoint = "refused", "connection_refused", false, ""
	admitDoctor(3, rev)
	dq := controller.DoctorQuery{Selection: controller.InspectSelection{Node: node, Resource: link.Key(), Source: "central", OperationID: doctorOp, Fence: 0, Epoch: epoch, WriterGeneration: inv.WriterGeneration}}
	doctor, err := store.ReadDoctor(ctx, dq)
	must(err)
	if doctor.Runtime == nil || doctor.Runtime.SelectedRecentLocalState != "local_not_ready" || len(doctor.Probes.Items) != 2 || doctor.Probes.Items[0].Correlation != "declared_exact" {
		t.Fatal("doctor correlation", doctor)
	}
	if doctor.RecoveryPlan.State != "review_owned_native_ensure" || doctor.RecoveryPlan.Admission != "not_attempted" {
		t.Fatal("doctor recovery planning", doctor.RecoveryPlan)
	}
	var ensureReview bool
	for _, step := range doctor.RecoveryPlan.Steps {
		if step.ExistingOperation == "ensure" && step.Observation != nil && step.Observation.PayloadSHA256 == doctor.Runtime.Candidate.Reference.PayloadSHA256 {
			ensureReview = true
		}
		if step.Scope == "selected_probe" {
			t.Fatal("historical association promoted to configured probe", step)
		}
	}
	if !ensureReview {
		t.Fatal("missing exact owned ensure candidate", doctor.RecoveryPlan)
	}
	pageQ := controller.ProbeQuery{Node: node, Limit: 1}
	probePage, err := store.ListProbes(ctx, pageQ)
	must(err)
	if len(probePage.Items) != 1 || probePage.NextCursor == "" {
		t.Fatal("probe pagination", probePage)
	}
	pageQ.Cursor = probePage.NextCursor
	probePage, err = store.ListProbes(ctx, pageQ)
	must(err)
	if len(probePage.Items) != 1 || probePage.NextCursor != "" {
		t.Fatal("probe next page", probePage)
	}
	pageQ.Filters.SourceGroup = "fixture-region-a"
	if _, err = store.ListProbes(ctx, pageQ); err == nil {
		t.Fatal("cross-filter cursor accepted")
	}
	requirePanelText(t, p.get("/monitoring/reachability?lang=en", 200), "fixture-ir-foreign")
	requirePanelText(t, p.get("/monitoring/reachability?source_group=fixture-region-b&lang=en", 200), "fixture-foreign-ir")
	requirePanelText(t, p.get("/monitoring/reachability/"+node+"/fixture-ir-foreign?lang=fa", 200), "fixture-ir-foreign")
	invalidProbe := p.get("/monitoring/reachability?source_age=bad&lang=en", 422)
	requirePanelText(t, switchFixtureView(t, p, invalidProbe, "fa", 422), "bad")
	docValues := url.Values{"node": {node}, "resource": {link.Key()}, "source": {"central"}, "operation": {doctorOp}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}}
	docURL := "/connectivity/diagnosis?" + docValues.Encode()
	if _, err := store.ReadDoctorConnections(ctx, dq.Selection); err != nil {
		t.Fatal("doctor connection scope", err)
	}
	doctorHTML := p.get(docURL+"&lang=en", 200)
	requirePanelText(t, doctorHTML, "A required local component was observed not ready.")
	if !bytes.Contains(doctorHTML, []byte(`data-doctor-finding="doctor_local_fault"`)) || !bytes.Contains(doctorHTML, []byte(`id="doctor-runtime"`)) {
		t.Fatal("missing scoped native finding or evidence")
	}
	if bytes.Contains(doctorHTML, []byte(`data-doctor-finding="doctor_verification_required"`)) {
		t.Fatal("post-change guidance counted as a fault")
	}
	requirePanelText(t, doctorHTML, "Exact declared dependency")
	requirePanelText(t, p.get(docURL+"&lang=fa", 200), "عیب‌یابی و بازیابی")
	docValues.Set("writer_generation", "stale-writer")
	p.get("/connectivity/diagnosis?"+docValues.Encode(), 422)
	t.Log("NATIVE_DIRECTIONAL_DOCTOR_PASS actual typed intake, exact native record, dependency correlation, scoped cursor and bilingual Web; synthetic directional labels and native state")
	// Definitions are actual Controller/Agent report records, not inferred
	// from retained observations. This fixture uses synthetic applied
	// configuration, while agent integration qualifies native mTLS.
	ticket, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{}, ProbeControl: true, ProbeCatalog: true})
	must(err)
	def := protocol.ProbeDefinition{Spec: protocol.NativeProbeSpec{ID: "panel-local-probe", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 443}, Interval: "30s", Paused: true}
	def.Spec.Dependency = &dep
	missingDependency := protocol.ProbeDependency{Node: "fixture-node-missing", Epoch: epoch, Resource: "route:missing", Fence: 0, SpecSHA256: protocol.Digest([]byte("missing"))}
	def.Spec.Dependencies = []protocol.ProbeDependency{missingDependency}
	report := protocol.ProbeCatalog{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Known: true, Definitions: []protocol.ProbeConfiguration{{ID: def.Spec.ID, State: "local", Local: &def, Effective: &def}}}
	_, err = store.AcceptProbeCatalog(ctx, node, protocol.ProbeCatalogPublication{PollSequence: ticket.ProbeCatalogSequence, Catalog: report})
	must(err)
	definitionPath := probeDefinitionURL(node, def.Spec.ID)
	requirePanelText(t, p.get(probeDefinitionsPath+"?node="+node+"&lang=en", 200), def.Spec.ID)
	detail := p.get(definitionPath+"?lang=fa", 200)
	requirePanelText(t, detail, "اجرای فوری")
	requirePanelText(t, detail, "زمان‌بندی متوقف")
	requirePanelText(t, detail, def.Digest())
	composition, err := store.ReadProbeDefinition(ctx, node, def.Spec.ID)
	must(err)
	if composition.Composition == nil || composition.Composition.State != "partial_records" || len(composition.Composition.Components) != 2 || composition.Composition.Components[0].State != "exact_present_record" || composition.Composition.Components[1].State != "node_unknown" {
		t.Fatal("composition records", composition.Composition)
	}
	requirePanelText(t, detail, "فقط نسخهٔ بعضی")
	requirePanelText(t, detail, "fixture-node-missing")

	var measure protocol.Command
	must(json.Unmarshal([]byte(opsValue(t, detail, "prepared")), &measure))
	if measure.Action != "measure" || measure.PreviousProbeRevision != def.Digest() {
		t.Fatal("wrong selected measure", measure)
	}
	_, loc = p.post(definitionPath+"/action", url.Values{"prepared": {opsValue(t, detail, "prepared")}, "signature": {opsValue(t, detail, "signature")}}, 303)
	if loc != "/operations/"+measure.ID {
		t.Fatal("measurement redirect", loc)
	}
	j, err := store.Job(ctx, measure.ID)
	must(err)
	if j.State != "queued" || j.Command.PreviousProbeRevision != def.Digest() {
		t.Fatal("not queued", j)
	}
	requirePanelText(t, p.get(loc+"?lang=en", 200), "Request cancellation")
	_, loc = p.post(loc+"/cancel-measurement", nil, 303)
	requirePanelText(t, p.get(loc+"?lang=fa", 200), "درخواست لغو ثبت شد")
	// Invalid input must remain editable in both locales.
	createForm := p.get(probeDefinitionsPath+"/new?node="+node+"&lang=en", 200)
	probeForm := url.Values{"draft_id": {opsValue(t, createForm, "draft_id")}, "node": {node}, "instance": {"panel-managed-probe"}, "probe_kind": {"tcp"}, "probe_layer": {"endpoint"}, "probe_address": {"127.0.0.1"}, "probe_port": {"invalid"}, "probe_interval": {"45s"}}
	probeForm.Set("extra_dependency_node", missingDependency.Node)
	probeForm.Set("extra_dependency_epoch", missingDependency.Epoch)
	probeForm.Set("extra_dependency_resource", missingDependency.Resource)
	probeForm.Set("extra_dependency_fence", "0")
	probeForm.Set("extra_dependency_digest", missingDependency.SpecSHA256)
	invalidForm, _ := p.post(probeDefinitionsPath+"/preview", probeForm, 422)
	requirePanelText(t, invalidForm, "invalid")
	recoveredProbeForm := switchFixtureView(t, p, invalidForm, "fa", 422)
	requirePanelText(t, recoveredProbeForm, "panel-managed-probe")
	requirePanelText(t, recoveredProbeForm, missingDependency.SpecSHA256)
	probeForm.Set("probe_port", "443")
	preview, _ := p.post(probeDefinitionsPath+"/preview", probeForm, 200)
	var create protocol.Command
	must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &create))
	if create.Resource.Probe == nil || create.Resource.Probe.Interval != "45s" || len(create.Resource.Probe.Spec.Dependencies) != 1 || create.Resource.Probe.Spec.Dependencies[0] != missingDependency {
		t.Fatal("structured probe form lost values")
	}
	_, loc = p.post("/operations/submit", url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}, 303)
	requirePanelText(t, p.get(loc+"?lang=en", 200), "panel-managed-probe")
	requirePanelText(t, p.get(probeDefinitionURL(node, "panel-managed-probe")+"?lang=en", 200), "Not in last report")
	t.Log("NATIVE_PROBE_COMPOSITION_WORKSPACE_PASS exact and missing management records; structured additional dependency form and error recovery")
	t.Log("NATIVE_PROBE_DEFINITION_WORKSPACE_PASS structured bilingual definition form, exact selected local-only revision, queued Run now, cancellation intent, failed-input language recovery and independent unknown/desired records")

	// Review is read-only. The ordinary inspection submission owns
	// authority, epoch, record and operation identity checks.
	for _, selected := range []string{"", node} {
		jobs := p.get("/operations?lang=en&node="+selected, 200)
		tab := "/operations/new"
		if selected != "" {
			tab += "?native_node=" + selected
		}
		requirePanelText(t, jobs, `href="`+tab+`"`)
		catalog := p.get(tab, 200)
		requirePanelText(t, catalog, "data-native-actions")
		requirePanelText(t, catalog, `href="/operations/new?node=`+selected+`"`)
		if selected != "" {
			requirePanelText(t, catalog, `name="native_node" value="`+selected+`"`)
		}
	}
	list := p.get("/operations/new?native=stl&q="+link.Instance+"&lang=en", 200)
	requirePanelText(t, list, `data-native-actions`)
	selector := regexp.MustCompile(`href="(/operations/new/inspect\?[^"]+)"`).FindSubmatch(list)
	if len(selector) != 2 {
		t.Fatal("native action missing its review link")
	}
	target, err := url.Parse(html.UnescapeString(string(selector[1])))
	if err != nil || target.Query().Get("node") != node || target.Query().Get("engine") != "stl" || target.Query().Get("q") != link.Key() {
		t.Fatal("native action did not preserve its selected node and resource")
	}
	requirePanelText(t, p.get(target.RequestURI(), 200), `action="/connectivity/inspect"`)
	for _, path := range []string{"/operations/new?node=", "/operations/new?node=" + node, "/operations/new?native=invalid"} {
		picker := p.get(path, 200)
		requirePanelText(t, picker, `action="/operations/new/inspect"`)
		if bytes.Contains(picker, []byte(`data-native-actions`)) {
			t.Fatal("manual picker replaced with inventory")
		}
	}
	p.get("/operations/new/inspect?engine=stl", 422)
	p.get("/operations/new/inspect?node="+node+"&engine=invalid", 422)
	targets := p.get("/operations/new/inspect?node="+node+"&engine=stl&q="+link.Instance+"&lang=en", 200)
	for _, want := range []string{link.Key(), `action="/connectivity/inspect"`, `name="operation" value="` + doctorOp + `"`, `name="lifecycle" value="yes"`} {
		requirePanelText(t, targets, want)
	}
	pick := "/operations/new/inspect?node=" + node + "&engine=stl&q=" + link.Instance + "&intent="
	p.get(pick+"unknown", 422)
	p.get(pick+"start&intent=stop", 422)
	restart := p.get(pick+"restart", 200)
	requirePanelText(t, restart, `name="intent" value="restart"`)
	for _, action := range []string{"ensure", "remove"} {
		draft := p.get(pick+action, 200)
		requirePanelText(t, draft, `name="instance" value="`+link.Instance+`"`)
		requirePanelText(t, draft, `value="`+action+`" selected`)
		if bytes.Contains(draft, []byte(`action="/operations/submit"`)) {
			t.Fatal("draft skipped review")
		}
	}
	noTargets := p.get("/operations/new/inspect?node="+node+"&engine=backhaul&q="+link.Instance+"&lang=en", 200)
	if bytes.Contains(noTargets, []byte(`action="/connectivity/inspect"`)) {
		t.Fatal("wrong engine yielded an action")
	}
	trace := p.get("/operations/"+doctorOp+"?lang=en", 200)
	requirePanelText(t, trace, "op-trace")
	traced, err := store.Job(ctx, doctorOp)
	must(err)
	if traced.CreatedAt.IsZero() || traced.FinishedAt == nil {
		t.Fatal("missing operation timestamps")
	}
	t.Log("OPERATION_TRACE_TARGETS_PASS exact selected member and retained timestamps")
	requirePanelText(t, p.get("/operations?state=uncertain", 200), "fixture-uncertain")
	p.get("/operations/fixture-rejected?lang=fa", 200)
	// Unix owner API plus actual CLI transport; never remote admin.
	api, listener, e := localapi.Listen(filepath.Join(root, "api.sock"), store.Local(5*time.Second), func(uid uint32) bool { return uid == uint32(os.Getuid()) })
	must(e)
	go api.Serve(listener)
	defer api.Close()
	var cli bytes.Buffer
	must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "-node", node, "-limit", "1", "jobs"}, strings.NewReader(""), &cli, &cli))
	var page controller.BrowsePage[controller.OperationSummary]
	must(json.Unmarshal(cli.Bytes(), &page))
	if len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatal("CLI did not use paged API")
	}
	cli.Reset()
	must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "overview"}, strings.NewReader(""), &cli, &cli))
	if !bytes.Contains(cli.Bytes(), []byte("recent_jobs")) {
		t.Fatal("CLI overview")
	}
	cli.Reset()
	must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "-node", node, "-source-age", "1h", "capabilities"}, strings.NewReader(""), &cli, &cli))
	var discovered controller.NodeDiscovery
	must(json.Unmarshal(cli.Bytes(), &discovered))
	if discovered.Report == nil || discovered.Policy.SourceMaxAge != time.Hour || discovered.Reference.PayloadSHA256 != protocol.Digest(capRaw) {
		t.Fatal("CLI discovery diverged")
	}
	if bin := os.Getenv("NODRIX_OPS_BIN"); bin != "" {
		deny, deniedListener, e := localapi.Listen(filepath.Join(root, "denied.sock"), store.Local(5*time.Second), func(uint32) bool { return false })
		must(e)
		go deny.Serve(deniedListener)
		defer deny.Close()
		socket := filepath.Join(root, "api.sock")
		check := func(sock, input, stage, class, outcome string, status int, args ...string) {
			t.Helper()
			cmd := exec.CommandContext(ctx, bin, append([]string{"ops", "-socket", sock}, args...)...)
			cmd.Stdin = strings.NewReader(input)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if err == nil {
				t.Fatal("CLI failure returned success")
			}
			var log map[string]any
			lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
			if e := json.Unmarshal([]byte(lines[len(lines)-1]), &log); e != nil {
				t.Fatal("missing structured CLI diagnostic", e)
			}
			if log["stage"] != stage || (class != "" && log["class"] != class) || log["outcome"] != outcome {
				t.Fatalf("wrong CLI diagnostic: %v", log)
			}
			if status > 0 {
				if log["http_status"] != float64(status) || !diagnostic.ValidRequestID(fmt.Sprint(log["request_id"])) {
					t.Fatal("missing status/correlation")
				}
				var result map[string]string
				if e := json.Unmarshal(stdout.Bytes(), &result); e != nil || result["error"] == "" {
					t.Fatal("missing safe stdout error")
				}
			}
			if strings.Contains(stdout.String()+stderr.String(), "fixture-secret") {
				t.Fatal("secret exposed")
			}
		}
		check(filepath.Join(root, "denied.sock"), "", "ops.api", "denied", "request_rejected", 403, "overview")
		check(socket, "", "ops.api", "validation", "request_rejected", 400, "-state", "bogus", "jobs")
		check(socket, "", "ops.api", "validation", "request_rejected", 400, "-node", node, "-source-age", "bad", "capabilities")
		check(filepath.Join(root, "denied.sock"), "", "ops.api", "denied", "request_rejected", 403, "-node", node, "capabilities")
		native, err := exec.CommandContext(ctx, bin, "ops", "-socket", socket, "-node", node, "capabilities").Output()
		must(err)
		var actual controller.NodeDiscovery
		must(json.Unmarshal(native, &actual))
		if actual.Reference == nil || actual.Reference.PayloadSHA256 != protocol.Digest(capRaw) {
			t.Fatal("executable discovery lost exact identity")
		}

		native, err = exec.CommandContext(ctx, bin, "ops", "-socket", socket, "-node", node, "-id", "fixture-ir-foreign", "probe").Output()
		must(err)
		var probeRead controller.ProbeReport
		must(json.Unmarshal(native, &probeRead))
		if !probeRead.Qualified || probeRead.Observation == nil || probeRead.Observation.SpecSHA256 != probe.Revision() {
			t.Fatal("CLI probe identity", probeRead)
		}
		doctorJSON, err := json.Marshal(dq)
		must(err)
		doctorCmd := exec.CommandContext(ctx, bin, "ops", "-socket", socket, "diagnosis")
		doctorCmd.Stdin = bytes.NewReader(doctorJSON)
		native, err = doctorCmd.Output()
		must(err)
		// The CLI emits the native JSON contract; its polymorphic runtime
		// observation is intentionally not decoded into a Go interface.
		var cliDoctor struct {
			Expectation  evidence.RuntimeExpectation
			Probes       controller.ProbePage
			LocalState   string
			RecoveryPlan controller.DoctorRecoveryPlan
			Runtime      struct {
				Candidate struct{ Observation evidence.ManagedLinkEvidence }
			}
		}
		must(json.Unmarshal(native, &cliDoctor))
		if cliDoctor.Expectation.SpecSHA256 != dep.SpecSHA256 || len(cliDoctor.Probes.Items) != 2 || cliDoctor.LocalState != "local_not_ready" || cliDoctor.RecoveryPlan.State != doctor.RecoveryPlan.State || cliDoctor.RecoveryPlan.Admission != "not_attempted" || cliDoctor.Runtime.Candidate.Observation.Resource != link.Key() {
			t.Fatal("CLI doctor identity", cliDoctor)
		}
		t.Log("DOCTOR_RECOVERY_OWNER_CLI_PASS")
		check(filepath.Join(root, "denied.sock"), "", "ops.api", "denied", "request_rejected", 403, "probes")
		check(socket, "", "ops.api", "validation", "request_rejected", 400, "-source-age", "bad", "probes")

		check(socket, `{"id":"cli-invalid","node":"fixture-node-a","action":"ensure","resource":{"engine":"address","instance":"bad","address":{"ip":"fixture-secret"}}}`, "ops.api", "validation", "request_rejected", 422, "preview")
		check(socket, raw, "ops.api", "conflict", "request_rejected", 409, "submit")
		check(filepath.Join(root, "missing.sock"), "", "ops.transport", "", "read_failed", 0, "overview")
		check(filepath.Join(root, "missing.sock"), raw, "ops.transport", "", "submission_unknown", 0, "submit")
		t.Log("CLI_EXECUTABLE_FAILURE_PASS authorization, validation, malformed query, conflict, correlation, transport and uncertain submit")
	}
	// Explicit workload submission uses the same authenticated owner
	// workflow; no native network process is launched by the panel.
	{
		const pathBase = "/connectivity/path-qualification"
		form := p.get(pathBase+"/new?node="+node+"&resource="+url.QueryEscape(link.Key())+"&lang=en", 200)
		runID := opsValue(t, form, "run_id")
		values := url.Values{
			"run_id": {runID}, "plan_id": {"panel-fixture-pair"}, "revision": {"1"}, "window_seconds": {"30"},
			"node_a": {node}, "node_b": {"fixture-node-b"}, "mode": {"both"},
			"f_sender_address": {"127.0.0.1"}, "f_receiver_address": {"127.0.0.2"}, "f_sender_deps": {link.Key()}, "f_port": {"5201"}, "f_protocol": {"udp"}, "f_duration": {"2"}, "f_streams": {"1"}, "f_rate": {"1000000"}, "f_payload": {"1000"},
			"r_sender_address": {"127.0.0.2"}, "r_receiver_address": {"127.0.0.1"}, "r_port": {"5201"}, "r_protocol": {"tcp"}, "r_duration": {"3"}, "r_streams": {"2"}, "r_rate": {"0"},
		}
		preview, _ := p.post(pathBase+"/preview", values, 200)
		var pathPrepared controller.PreparedPathRun
		must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &pathPrepared))
		if len(pathPrepared.Intent.Directions) != 2 || pathPrepared.Intent.Directions[0].Sender.Dependencies[0].SpecSHA256 != dep.SpecSHA256 {
			t.Fatal("path preview lost exact dependency")
		}
		preview = switchFixtureView(t, p, preview, "fa", 200)
		requirePanelText(t, preview, "شروع آزمایش")
		submit := url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}
		bad := url.Values{"prepared": {submit.Get("prepared") + " "}, "signature": {submit.Get("signature")}, "confirm": {"yes"}}
		p.post(pathBase+"/submit", bad, 422)
		_, pathLoc := p.post(pathBase+"/submit", submit, 303)
		if pathLoc != pathBase+"/"+runID {
			t.Fatal("unexpected path redirect", pathLoc)
		}
		p.post(pathBase+"/submit", submit, 303)
		view, err := store.PathRun(ctx, runID)
		must(err)
		if len(view.Children) != 4 || !view.CanCancel {
			t.Fatal("path preview replay", view.State)
		}
		requirePanelText(t, p.get(pathBase+"?node="+node+"&lang=en", 200), runID)
		requirePanelText(t, p.get(pathBase+"/"+runID+"?lang=fa", 200), "درخواست لغو آزمایش")
		_, jobLoc, _ := p.request("GET", "/operations/"+view.Children[0].Command.ID, "", nil, 303)
		if jobLoc != pathLoc {
			t.Fatal("child job did not link to parent run", jobLoc)
		}
		history := url.Values{"node": {node}, "state": {"queued"}, "since": {"2026-01-01T00:00:00Z"}, "cursor": {"retained"}}.Encode()
		_, filteredRun, _ := p.request("GET", "/operations/"+view.Children[0].Command.ID+"?history="+url.QueryEscape(history), "", nil, 303)
		target, e := url.Parse(filteredRun)
		if e != nil || target.Path != pathLoc || target.Query().Get("history") != history {
			t.Fatal("redirect lost history", filteredRun, e)
		}
		detail := html.UnescapeString(string(p.get(filteredRun, 200)))
		if !strings.Contains(detail, "/operations?"+history) || !strings.Contains(detail, pathLoc+"?history=") || !strings.Contains(detail, "/operations?q="+runID) {
			t.Fatal("filtered and run-specific links must coexist")
		}
		p.post(pathBase+"/"+runID+"/cancel", url.Values{}, 303)
		view, err = store.PathRun(ctx, runID)
		must(err)
		if view.CanCancel || view.State == "complete" {
			t.Fatal("cancel intent shown as completed")
		}
		for _, child := range view.Children {
			if !child.CancelRequested {
				t.Fatal("missing child cancellation")
			}
		}
		requirePanelText(t, p.get(pathBase+"/"+runID+"?compare="+runID+"&lang=en", 200), "Compare retained runs")
		cli.Reset()
		must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "-id", runID, "path-run"}, strings.NewReader(""), &cli, &cli))
		var cliRun controller.PathRunView
		must(json.Unmarshal(cli.Bytes(), &cliRun))
		if cliRun.Intent.Fingerprint() != view.Intent.Fingerprint() || len(cliRun.Children) != 4 {
			t.Fatal("CLI path identity")
		}
		cli.Reset()
		must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "-node", node, "path-runs"}, strings.NewReader(""), &cli, &cli))
		var cliRuns controller.BrowsePage[controller.PathRunSummary]
		must(json.Unmarshal(cli.Bytes(), &cliRuns))
		if len(cliRuns.Items) != 1 || cliRuns.Items[0].ID != runID {
			t.Fatal("CLI path history")
		}

		// The same owner-local CLI/API exposes ranking without creating
		// or mutating a run. A pending/cancelled baseline cannot rank.
		rankInput, err := json.Marshal(controller.PathRankingQuery{ReferenceRunID: runID, ComparisonContext: "private workspace fixture", Review: &controller.PathSelectionQuery{ActiveID: "current", PrimaryID: "current"}, Candidates: []controller.PathRankingSelection{{ID: "current", RunIDs: []string{runID}}}})
		must(err)
		cli.Reset()
		must(runOpsCommand(ctx, []string{"-socket", filepath.Join(root, "api.sock"), "path-rank"}, strings.NewReader(string(rankInput)), &cli, &cli))
		var rank controller.PathRankingResult
		must(json.Unmarshal(cli.Bytes(), &rank))
		if rank.ReferenceRunID != runID || rank.State != "no_qualified_candidates" || len(rank.Candidates) != 1 || rank.Candidates[0].ParetoFront != nil || rank.Review == nil || rank.Review.State != "active_evidence_unqualified" || rank.Review.PrimaryReview != "primary_is_declared_active" || len(rank.Review.RecheckCandidates) != 0 {
			t.Fatal("CLI ranking pending run", rank)
		}
		afterRank, err := store.PathRun(ctx, runID)
		must(err)
		if afterRank.Intent.Fingerprint() != view.Intent.Fingerprint() || len(afterRank.Children) != len(view.Children) {
			t.Fatal("ranking mutated the selected run")
		}
		t.Log("PATH_RANK_OWNER_CLI_PASS")
		t.Log("PATH_SELECTION_OWNER_CLI_PASS")
		// Native STL diagnosis is optional and distinct from throughput.
		docValues.Set("writer_generation", inv.WriterGeneration)
		docValues.Set("id", "panel-native-diagnosis-fixture")
		_, pathLoc = p.post("/connectivity/diagnosis/run-native", docValues, 303)
		requirePanelText(t, p.get(pathLoc+"&lang=en", 200), "panel-native-diagnosis-fixture")
		diagnosticJob, err := store.Job(ctx, "panel-native-diagnosis-fixture")
		must(err)
		if diagnosticJob.Command.Action != "measure" || diagnosticJob.Command.Resource.Key() != link.Key() {
			t.Fatal("native diagnosis scope")
		}
		// The approved schedule lifecycle is part of the same workspace.
		// Create from the exact signed preview without executing a manual
		// run. The actual Controller generation worker admits only after
		// explicit activation; pause retains the immutable run history.
		scheduleForm := p.get(pathBase+"/new?node="+node+"&lang=en", 200)
		scheduleRunID := opsValue(t, scheduleForm, "run_id")
		values.Set("run_id", scheduleRunID)
		values.Set("plan_id", "panel-scheduled-fixture")
		values.Set("mode", "forward")
		preview, _ = p.post(pathBase+"/preview", values, 200)
		preview = switchFixtureView(t, p, preview, "fa", 200)
		requirePanelText(t, preview, "زمان‌بندی این آزمایش")
		scheduleID := "schedule-" + scheduleRunID
		scheduleValues := url.Values{
			"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")},
			"schedule_revision": {opsValue(t, preview, "schedule_revision")}, "schedule_interval": {"1h"},
			"schedule_max_bytes": {"250000"}, "schedule_total_bytes": {"250000"},
		}
		scheduleValues.Set("schedule_interval", "bad")
		badSchedule, _ := p.post(pathBase+"/schedules", scheduleValues, 422)
		requirePanelText(t, badSchedule, "positive path schedule interval required")
		badSchedule = switchFixtureView(t, p, badSchedule, "en", 422)
		if opsValue(t, badSchedule, "schedule_interval") != "bad" {
			t.Fatal("schedule draft lost across language switch")
		}
		scheduleValues.Set("schedule_interval", "1h")
		_, loc := p.post(pathBase+"/schedules", scheduleValues, 303)
		if loc != pathBase+"?tab=schedules" {
			t.Fatal("schedule redirect", loc)
		}
		g, _ := manager.snapshot()
		if len(g.pathSchedules) != 1 || !g.pathSchedules[0].Paused || g.pathSchedules[0].Run.ID != "" {
			t.Fatal("schedule not saved as paused", g.pathSchedules)
		}
		st, e := store.ReadPathScheduleStatus(ctx, g.pathSchedules[0])
		must(e)
		if st.State != "paused" || st.LastRunID != "" {
			t.Fatal("paused schedule admitted traffic", st)
		}
		// Exact duplicate draft cannot create another configured schedule,
		// even with the current configuration revision.
		p.post(pathBase+"/schedules", scheduleValues, 422)
		list := p.get(loc+"&q=panel-scheduled-fixture&lang=en", 200)
		requirePanelText(t, list, scheduleID)
		scheduleValues.Set("schedule_revision", opsValue(t, list, "schedule_revision"))
		duplicate, _ := p.post(pathBase+"/schedules", scheduleValues, 422)
		requirePanelText(t, duplicate, "This prepared schedule already exists.")
		g, _ = manager.snapshot()
		if len(g.pathSchedules) != 1 {
			t.Fatal("duplicate schedule created", g.pathSchedules)
		}
		edit := url.Values{"schedule_revision": {opsValue(t, list, "schedule_revision")}, "schedule_interval": {"1h"}, "schedule_max_bytes": {"250000"}, "schedule_total_bytes": {"250000"}, "schedule_activate": {"yes"}}
		p.post(pathBase+"/schedules/"+scheduleID+"/edit", edit, 303)
		// Actual settings generation worker, not a direct Tick call.
		until := time.Now().Add(5 * time.Second)
		for {
			g, _ = manager.snapshot()
			st, e = store.ReadPathScheduleStatus(ctx, g.pathSchedules[0])
			must(e)
			if st.LastRunID != "" {
				break
			}
			if time.Now().After(until) {
				t.Fatal("active generation worker did not admit", st)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if st.State != "awaiting_terminal" || st.ReservedOfferedBytes != "250000" {
			t.Fatal("schedule worker reservation", st)
		}
		admitted := st.LastRunID
		list = p.get(loc+"&q=panel-scheduled-fixture&lang=fa", 200)
		requirePanelText(t, list, admitted)
		requirePanelText(t, list, "بایت تخمینی رزروشده")
		edit.Set("schedule_revision", opsValue(t, list, "schedule_revision"))
		edit.Del("schedule_activate")
		p.post(pathBase+"/schedules/"+scheduleID+"/edit", edit, 303)
		g, _ = manager.snapshot()
		st, e = store.ReadPathScheduleStatus(ctx, g.pathSchedules[0])
		must(e)
		if st.State != "paused" || st.LastRunID != admitted || st.ReservedOfferedBytes != "250000" {
			t.Fatal("pause lost admitted history", st)
		}
		// Pause stops new admission; existing run remains independently cancelable.
		vv, e := store.PathRun(ctx, admitted)
		must(e)
		if !vv.CanCancel {
			t.Fatal("pause silently canceled run")
		}
		p.post(pathBase+"/"+admitted+"/cancel", url.Values{}, 303)
		t.Log("PATH_SCHEDULE_PANEL_PASS signed preview, exact scope, failed-input language continuity, paused save, duplicate rejection, real generation activation, reserved status, pause and independent cancel")
		// Same reviewed endpoint workflow now preserves explicit entry and
		// the independent connection initiator, including invalid draft.
		form = p.get(pathBase+"/new?node="+node+"&lang=en", 200)
		serviceID := opsValue(t, form, "run_id")
		values.Set("run_id", serviceID)
		values.Set("plan_id", "panel-translated-fixture")
		values.Set("f_service_entry", "127.0.0.3:5202")
		values.Set("f_connector_role", "receiver")
		values.Set("f_protocol", "udp")
		invalid, _ := p.post(pathBase+"/preview", values, 422)
		requirePanelText(t, invalid, "translated application workload supports TCP")
		invalid = switchFixtureView(t, p, invalid, "fa", 422)
		if opsValue(t, invalid, "f_service_entry") != "127.0.0.3:5202" {
			t.Fatal("service entry draft lost")
		}
		values.Set("f_protocol", "tcp")
		preview, _ = p.post(pathBase+"/preview", values, 200)
		must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &pathPrepared))
		sd := pathPrepared.Intent.Directions[0]
		if sd.Service == nil || sd.Service.Entry != "127.0.0.3:5202" || sd.Service.ConnectorRole != "receiver" || sd.ListenerEndpoint().Node != node {
			t.Fatal("translated preview scope", sd)
		}
		requirePanelText(t, preview, "127.0.0.3:5202")
		requirePanelText(t, preview, "127.0.0.1:5201")
		preview = switchFixtureView(t, p, preview, "en", 200)
		requirePanelText(t, preview, "Connection initiator")
		submit = url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}
		p.post(pathBase+"/submit", submit, 303)
		vv, e = store.PathRun(ctx, serviceID)
		must(e)
		if vv.Intent.Fingerprint() != pathPrepared.Intent.Fingerprint() {
			t.Fatal("service signed intent changed")
		}
		p.post(pathBase+"/"+serviceID+"/cancel", url.Values{}, 303)
		t.Log("PATH_SERVICE_PREVIEW_PASS exact bilingual service entry/connector/listener scope, invalid UDP draft, signed submit and cancel")

		// Exercise the new owner-local prepared-path flow using the
		// same real store, socket credentials and exact dependency.
		ownerSocket := filepath.Join(root, "api.sock")
		cli.Reset()
		must(runOpsCommand(ctx, []string{"-socket", ownerSocket, "-node", node, "-resource", link.Key(), "path-dependency"}, strings.NewReader(""), &cli, &cli))
		var localDependency protocol.ProbeDependency
		must(json.Unmarshal(cli.Bytes(), &localDependency))
		if localDependency.Node != node || localDependency.Resource != link.Key() || localDependency.SpecSHA256 != dep.SpecSHA256 {
			t.Fatal("owner path dependency mismatch")
		}
		localIntent := pathPrepared.Intent
		localIntent.ID = "owner-prepared-path-fixture"
		intentRaw, err := json.Marshal(localIntent)
		must(err)
		cli.Reset()
		must(runOpsCommand(ctx, []string{"-socket", ownerSocket, "path-preview"}, bytes.NewReader(intentRaw), &cli, &cli))
		exact := bytes.Clone(cli.Bytes())
		var localPrepared controller.PreparedPathRun
		must(json.Unmarshal(exact, &localPrepared))
		if localPrepared.Intent.Fingerprint() != localIntent.Fingerprint() || localPrepared.Actor != "local-uid:"+strconv.Itoa(os.Geteuid()) {
			t.Fatal("owner path preview scope")
		}
		if _, err = store.PathRun(ctx, localIntent.ID); err == nil {
			t.Fatal("preview admitted a run")
		}
		localPrepared.Actor = "panel-owner:unrelated"
		wrong, err := json.Marshal(localPrepared)
		must(err)
		cli.Reset()
		if err = runOpsCommand(ctx, []string{"-socket", ownerSocket, "path-submit-prepared"}, bytes.NewReader(wrong), &cli, &cli); err == nil {
			t.Fatal("wrong actor accepted")
		}
		if _, err = store.PathRun(ctx, localIntent.ID); err == nil {
			t.Fatal("wrong actor admitted run")
		}
		for i := 0; i < 2; i++ {
			cli.Reset()
			must(runOpsCommand(ctx, []string{"-socket", ownerSocket, "path-submit-prepared"}, bytes.NewReader(exact), &cli, &cli))
		}
		ownerView, err := store.PathRun(ctx, localIntent.ID)
		must(err)
		if ownerView.Intent.Fingerprint() != localIntent.Fingerprint() || len(ownerView.Children) != 2*len(localIntent.Directions) {
			t.Fatalf("owner exact replay mismatch: fingerprint %s vs %s; children %d for %d directions", ownerView.Intent.Fingerprint(), localIntent.Fingerprint(), len(ownerView.Children), len(localIntent.Directions))
		}
		for _, child := range ownerView.Children {
			if child.Command.Actor != "local-uid:"+strconv.Itoa(os.Geteuid()) {
				t.Fatal("child actor mismatch")
			}
			if child.Command.Path == nil || child.Command.Path.RunSHA256 != localIntent.Fingerprint() {
				t.Fatal("child fingerprint mismatch")
			}
		}
		// This replay fixture has no running Agents. Release its pending
		// place on the same pair before the native browser tests poll.
		_, err = store.CancelPathRun(ctx, localIntent.ID)
		must(err)
		t.Log("OWNER_PATH_PREPARED_PASS real PG and Unix peer; exact dependency, read-only preview, wrong actor rejected, idempotent submit")
		t.Log("NATIVE_PATH_WORKSPACE_PASS authenticated real PG preview, exact dependency, signed bilingual form, tamper rejection, replay, history, compare, cancel, native diagnosis")
	}
	testFRPOperatorWorkspace(t, ctx, store, p, epoch, inv.WriterGeneration, filepath.Join(root, "api.sock"), os.Getenv("NODRIX_OPS_BIN"))
	// Web route authentication and CSRF are unchanged.
	anon, e := http.Get(p.server.URL + "/overview")
	must(e)
	anon.Body.Close()
	if anon.Request.URL.Path != "/login" {
		t.Fatal("unauthenticated overview")
	}
	validCSRF := p.csrf
	p.csrf = "bad"
	p.post("/operations/preview", url.Values{}, 403)
	p.csrf = validCSRF
	t.Log("NATIVE_OPERATIONAL_WORKSPACE_PASS real PostgreSQL, native owner API, Web preview/queue, exact replay/fence, typed synthetic receipts and telemetry, CLI")
	if os.Getenv("NODRIX_OPS_BROWSER") == "1" || os.Getenv("NODRIX_TEST_NATIVE_PATH") == "1" {
		populateBrowserPath(t, ctx, store, epoch, inv.WriterGeneration)
		// Actual raw reports exercise the populated templates, not only empty placeholders.
		const nativePath = "/connectivity/path-qualification/fixture-native-path-browser"
		for _, lang := range []string{"en", "fa"} {
			for _, route := range []string{nativePath + "?lang=" + lang, nativePath + "?compare=fixture-native-path-browser&lang=" + lang} {
				page := p.get(route, 200)
				requirePanelText(t, page, panelText(lang, "path_observed_workload"))
				requirePanelText(t, page, panelText(lang, "observed_at_boundaries"))
				requirePanelText(t, page, "iperf3")
				if strings.Contains(route, "compare=") {
					requirePanelText(t, page, panelText(lang, "same_capture"))
				}
			}
		}
		t.Log("PATH_NATIVE_CONTEXT_PANEL_PASS independently populated native parameter/MTU and comparison templates in EN/FA")
		for _, lang := range []string{"en", "fa"} {
			page := p.get("/connectivity/path-qualification/fixture-service-path-browser?lang="+lang, 200)
			requirePanelText(t, page, "paired-tcp/1")
			requirePanelText(t, page, panelText(lang, "path_service_entry"))
			requirePanelText(t, page, panelText(lang, "path_connector_role"))
			requirePanelText(t, page, panelText(lang, "translated_application"))
			page = p.get("/connectivity/path-qualification/fixture-service-path-browser?compare=fixture-native-path-browser&lang="+lang, 200)
			requirePanelText(t, page, panelText(lang, "different_parameters"))
		}
		t.Log("PATH_SERVICE_RESULT_PANEL_PASS actual translated application capture displayed and direct comparison not comparable in EN/FA")

	}
	if bin := os.Getenv("NODRIX_OPS_BIN"); bin != "" {
		// Exact executable preview/submit/replay against a real owner
		// socket. Synthetic Agent receipts test management admission
		// only; the native Backhaul effects have their own fixture.
		const repairNode = "fixture-repair-owner"
		cert := protocol.Digest([]byte(repairNode))
		must(store.Register(ctx, protocol.NodeRegistration{Node: repairNode, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		registered, err := store.Inventory(ctx, repairNode)
		must(err)
		_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: repairNode, Epoch: epoch, WriterGeneration: registered.WriterGeneration, Secret: secret})
		must(err)
		resource := protocol.Resource{Engine: "backhaul", Instance: "cli-repair-fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
		must(store.Enqueue(ctx, protocol.Command{Version: protocol.Version, ID: "cli-repair-create", Node: repairNode, Epoch: epoch, WriterGeneration: registered.WriterGeneration, Action: "ensure", Resource: resource}, "fixture-owner"))
		repairPoll := func() protocol.PollResult {
			got, err := store.Poll(ctx, repairNode, protocol.PollRequest{Version: protocol.Version, Node: repairNode, Epoch: epoch, WriterGeneration: registered.WriterGeneration, NativeRepair: true, ConfiguredAdapters: []string{"backhaul"}})
			must(err)
			return got
		}
		got := repairPoll()
		if len(got.Commands) != 1 || got.Commands[0].ID != "cli-repair-create" {
			t.Fatal("initial desired not dispatched", got)
		}
		receipt := protocol.NewReceipt(got.Commands[0], "verified", "synthetic fixture desired")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, repairNode, receipt))
		revision := protocol.Digest([]byte("synthetic-managed-repair-revision"))
		input, err := json.Marshal(protocol.Command{ID: "cli-repair-exact", Node: repairNode, Action: "repair", Resource: resource, RepairRevision: revision})
		must(err)
		run := func(action string, input []byte) []byte {
			t.Helper()
			command := exec.CommandContext(ctx, bin, "ops", "-socket", filepath.Join(root, "api.sock"), action)
			command.Stdin = bytes.NewReader(input)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			output, err := command.Output()
			if err != nil {
				t.Fatal(action, err, stderr.String())
			}
			return output
		}
		prepared := run("preview", input)
		var exact protocol.Command
		must(json.Unmarshal(prepared, &exact))
		if exact.RepairRevision != revision || exact.Action != "repair" || exact.Resource.Key() != resource.Key() || exact.Fence != 0 || exact.WriterGeneration != registered.WriterGeneration {
			t.Fatal("CLI repair preview lost exact identity", exact)
		}
		run("submit", prepared)
		run("submit", prepared)
		got = repairPoll()
		if len(got.Commands) != 1 || got.Commands[0].Fingerprint() != exact.Fingerprint() {
			t.Fatal("CLI repair queue replay diverged", got)
		}
		receipt = protocol.NewReceipt(got.Commands[0], "verified", "synthetic fixture repair")
		receipt.Observed = "present"
		must(store.AcceptReceipt(ctx, repairNode, receipt))
		retained, err := store.Job(ctx, exact.ID)
		must(err)
		if retained.State != "verified" || retained.Receipt == nil || !retained.Receipt.Equal(receipt) {
			t.Fatal("repair receipt not retained", retained)
		}
		items, err := store.ListResources(ctx, controller.BrowseQuery{Node: repairNode})
		must(err)
		if len(items.Items) != 1 || items.Items[0].CentralDesired == nil || items.Items[0].CentralDesired.OperationID != "cli-repair-create" {
			t.Fatal("repair changed desired intent", items)
		}
		t.Log("REPAIR_OWNER_CLI_PASS real PostgreSQL owner socket, executable exact preview/submit/replay, synthetic receipt and unchanged desired")

		// Reuse the real owner socket and enrolled fixture node. Native
		// effects are qualified separately on the dedicated two-VM lab.
		pm, gm := uint32(20), uint32(100)
		primary := protocol.Resource{Engine: "route", Instance: "cli-primary", Route: &protocol.RouteBinding{LinkID: "lnk_11111111111111111111111111111111", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &pm}}
		guard := protocol.Resource{Engine: "route", Instance: "cli-standby", Route: &protocol.RouteBinding{LinkID: "lnk_22222222222222222222222222222222", Source: "192.0.2.1", Destination: "192.0.2.2", Metric: &gm}}
		pollRoute := func() protocol.PollResult {
			got, err := store.Poll(ctx, repairNode, protocol.PollRequest{Version: protocol.Version, Node: repairNode, Epoch: epoch, WriterGeneration: registered.WriterGeneration, RouteTransition: true, ConfiguredAdapters: []string{"route"}})
			must(err)
			return got
		}
		for i, v := range []protocol.Resource{primary, guard} {
			must(store.Enqueue(ctx, protocol.Command{Version: protocol.Version, ID: fmt.Sprintf("cli-route-ensure-%d", i), Node: repairNode, Epoch: epoch, WriterGeneration: registered.WriterGeneration, Action: "ensure", Resource: v}, "fixture-owner"))
		}
		got = pollRoute()
		if len(got.Commands) != 2 {
			t.Fatal("route setup", got)
		}
		for _, c := range got.Commands {
			r := protocol.NewReceipt(c, "verified", "synthetic route fixture")
			r.Observed = "present"
			must(store.AcceptReceipt(ctx, repairNode, r))
		}
		plan := controller.RoutePlan{ID: "cli-route-plan", Directions: []controller.RoutePlanDirection{{Node: repairNode, PeerNode: "peer-fixture", Primary: primary, Standby: guard, Mode: "withdraw"}}}
		input, err = json.Marshal(plan)
		must(err)
		run("route-plan-prepare", input)
		run("route-plan-prepare", input)
		got = pollRoute()
		if len(got.Commands) != 1 || got.Commands[0].Action != protocol.RoutePrepareAction {
			t.Fatal("CLI preparation mutated or duplicated", got)
		}
		c := got.Commands[0]
		r := protocol.NewReceipt(c, "verified", "synthetic exact FIB preparation")
		r.Observed = "present"
		r.RouteTransition = &protocol.RouteTransitionResult{TargetRevision: protocol.Digest([]byte("primary")), GuardRevision: protocol.Digest([]byte("guard")), Selected: "target", SelectedDevice: "gre0"}
		must(store.AcceptReceipt(ctx, repairNode, r))
		readPlan := func() controller.RoutePlanView {
			t.Helper()
			b, err := exec.CommandContext(ctx, bin, "ops", "-socket", filepath.Join(root, "api.sock"), "-id", plan.ID, "route-plan").Output()
			must(err)
			var v controller.RoutePlanView
			must(json.Unmarshal(b, &v))
			return v
		}
		v := readPlan()
		if v.State != "prepared" || !protocol.ValidDigest(v.PreparationSHA256) || len(v.Effects) != 0 {
			t.Fatal("CLI preparation result", v)
		}
		input, err = json.Marshal(controller.RoutePlanSubmission{ID: plan.ID, PreparationSHA256: v.PreparationSHA256})
		must(err)
		run("route-plan-submit", input)
		run("route-plan-submit", input)
		got = pollRoute()
		if len(got.Commands) != 1 || got.Commands[0].Action != protocol.RouteSwitchAction || !protocol.MatchRoutePreparation(got.Commands[0], c, r, "remote") {
			t.Fatal("CLI exact switch admission", got)
		}
		effect := got.Commands[0]
		result := protocol.NewReceipt(effect, "verified", "synthetic FIB readback")
		result.Observed = "absent"
		result.RouteTransition = &protocol.RouteTransitionResult{TargetRevision: effect.RouteTransition.TargetRevision, GuardRevision: effect.RouteTransition.GuardRevision, Selected: "guard", SelectedDevice: "ipip0"}
		must(store.AcceptReceipt(ctx, repairNode, result))
		v = readPlan()
		if v.State != "local_selection_verified" || v.IntentState != "current_effects_match" || v.PayloadState != "unmeasured" || len(v.Effects) != 1 {
			t.Fatal("CLI conflated effect and payload", v)
		}
		// Cancel the fresh restore preparation before effect admission.
		plan.ID = "cli-route-canceled"
		plan.Directions[0].Mode = "restore"
		input, err = json.Marshal(plan)
		must(err)
		run("route-plan-prepare", input)
		got = pollRoute()
		if len(got.Commands) != 1 || got.Commands[0].Action != protocol.RoutePrepareAction {
			t.Fatal("cancel fixture preparation not dispatched", got)
		}
		c = got.Commands[0]
		r = protocol.NewReceipt(c, "verified", "synthetic restore preparation")
		r.Observed = "absent"
		r.RouteTransition = &protocol.RouteTransitionResult{TargetRevision: protocol.Digest([]byte("retired")), GuardRevision: protocol.Digest([]byte("guard")), Selected: "guard", SelectedDevice: "ipip0"}
		must(store.AcceptReceipt(ctx, repairNode, r))
		v = readPlan()
		reviewed := v.PreparationSHA256
		for i := 0; i < 2; i++ {
			b, err := exec.CommandContext(ctx, bin, "ops", "-socket", filepath.Join(root, "api.sock"), "-id", plan.ID, "route-plan-cancel").Output()
			must(err)
			must(json.Unmarshal(b, &v))
			if !v.CancellationRequested || v.PreparationSHA256 != reviewed || v.EffectResolution != "not_admitted" {
				t.Fatal("CLI cancel lost exact reviewed identity", v)
			}
		}
		input, err = json.Marshal(controller.RoutePlanSubmission{ID: plan.ID, PreparationSHA256: reviewed})
		must(err)
		canceledSubmit := exec.CommandContext(ctx, bin, "ops", "-socket", filepath.Join(root, "api.sock"), "route-plan-submit")
		canceledSubmit.Stdin = bytes.NewReader(input)
		if output, err := canceledSubmit.CombinedOutput(); err == nil {
			t.Fatal("CLI submitted canceled plan", string(output))
		}
		if len(pollRoute().Commands) != 0 {
			t.Fatal("canceled review admitted effects")
		}
		t.Log("ROUTE_PLAN_CANCEL_OWNER_CLI_PASS actual owner socket, idempotent cancellation before effect, unchanged review identity and no dispatch")
		t.Log("ROUTE_PLAN_OWNER_CLI_PASS actual owner socket, preparation/read/submit/replay, synthetic effect receipts and separate payload state")
	}
	{
		// Real owner Web form and signed preview, synthetic Agent receipts.
		lifeNode := "fixture-node-b"
		instance := protocol.Resource{Engine: "backhaul", Instance: "web-lifecycle", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
		readLife := func(id string) protocol.Command {
			t.Helper()
			poll, e := store.Poll(ctx, lifeNode, protocol.PollRequest{Version: protocol.Version, Node: lifeNode, Epoch: epoch, ConfiguredAdapters: []string{"backhaul"}, ResourceFeatures: protocol.ResourceFeatures()})
			must(e)
			for _, c := range poll.Commands {
				if c.ID == id {
					return c
				}
			}
			t.Fatalf("missing lifecycle dispatch %s", id)
			return protocol.Command{}
		}
		must(store.Enqueue(ctx, protocol.Command{ID: "web-life-create", Node: lifeNode, Resource: instance, Action: "ensure"}, "fixture-owner"))
		created := readLife("web-life-create")
		cr := protocol.NewReceipt(created, "verified", "synthetic native instance")
		cr.Observed = "present"
		must(store.AcceptReceipt(ctx, lifeNode, cr))
		lifeURL := "/connectivity?node=" + lifeNode + "&engine=backhaul"
		requirePanelText(t, p.get(lifeURL+"&lang=en", 200), "Inspect lifecycle")
		_, loc := p.post("/connectivity/inspect", url.Values{"id": {"web-life-inspect"}, "node": {lifeNode}, "resource": {instance.Key()}, "source": {"central"}, "operation": {created.ID}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {created.WriterGeneration}, "lifecycle": {"yes"}}, 303)
		inspection := readLife("web-life-inspect")
		ir := protocol.NewReceipt(inspection, "verified", "synthetic native activation")
		ir.Observed = "present"
		ir.DesiredLifecycle = protocol.InstanceActive
		ir.NativeLifecycle = protocol.InstanceActive
		ir.LifecycleRevision = protocol.Digest([]byte("web-owned"))
		ir.NativeInstanceIdentity = protocol.Digest([]byte("web-native"))
		ir.NativeInstanceRevision = protocol.Digest([]byte("web-rev"))
		must(store.AcceptReceipt(ctx, lifeNode, ir))
		body := p.get(loc+"?lang=en", 200)
		requirePanelText(t, body, "Instance lifecycle")
		requirePanelText(t, body, "web-life-inspect/lifecycle-preview")
		requirePanelText(t, body, "web-life-inspect/configuration-preview")
		values := nativeConfigurationFormValues(t, body, loc+"/configuration-preview")
		if id := values.Get("id"); !protocol.ValidID(id) || id == inspection.ID {
			t.Fatal("edit must use a fresh operation identity", id)
		}
		values.Set("tunnel", "127.0.0.1:19002")
		edit, _ := p.post(loc+"/configuration-preview?lang=en", values, 200)
		var reviewed protocol.Command
		must(json.Unmarshal([]byte(opsValue(t, edit, "prepared")), &reviewed))
		if reviewed.Action != protocol.NativeConfigurationAction || reviewed.ConfigurationApplication == nil || reviewed.ConfigurationApplication.Target.Backhaul.Tunnel != "127.0.0.1:19002" || reviewed.ConfigurationApplication.Target.Backhaul.Credential != instance.Backhaul.Credential {
			t.Fatal("edit did not retain selected native settings")
		}
		requirePanelText(t, edit, "Current retained configuration")
		requirePanelText(t, edit, "Proposed configuration")
		if _, e := store.Job(ctx, reviewed.ID); !errors.Is(e, pgx.ErrNoRows) {
			t.Fatal("preview queued configuration", e)
		}
		requirePanelText(t, p.get(loc+"?lang=fa", 200), "چرخه عمر نمونه")
		preview, _ := p.post(loc+"/lifecycle-preview", url.Values{"id": {"web-life-stop"}, "action": {"stop"}}, 200)
		var stopLife protocol.Command
		must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &stopLife))
		if stopLife.Action != "stop" || stopLife.InstanceLifecycle == nil || stopLife.InstanceLifecycle.NativeRevision != ir.NativeInstanceRevision {
			t.Fatal("preview lost exact native revision", stopLife)
		}
		_, loc = p.post("/operations/submit", url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}, 303)
		stopLife = readLife(stopLife.ID)
		stopped := protocol.NewReceipt(stopLife, "verified", "synthetic stopped native instance")
		stopped.Observed = "present"
		stopped.DesiredLifecycle = protocol.InstanceStopped
		stopped.NativeLifecycle = protocol.InstanceStopped
		stopped.LifecycleRevision = stopLife.InstanceLifecycle.Revision
		stopped.NativeInstanceIdentity = ir.NativeInstanceIdentity
		stopped.NativeInstanceRevision = protocol.Digest([]byte("web-stopped"))
		must(store.AcceptReceipt(ctx, lifeNode, stopped))
		requirePanelText(t, p.get(lifeURL+"&lang=en", 200), "Intentionally stopped")
		requirePanelText(t, p.get(loc+"?lang=en", 200), "Intentionally stopped")
		// Exercise the full signed owner HTTP lifecycle on current
		// retained state rather than treating stop alone as acceptance.
		// Agent receipts here remain explicitly synthetic.
		inspectCurrent := func(id string, prior protocol.Command, desired, native string) (protocol.Command, protocol.Receipt) {
			t.Helper()
			p.post("/connectivity/inspect", url.Values{"id": {id}, "node": {lifeNode}, "resource": {instance.Key()}, "source": {"central"}, "operation": {prior.ID}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {created.WriterGeneration}, "lifecycle": {"yes"}}, 303)
			c := readLife(id)
			if c.Action != "inspect" || c.InstanceLifecycle == nil || c.Resource.Key() != instance.Key() {
				t.Fatal("wrong exact lifecycle inspection", c)
			}
			r := protocol.NewReceipt(c, "verified", "synthetic current lifecycle observation")
			r.Observed, r.DesiredLifecycle, r.NativeLifecycle = "present", desired, native
			r.LifecycleRevision = protocol.Digest([]byte(prior.ID + "-ownership"))
			r.NativeInstanceIdentity = ir.NativeInstanceIdentity
			r.NativeInstanceRevision = protocol.Digest([]byte(prior.ID + "-native"))
			must(store.AcceptReceipt(ctx, lifeNode, r))
			return c, r
		}
		step := func(inspect protocol.Command, r protocol.Receipt, id, action, desired, native string) protocol.Command {
			t.Helper()
			preview, _ := p.post("/operations/"+inspect.ID+"/lifecycle-preview", url.Values{"id": {id}, "action": {action}}, 200)
			var c protocol.Command
			must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &c))
			if c.ID != id || c.Action != action || c.Resource.Key() != instance.Key() ||
				c.InstanceLifecycle == nil || c.InstanceLifecycle.NativeIdentity != r.NativeInstanceIdentity ||
				c.InstanceLifecycle.NativeRevision != r.NativeInstanceRevision || c.InstanceLifecycle.Revision != r.LifecycleRevision {
				t.Fatal("signed lifecycle preview changed exact selection", c)
			}
			data := url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}
			p.post("/operations/submit", data, 303)
			p.post("/operations/submit", data, 303)
			got := readLife(id)
			if got.Fingerprint() != c.Fingerprint() {
				t.Fatal("submitted lifecycle differs from signed preview")
			}
			effect := protocol.NewReceipt(got, "verified", "synthetic exact lifecycle effect")
			effect.Observed, effect.DesiredLifecycle, effect.NativeLifecycle = "present", desired, native
			effect.LifecycleRevision, effect.NativeInstanceIdentity, effect.NativeInstanceRevision = r.LifecycleRevision, r.NativeInstanceIdentity, r.NativeInstanceRevision
			if action == "start" || action == "restart" || action == "stop" {
				effect.NativeInstanceRevision = protocol.Digest([]byte(id + "-effect"))
			}
			must(store.AcceptReceipt(ctx, lifeNode, effect))
			page, e := store.ListResources(ctx, controller.BrowseQuery{Node: lifeNode, Search: instance.Key(), Engine: "backhaul"})
			must(e)
			if len(page.Items) != 1 || page.Items[0].CentralDesired == nil {
				t.Fatal("missing exact central lifecycle projection", page)
			}
			snapshot := page.Items[0].CentralDesired
			if snapshot.OperationID != id || snapshot.DesiredLifecycle != desired || snapshot.NativeLifecycle != native ||
				snapshot.Present != (desired != protocol.InstanceDetached) {
				t.Fatal("wrong central lifecycle projection", snapshot)
			}
			return got
		}
		inspection, ir = inspectCurrent("web-life-inspect-stopped", stopLife, protocol.InstanceStopped, protocol.InstanceStopped)
		detached := step(inspection, ir, "web-life-detach", "detach", protocol.InstanceDetached, protocol.InstanceStopped)
		inspection, ir = inspectCurrent("web-life-inspect-detached", detached, protocol.InstanceDetached, protocol.InstanceStopped)
		adopted := step(inspection, ir, "web-life-adopt", "adopt", protocol.InstanceStopped, protocol.InstanceStopped)
		inspection, ir = inspectCurrent("web-life-inspect-adopted", adopted, protocol.InstanceStopped, protocol.InstanceStopped)
		started := step(inspection, ir, "web-life-start", "start", protocol.InstanceActive, protocol.InstanceActive)
		inspection, ir = inspectCurrent("web-life-inspect-active", started, protocol.InstanceActive, protocol.InstanceActive)
		restarted := step(inspection, ir, "web-life-restart", "restart", protocol.InstanceActive, protocol.InstanceActive)
		inspection, ir = inspectCurrent("web-life-inspect-restarted", restarted, protocol.InstanceActive, protocol.InstanceActive)
		stoppedAgain := step(inspection, ir, "web-life-stop-again", "stop", protocol.InstanceStopped, protocol.InstanceStopped)
		inspection, ir = inspectCurrent("web-life-inspect-final", stoppedAgain, protocol.InstanceStopped, protocol.InstanceStopped)
		t.Log("INSTANCE_LIFECYCLE_OWNER_WEB_PASS exact selected inspection, bilingual state, signed preview/submit/replay, stop/detach/adopt/start/restart and durable projections; synthetic native receipts")
		if os.Getenv("NODRIX_LIFECYCLE_BROWSER") == "1" {
			// The actual browser exercises current stopped and historical
			// inspection pages, and submits precisely one selected start.
			marker := filepath.Join(root, "lifecycle-browser-done")
			t.Logf("LIFECYCLE_BROWSER_READY url=%s marker=%s", p.server.URL, marker)
			var browserResult struct {
				Canceled  string `json:"canceled"`
				Submitted string `json:"submitted"`
			}
			for {
				if raw, e := os.ReadFile(marker); e == nil {
					must(json.Unmarshal(raw, &browserResult))
					break
				} else if !errors.Is(e, os.ErrNotExist) {
					t.Fatal(e)
				}
				select {
				case <-ctx.Done():
					t.Fatal("lifecycle browser qualification did not finish")
				case <-time.After(200 * time.Millisecond):
				}
			}
			// Navigation away from the preview must not admit a command.
			if !protocol.ValidID(browserResult.Canceled) || !protocol.ValidID(browserResult.Submitted) || browserResult.Canceled == browserResult.Submitted {
				t.Fatal("invalid browser fixture result")
			}
			if _, e := store.Job(ctx, browserResult.Canceled); !errors.Is(e, pgx.ErrNoRows) {
				t.Fatal("canceled preview entered durable queue or unavailable read", e)
			}
			job, e := store.Job(ctx, browserResult.Submitted)
			must(e)
			expected, e := protocol.InstanceActionFromInspection(inspection, ir, browserResult.Submitted, "start")
			must(e)
			expected.Actor = job.Command.Actor
			if job.State != "queued" || job.Command.Fingerprint() != expected.Fingerprint() {
				t.Fatal("browser submitted different selection", job)
			}
			t.Log("INSTANCE_LIFECYCLE_BROWSER_ADMISSION_PASS actual signed browser confirmation, canceled preview absent, exact queued start; no native effect")
		}
	}
	testPanelConnectionRuntime(t, ctx, p, store, epoch)
	testPanelConnectionPlanning(t, ctx, p, store, epoch)
	if os.Getenv("NODRIX_OPS_BROWSER") == "1" {
		// Private loopback fixture only. Browser job controls the stop marker.
		t.Logf("BROWSER_FIXTURE_READY url=%s marker=%s", p.server.URL, filepath.Join(root, "browser-done"))
		for {
			if _, e := os.Stat(filepath.Join(root, "browser-done")); e == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("browser qualification did not finish")
			case <-time.After(200 * time.Millisecond):
			}
		}
	}
}
