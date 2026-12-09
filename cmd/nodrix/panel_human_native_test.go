package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Real private Controller store and independent human cookie jars; only
// synthetic retained receipts, no Agent or engine/native network effects.
func testHumanNativeMember(t *testing.T, ctx context.Context, store *controller.Store, login func(string) *panelTestClient, setGrants func(string, []controller.AccessGrant)) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const node = "fixture-human-native"
	const epoch = "human-panel-fixture"
	const account = "operator-native-member"
	const otherAccount = "operator-native-other"
	r := protocol.Resource{Engine: "backhaul", Instance: "native-fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	secret := strings.Repeat("private-native-fixture-", 3)
	cert := protocol.Digest([]byte(node))
	must(store.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
	inv, err := store.Inventory(ctx, node)
	must(err)
	_, err = store.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
	must(err)
	poll := func(id string) protocol.Command {
		t.Helper()
		out, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"backhaul", "stl", "route"}, ResourceFeatures: protocol.ResourceFeatures(), NativeRepair: true})
		must(err)
		for _, c := range out.Commands {
			if c.ID == id {
				return c
			}
		}
		t.Fatal("missing dispatched synthetic command", id)
		return protocol.Command{}
	}
	const retained = "human-native-retained"
	must(store.Enqueue(ctx, protocol.Command{ID: retained, Node: node, Action: "ensure", Resource: r}, "fixture-owner"))
	c := poll(retained)
	receipt := protocol.NewReceipt(c, "verified", "synthetic retained fixture")
	receipt.Observed = "present"
	must(store.AcceptReceipt(ctx, node, receipt))
	grants := []controller.AccessGrant{
		{Operation: "resources", Node: node, Resource: r.Key()},
		{Operation: "inspect", Node: node, Resource: r.Key()},
		{Operation: "job", Node: node, Resource: r.Key()},
		{Operation: "instance_lifecycle_preview", Node: node, Resource: r.Key(), Action: "stop"},
		{Operation: "operation_submit", Node: node, Resource: r.Key(), Action: "stop"},
	}
	// Repair uses the retained selection and explicit observed revision,
	// without an unrelated read, diagnosis or lifecycle grant.
	repairGrants := []controller.AccessGrant{
		{Operation: "operation_preview", Node: node, Resource: r.Key(), Action: "repair"},
		{Operation: "operation_submit", Node: node, Resource: r.Key(), Action: "repair"},
	}
	const repairAccount = "operator-native-repair"
	setGrants(repairAccount, repairGrants)
	repairer := login(repairAccount)
	const repairID = "human-native-repair"
	revision := protocol.Digest([]byte("synthetic-repair-revision"))
	repairForm := url.Values{"id": {repairID}, "node": {node}, "resource": {r.Key()}, "source": {"central"}, "operation": {retained}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}, "repair_revision": {revision}}
	repairer.get("/human/resources", 403)
	repairer.get("/human/jobs/"+retained, 403)
	repairPreview, _ := repairer.post("/human/jobs/repair-preview?lang=en", repairForm, 200)
	repairConfirm := humanConnectionConfirmValues(t, repairPreview)
	var repaired protocol.Command
	must(json.Unmarshal([]byte(repairConfirm.Get("prepared")), &repaired))
	if repaired.ID != repairID || repaired.Action != "repair" || repaired.RepairRevision != revision || repaired.Resource.Key() != r.Key() {
		t.Fatal("repair preview lost exact selection")
	}
	if _, err := store.Job(ctx, repairID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("repair preview admitted a job", err)
	}
	repairer.post("/human/jobs/submit", repairConfirm, 200)
	repaired = poll(repairID)
	rr := protocol.NewReceipt(repaired, "verified", "synthetic native repair")
	rr.Observed = "present"
	must(store.AcceptReceipt(ctx, node, rr))
	// Repair is not a new desired ownership intent.
	page, err := store.ListResources(ctx, controller.BrowseQuery{Node: node})
	must(err)
	if len(page.Items) != 1 || page.Items[0].CentralDesired == nil || page.Items[0].CentralDesired.OperationID != retained {
		t.Fatal("repair rewrote managed ownership")
	}
	t.Log("HUMAN_EXPLICIT_SELECTED_REPAIR_PASS")
	setGrants(account, grants)
	setGrants(otherAccount, grants[:1])
	p, other := login(account), login(otherAccount)
	body := p.get("/human/resources?node="+node+"&lang=en", 200)
	requirePanelText(t, body, `action="/human/resources/inspect"`)
	requirePanelText(t, body, `name="lifecycle" value="yes"`)
	excludeConnectionText(t, other.get("/human/resources?node="+node, 200), `action="/human/resources/inspect"`)
	const inspection = "human-native-inspection"
	form := url.Values{"id": {inspection}, "node": {node}, "resource": {r.Key()}, "source": {"central"}, "operation": {retained}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}, "lifecycle": {"yes"}}
	other.post("/human/resources/inspect", form, 403)
	other.post("/human/jobs/repair-preview", repairForm, 403)
	if _, err := store.Job(ctx, inspection); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("denied inspection was admitted", err)
	}
	p.post("/human/resources/inspect", form, 303)
	c = poll(inspection)
	if c.InstanceLifecycle == nil || c.Actor != "human:"+account {
		t.Fatal("inspection scope/identity changed")
	}
	receipt = protocol.NewReceipt(c, "verified", "synthetic native observation")
	receipt.Observed, receipt.DesiredLifecycle, receipt.NativeLifecycle = "present", "active", "active"
	receipt.LifecycleRevision = protocol.Digest([]byte("fixture-lifecycle"))
	receipt.NativeInstanceIdentity = protocol.Digest([]byte("fixture-instance"))
	receipt.NativeInstanceRevision = protocol.Digest([]byte("fixture-config"))
	must(store.AcceptReceipt(ctx, node, receipt))
	body = p.get("/human/jobs/"+inspection+"?lang=en", 200)
	requirePanelText(t, body, `action="/human/jobs/`+inspection+`/lifecycle-preview"`)
	requirePanelText(t, body, `value="stop"`)
	excludeConnectionText(t, body, `value="start"`, `value="restart"`, `value="detach"`, `action="/operations/`)
	excludeConnectionText(t, body, "configuration-preview")
	configurationGrants := append(append([]controller.AccessGrant{}, grants...), controller.AccessGrant{Operation: "operation_preview", Node: node, Resource: r.Key(), Action: protocol.NativeConfigurationAction}, controller.AccessGrant{Operation: "operation_submit", Node: node, Resource: r.Key(), Action: protocol.NativeConfigurationAction})
	setGrants(account, configurationGrants)
	editURL := "/human/jobs/" + inspection + "/configuration-preview?lang=en"
	requirePanelText(t, p.get("/human/jobs/"+inspection+"?lang=en", 200), "configuration-preview")
	edited, _ := p.post(editURL, url.Values{"id": {"human-configuration-review"}, "tunnel": {"127.0.0.1:19003"}}, 200)
	var selected protocol.Command
	must(json.Unmarshal([]byte(opsValue(t, edited, "prepared")), &selected))
	if selected.Action != protocol.NativeConfigurationAction || selected.ConfigurationApplication == nil || selected.ConfigurationApplication.Target.Backhaul.Tunnel != "127.0.0.1:19003" {
		t.Fatal("human configuration selection changed")
	}
	requirePanelText(t, edited, "Proposed configuration")
	if _, err := store.Job(ctx, selected.ID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("configuration preview admitted", err)
	}
	setGrants(account, grants)
	deniedConfig, _ := p.post(editURL, url.Values{"id": {"human-configuration-denied"}, "tunnel": {"127.0.0.1:19004"}}, 403)
	excludeConnectionText(t, deniedConfig, `name="prepared"`)
	const stop = "human-native-stop"
	endpoint := "/human/jobs/" + inspection + "/lifecycle-preview"
	p.post(endpoint, url.Values{"id": {stop}, "action": {"start"}}, 403)
	preview, _ := p.post(endpoint+"?lang=en", url.Values{"id": {stop}, "action": {"stop"}}, 200)
	review := humanConnectionConfirmValues(t, preview)
	var prepared protocol.Command
	must(json.Unmarshal([]byte(review.Get("prepared")), &prepared))
	if prepared.ID != stop || prepared.Action != "stop" || prepared.InstanceLifecycle == nil || prepared.InstanceLifecycle.Revision != receipt.LifecycleRevision {
		t.Fatal("preview lost exact selection")
	}
	translated, _ := p.post("/human/catalog-language?lang=fa", humanCatalogViewValues(t, preview), 200)
	requirePanelText(t, translated, `lang="fa" dir="rtl"`)
	requirePanelText(t, translated, `action="/human/jobs/submit"`)
	if opsValue(t, translated, "prepared") != review.Get("prepared") {
		t.Fatal("language changed prepared command")
	}
	other.post("/human/jobs/submit", review, 422)
	p.post("/human/jobs/submit", url.Values{"prepared": {review.Get("prepared") + " "}, "signature": review["signature"], "review_revision": review["review_revision"], "confirm": {"yes"}}, 422)
	p.post("/human/jobs/submit", url.Values{"prepared": review["prepared"], "signature": review["signature"], "review_revision": review["review_revision"]}, 422)
	if _, err := store.Job(ctx, stop); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("preview or invalid submit admitted", err)
	}
	setGrants(account, grants[:4])
	denied, _ := p.post("/human/jobs/submit", review, 403)
	excludeConnectionText(t, denied, `name="prepared"`, stop)
	if _, err := store.Job(ctx, stop); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("revoked submit admitted", err)
	}
	// Exact review may still be submitted if current authority grants it;
	// no job-read or preview grant is added as an admission prerequisite.
	setGrants(account, grants[4:])
	admitted, _ := p.post("/human/jobs/submit?lang=en", review, 200)
	requirePanelText(t, admitted, "Operation queued")
	requirePanelText(t, admitted, stop)
	job, err := store.Job(ctx, stop)
	must(err)
	if job.Command.Fingerprint() != prepared.Fingerprint() {
		t.Fatal("admission differs from signed review")
	}
	p.post("/human/jobs/submit", review, 200)
	t.Log("HUMAN_NATIVE_MEMBER_INSPECT_LIFECYCLE_PASS")
	// Exercise one independent native STL edit; no synthetic replacement
	// of the resource and no unrelated grant is required.
	link := protocol.Resource{Engine: "stl", Instance: "lnk_44444444444444444444444444444444", Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: "198.18.10.1/30", Peer: "198.18.10.2/30"}}
	const linkRetained = "human-native-stl-retained"
	must(store.Enqueue(ctx, protocol.Command{ID: linkRetained, Node: node, Action: "ensure", Resource: link}, "fixture-owner"))
	linkCreate := poll(linkRetained)
	lr := protocol.NewReceipt(linkCreate, "verified", "synthetic native link")
	lr.Observed = "present"
	must(store.AcceptReceipt(ctx, node, lr))

	// A route has an independently authorized attachment. Admission
	// and complete Job readback deliberately have different grants.
	metric := uint32(20)
	route := protocol.Resource{Engine: "route", Instance: "native-route-fixture", Route: &protocol.RouteBinding{LinkID: link.Instance, Source: "192.0.2.10", Destination: "192.0.2.11", Metric: &metric}}
	const routeRetained = "human-native-route-retained"
	must(store.Enqueue(ctx, protocol.Command{ID: routeRetained, Node: node, Action: "ensure", Resource: route}, "fixture-owner"))
	routeCreate := poll(routeRetained)
	routeReceipt := protocol.NewReceipt(routeCreate, "verified", "synthetic retained route")
	routeReceipt.Observed = "present"
	must(store.AcceptReceipt(ctx, node, routeReceipt))

	const routeAccount = "operator-native-route-inspection"
	routeGrants := []controller.AccessGrant{
		{Operation: "resources", Node: node, Resource: route.Key()},
		{Operation: "inspect", Node: node, Resource: route.Key()},
		{Operation: "inspect", Node: node, Resource: link.Key()},
		{Operation: "job", Node: node, Resource: route.Key()},
	}
	setGrants(routeAccount, routeGrants)
	routeReader := login(routeAccount)
	requirePanelText(t, routeReader.get("/human/resources?node="+node+"&lang=en", 200), `action="/human/resources/inspect"`)
	const routeInspection = "human-native-route-inspection"
	routeForm := url.Values{"id": {routeInspection}, "node": {node}, "resource": {route.Key()}, "source": {"central"}, "operation": {routeRetained}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}}
	accepted, location := routeReader.post("/human/resources/inspect?lang=en", routeForm, 200)
	if location != "" {
		t.Fatal("incomplete Job read authority redirected after admission", location)
	}
	requirePanelText(t, accepted, "Operation queued")
	requirePanelText(t, accepted, routeInspection)
	excludeConnectionText(t, accepted, link.Instance)
	routeReader.get("/human/jobs/"+routeInspection, 403)
	checkRouteInspection := func(id string) {
		t.Helper()
		recorded, err := store.Job(ctx, id)
		must(err)
		if recorded.State != "queued" || recorded.Command.ID != id || recorded.Command.Action != "inspect" || recorded.Command.Actor != "human:"+routeAccount || recorded.Command.Resource.Key() != route.Key() || recorded.Command.Resource.Route == nil || recorded.Command.Resource.Route.Attachment().Key() != link.Key() {
			t.Fatal("admitted inspection identity or scope changed")
		}
		dispatched := poll(id)
		if dispatched.Fingerprint() != recorded.Command.Fingerprint() {
			t.Fatal("dispatch differs from admitted inspection")
		}
		result := protocol.NewReceipt(dispatched, "verified", "synthetic route inspection")
		result.Observed = "present"
		must(store.AcceptReceipt(ctx, node, result))
	}
	checkRouteInspection(routeInspection)

	// The same existing operation redirects when the complete Job read
	// grant is available. Adding read authority does not change admission.
	setGrants(routeAccount, append(routeGrants, controller.AccessGrant{Operation: "job", Node: node, Resource: link.Key()}))
	const routeReadable = "human-native-route-readable"
	routeForm.Set("id", routeReadable)
	_, location = routeReader.post("/human/resources/inspect?lang=en", routeForm, 303)
	if location != "/human/jobs/"+routeReadable {
		t.Fatal("authorized detail redirect changed", location)
	}
	detail := routeReader.get(location+"?lang=en", 200)
	requirePanelText(t, detail, "Operation queued")
	requirePanelText(t, detail, routeReadable)
	checkRouteInspection(routeReadable)
	// Inspection does not replace the retained managed route.
	routes, err := store.ListResources(ctx, controller.BrowseQuery{Node: node, Engine: "route"})
	must(err)
	if len(routes.Items) != 1 || routes.Items[0].CentralDesired == nil || routes.Items[0].CentralDesired.OperationID != routeRetained {
		t.Fatal("route inspection rewrote managed ownership")
	}
	t.Log("HUMAN_NATIVE_ADMISSION_DEPENDENT_READBACK_PASS")

	const tuneAccount = "operator-native-tune"
	tuneGrants := []controller.AccessGrant{
		{Operation: "inspect", Node: node, Resource: link.Key()},
		{Operation: "job", Node: node, Resource: link.Key()},
		{Operation: "operation_preview", Node: node, Resource: link.Key(), Action: protocol.STLTuneAction},
		{Operation: "operation_submit", Node: node, Resource: link.Key(), Action: protocol.STLTuneAction},
	}
	setGrants(tuneAccount, tuneGrants)
	tuner := login(tuneAccount)
	const linkInspection = "human-native-stl-inspection"
	tuner.post("/human/resources/inspect", url.Values{"id": {linkInspection}, "node": {node}, "resource": {link.Key()}, "source": {"central"}, "operation": {linkRetained}, "fence": {"0"}, "epoch": {epoch}, "writer_generation": {inv.WriterGeneration}, "lifecycle": {"yes"}}, 303)
	linkRead := poll(linkInspection)
	lr = protocol.NewReceipt(linkRead, "verified", "synthetic selected STL observation")
	lr.Observed, lr.DesiredLifecycle, lr.NativeLifecycle = "present", "active", "active"
	lr.LifecycleRevision = protocol.Digest([]byte("stl-lifecycle"))
	lr.NativeInstanceIdentity = protocol.Digest([]byte("stl-instance"))
	lr.NativeInstanceRevision = protocol.Digest([]byte("stl-config"))
	must(store.AcceptReceipt(ctx, node, lr))
	tuneEndpoint := "/human/jobs/" + linkInspection + "/tuning-preview"
	requirePanelText(t, tuner.get("/human/jobs/"+linkInspection+"?lang=en", 200), `action="`+tuneEndpoint+`"`)
	const tuneID = "human-native-stl-queue"
	const dependent = "lnk_55555555555555555555555555555555"
	tuneForm := url.Values{"id": {tuneID}, "setting": {"tx_queue"}, "queue_mode": {"managed"}, "queue_packets": {"0"}, "allow_dependent": {"yes"}, "expected_dependents": {dependent}}
	// Explicit dependent effect cannot borrow the primary member grant.
	tuner.post(tuneEndpoint, tuneForm, 403)
	dependentGrants := append(append([]controller.AccessGrant{}, tuneGrants...), controller.AccessGrant{Operation: "operation_preview", Node: node, Resource: "stl:" + dependent, Action: protocol.STLTuneAction})
	setGrants(tuneAccount, dependentGrants)
	tuned, _ := tuner.post(tuneEndpoint+"?lang=en", tuneForm, 200)
	tuneConfirm := humanConnectionConfirmValues(t, tuned)
	var tuneCommand protocol.Command
	must(json.Unmarshal([]byte(tuneConfirm.Get("prepared")), &tuneCommand))
	if tuneCommand.Action != protocol.STLTuneAction || tuneCommand.STLTuning == nil || tuneCommand.STLTuning.TXQueue == nil || !tuneCommand.STLTuning.TXQueue.Managed || tuneCommand.STLTuning.TXQueue.Packets != 0 || tuneCommand.STLTuning.Selection.NativeRevision != lr.NativeInstanceRevision {
		t.Fatal("native tuning lost exact setting or selected revision")
	}
	tuner.post("/human/jobs/submit", tuneConfirm, 403)
	if _, err := store.Job(ctx, tuneID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("unauthorized dependent tuning admitted", err)
	}
	// Use the same primary operation, without any dependent effect.
	tuneForm.Del("allow_dependent")
	tuneForm.Del("expected_dependents")
	tuned, _ = tuner.post(tuneEndpoint, tuneForm, 200)
	tuneConfirm = humanConnectionConfirmValues(t, tuned)
	tuner.post("/human/jobs/submit", tuneConfirm, 303)
	tuneCommand = poll(tuneID)
	if tuneCommand.STLTuning == nil || tuneCommand.STLTuning.AllowDependent || len(tuneCommand.STLTuning.ExpectedDependents) != 0 || tuneCommand.Resource.Key() != link.Key() {
		t.Fatal("native tuning changed independent effect")
	}
	t.Log("HUMAN_NATIVE_STL_TUNING_SCOPE_PASS")

}
