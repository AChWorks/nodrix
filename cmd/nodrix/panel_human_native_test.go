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
		out, err := store.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"backhaul"}, ResourceFeatures: protocol.ResourceFeatures(), NativeRepair: true})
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
}
