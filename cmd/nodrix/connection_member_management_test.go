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
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Reuse the native editor's actual disposable PostgreSQL + Owner Unix
// listener. The separate group is a retained association of two native
// members, with synthetic receipts; no installed native effects.
func testConnectionMemberManagement(t *testing.T, ctx context.Context, s *controller.Store, epoch, socket string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(diagnostic.Describe(err))
		}
	}
	nodes := []string{"member-a", "member-b"}
	resource := protocol.Resource{Engine: "backhaul", Instance: "member-managed", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:24710", Credential: "fixture-material"}}
	var members []controller.InspectSelection
	var pollRequests []protocol.PollRequest
	for _, node := range nodes {
		secret := strings.Repeat("fixture-member-", 4)
		cert := protocol.Digest([]byte(node))
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}))
		inv, err := s.Inventory(ctx, node)
		must(err)
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, Secret: secret})
		must(err)
		req := protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: epoch, WriterGeneration: inv.WriterGeneration, ConfiguredAdapters: []string{"backhaul"}, ResourceFeatures: protocol.ResourceFeatures()}
		pollRequests = append(pollRequests, req)
		id := node + "-created"
		must(s.Enqueue(ctx, protocol.Command{ID: id, Node: node, Resource: resource, Action: "ensure"}, "fixture-owner"))
		result, err := s.Poll(ctx, node, req)
		must(err)
		if len(result.Commands) != 1 || result.Commands[0].ID != id {
			t.Fatal("missing fixture create", result)
		}
		cmd := result.Commands[0]
		r := protocol.NewReceipt(cmd, "verified", "synthetic native creation")
		r.Observed = "present"
		must(s.AcceptReceipt(ctx, node, r))
		members = append(members, controller.InspectSelection{Node: node, Resource: resource.Key(), Source: "central", OperationID: id, Fence: cmd.Fence, Epoch: epoch, WriterGeneration: inv.WriterGeneration})
	}
	groupID := "fixture-member-management"
	sel := controller.ConnectionSelection{Kind: "group", ID: groupID}
	original := controller.ConnectionDocument{Name: "Member management", Pair: &controller.CreationPair{NodeA: nodes[0], NodeB: nodes[1]}, Members: members}
	_, err := s.SaveConnection(ctx, controller.ConnectionChange{ID: groupID, CatalogEdit: controller.CatalogEdit{WriterGeneration: members[0].WriterGeneration}, ConnectionDocument: original}, "fixture-owner")
	must(err)
	detail := func() controller.ConnectionDetail {
		t.Helper()
		d, e := s.ReadConnectionDetail(ctx, sel)
		must(e)
		if len(d.Evidence.Members) != 2 {
			t.Fatal(d)
		}
		return d
	}
	poll := func(index int, id string) protocol.Command {
		t.Helper()
		r, e := s.Poll(ctx, nodes[index], pollRequests[index])
		must(e)
		if len(r.Commands) != 1 || r.Commands[0].ID != id {
			t.Fatal("unexpected effect", id, r.Commands)
		}
		return r.Commands[0]
	}
	receipt := func(cmd protocol.Command, desired string) protocol.Receipt {
		r := protocol.NewReceipt(cmd, "verified", "synthetic exact native observation")
		r.Observed = "present"
		r.DesiredLifecycle = desired
		r.NativeLifecycle = desired
		r.LifecycleRevision = protocol.Digest([]byte(cmd.Node + "-owned"))
		r.NativeInstanceIdentity = protocol.Digest([]byte(cmd.Node + "-native"))
		r.NativeInstanceRevision = protocol.Digest([]byte(cmd.ID + "-native-revision"))
		must(s.AcceptReceipt(ctx, cmd.Node, r))
		return r
	}
	checkOriginal := func(d controller.ConnectionDetail) {
		t.Helper()
		if d.Group == nil || d.Group.Revision != 1 || d.Group.Members[0] != members[0] || d.Group.Members[1] != members[1] || d.Evidence.Members[1].Current == nil || d.Evidence.Members[1].Current.Selection != members[1] || d.Evidence.Members[1].Inspection != nil {
			t.Fatal("connection identity or unaffected sibling changed", d)
		}
	}
	panelCfg := panelTestConfig(t, t.TempDir())
	owner := openPanelTestClient(t, ctx, panelCfg, &backupManager{store: s}, "")
	owner.login()
	path := connectionURL("group", groupID)
	section := func(raw []byte, index int) []byte {
		t.Helper()
		articles := regexp.MustCompile(`(?s)<article class="record" data-connection-member>.*?</article>`).FindAll(raw, -1)
		if len(articles) != 2 {
			t.Fatal("missing exact member sections")
		}
		return articles[index]
	}
	current := func(raw []byte) []byte {
		t.Helper()
		return bytes.SplitN(raw, []byte("<details data-historical-member>"), 2)[0]
	}
	form := func(raw []byte) url.Values {
		v := url.Values{"lifecycle": {"yes"}}
		for _, key := range []string{"id", "node", "resource", "fence", "epoch", "writer_generation", "source", "operation"} {
			v.Set(key, opsValue(t, raw, key))
		}
		return v
	}
	run := func(input string) string {
		t.Helper()
		var out bytes.Buffer
		c := operatorConsole{ctx: ctx, in: bufio.NewReader(strings.NewReader(input)), out: &out, lang: "en", role: "controller", socket: socket}
		must(c.guidedConnectionDetail())
		return out.String()
	}
	initial := detail()
	checkOriginal(initial)
	if initial.Evidence.Members[0].Inspection != nil {
		t.Fatal("invented inspection")
	}
	a := section(owner.get(path+"?lang=en", 200), 0)
	requirePanelText(t, a, "Inspect for edit / lifecycle")
	requirePanelText(t, a, "/connectivity/diagnosis?")
	v := form(a)
	if v.Get("operation") != members[0].OperationID {
		t.Fatal("incorrect initial form", v)
	}
	_, location := owner.post("/connectivity/inspect", v, 303)
	id := v.Get("id")
	if location != "/operations/"+id {
		t.Fatal(location)
	}
	d := detail()
	if d.Evidence.Members[0].Inspection == nil || d.Evidence.Members[0].Inspection.ID != id || d.Evidence.Members[0].Inspection.State != "queued" {
		t.Fatal("pending inspection not resumable", d)
	}
	requirePanelText(t, section(owner.get(path, 200), 0), location)
	before, err := s.ListJobs(ctx, controller.BrowseQuery{Node: nodes[0]})
	must(err)
	out := run("group\n" + groupID + "\nmanage\n1\nresume\n")
	if !strings.Contains(out, id) || !strings.Contains(out, "queued") {
		t.Fatal("pending result not retained", out)
	}
	after, err := s.ListJobs(ctx, controller.BrowseQuery{Node: nodes[0]})
	must(err)
	if len(before.Items) != len(after.Items) {
		t.Fatal("resume queued an additional job")
	}
	first := poll(0, id)
	observed := receipt(first, protocol.InstanceActive)
	d = detail()
	if d.Evidence.Members[0].Inspection == nil || d.Evidence.Members[0].Inspection.State != "verified" || d.Evidence.Members[0].Inspection.FinishedAt == nil {
		t.Fatal("verified inspection missing", d)
	}
	requirePanelText(t, section(owner.get(path+"?lang=fa", 200), 0), location)
	requirePanelText(t, owner.get(location+"?lang=en", 200), "configuration-preview")

	// Independent Job grant is not conferred by connection-detail. A
	// current grant edit removes only the advisory inspection link.
	grants := []controller.AccessGrant{{Operation: "connection_detail", Node: nodes[0], Resource: resource.Key()}, {Operation: "connection_detail", Node: nodes[1], Resource: resource.Key()}, {Operation: "inspect", Node: nodes[0], Resource: resource.Key()}}
	makeAccount := func(id, revision string, gs []controller.AccessGrant) controller.HumanAccount {
		v := controller.HumanAccountChange{HumanAccount: controller.HumanAccount{ID: id, Revision: diagnostic.NewRequestID(), Enabled: true, Grants: gs}, ExpectedRevision: revision}
		if revision == "" {
			v.PasswordHash = panelCfg.PasswordHash
		}
		a, e := s.SaveHumanAccount(ctx, v, "fixture-owner")
		must(e)
		return a
	}
	scoped := append(append([]controller.AccessGrant{}, grants...), controller.AccessGrant{Operation: "job", Node: nodes[0], Resource: resource.Key()})
	user := makeAccount("member-job-reader", "", scoped)
	makeAccount("member-detail-reader", "", grants)
	login := func(name string) *panelTestClient {
		p := panelClientAt(t, owner.server)
		p.post("/login", url.Values{"owner": {name}, "password": {panelTestPassword}}, 303)
		return p
	}
	reader, restricted := login(user.ID), login("member-detail-reader")
	humanPath := connectionLink(true, "group", groupID)
	requirePanelText(t, section(reader.get(humanPath+"?lang=en", 200), 0), "/human/jobs/"+id)
	raw := restricted.get(humanPath, 200)
	excludeConnectionText(t, raw, "/human/jobs/"+id)
	requirePanelText(t, section(raw, 0), "/human/resources/inspect")
	excludeConnectionText(t, section(raw, 1), "/human/resources/inspect")
	restricted.get("/human/jobs/"+id, 403)
	reader.get("/human/jobs/"+id, 200)
	makeAccount(user.ID, user.Revision, grants)
	excludeConnectionText(t, reader.get(humanPath, 200), "/human/jobs/"+id)
	reader.get("/human/jobs/"+id, 403)

	// Resume from the actual connection TUI, not a copied inspection ID.
	// Existing editor preserves the exact member, token, role and active
	// state; confirmation still submits the ordinary prepared command.
	destination := filepath.Join(t.TempDir(), "prepared")
	out = run("group\n" + groupID + "\nmanage\n1\nresume\nedit\n127.0.0.1:24711\n" + destination + "\nyes\n")
	preparedRaw, err := os.ReadFile(filepath.Join(destination, "command.json"))
	must(err)
	var prepared protocol.Command
	must(json.Unmarshal(preparedRaw, &prepared))
	target := prepared.ConfigurationTarget()
	if prepared.Node != nodes[0] || prepared.Action != protocol.NativeConfigurationAction || target == nil || target.Backhaul.Tunnel != "127.0.0.1:24711" || target.Backhaul.Credential != resource.Backhaul.Credential || prepared.ConfigurationApplication.Selection.NativeRevision != observed.NativeInstanceRevision {
		t.Fatal("wrong exact configuration", prepared, out)
	}
	edit := poll(0, prepared.ID)
	if edit.Fingerprint() != prepared.Fingerprint() {
		t.Fatal("wrong dispatch")
	}
	effect := protocol.NewReceipt(edit, "verified", "synthetic exact native edit")
	effect.Observed, effect.DesiredLifecycle, effect.NativeLifecycle = "present", protocol.InstanceActive, protocol.InstanceActive
	effect.LifecycleRevision = observed.LifecycleRevision
	effect.NativeInstanceIdentity = protocol.Digest([]byte(edit.ID + "-native"))
	effect.NativeInstanceRevision = protocol.Digest([]byte(edit.ID + "-revision"))
	must(s.AcceptReceipt(ctx, nodes[0], effect))
	d = detail()
	checkOriginal(d)
	m := d.Evidence.Members[0]
	if m.RecordState != "selection_changed" || m.Current == nil || m.Current.Selection.OperationID != edit.ID || m.Inspection != nil {
		t.Fatal("old inspection reused after edit", m)
	}
	a = section(owner.get(path+"?lang=en", 200), 0)
	requirePanelText(t, a, "Original selected record")
	requirePanelText(t, a, "The recorded selection has changed.")
	if form(current(a)).Get("operation") != edit.ID {
		t.Fatal("current form still targets original selection")
	}
	excludeConnectionText(t, current(a), "/operations/"+id)
	if !bytes.Contains(a, []byte("value=\""+members[0].OperationID+"\"")) {
		t.Fatal("original history lost")
	}

	// Deliberately request a fresh read-only inspection from TUI.
	run("group\n" + groupID + "\nmanage\n1\ninspect\nyes\n")
	d = detail()
	m = d.Evidence.Members[0]
	if m.Inspection == nil || m.Inspection.ID == id || m.Inspection.State != "queued" {
		t.Fatal("fresh exact inspection unavailable", m)
	}
	next := poll(0, m.Inspection.ID)
	if next.Resource.Backhaul.Tunnel != target.Backhaul.Tunnel {
		t.Fatal("inspection targeted old config", next)
	}
	latest := receipt(next, protocol.InstanceActive)
	preview, _ := owner.post("/operations/"+next.ID+"/lifecycle-preview", url.Values{"id": {"member-stop"}, "action": {"stop"}}, 200)
	var stop protocol.Command
	must(json.Unmarshal([]byte(opsValue(t, preview, "prepared")), &stop))
	if stop.Node != nodes[0] || stop.InstanceLifecycle.NativeRevision != latest.NativeInstanceRevision {
		t.Fatal("wrong selected lifecycle", stop)
	}
	if _, e := s.Job(ctx, stop.ID); !errors.Is(e, pgx.ErrNoRows) {
		t.Fatal("preview admitted effect", e)
	}
	submit := url.Values{"prepared": {opsValue(t, preview, "prepared")}, "signature": {opsValue(t, preview, "signature")}, "confirm": {"yes"}}
	owner.post("/operations/submit", submit, 303)
	owner.post("/operations/submit", submit, 303)
	stopped := poll(0, stop.ID)
	sr := protocol.NewReceipt(stopped, "verified", "synthetic exact stopped instance")
	sr.Observed, sr.DesiredLifecycle, sr.NativeLifecycle = "present", protocol.InstanceStopped, protocol.InstanceStopped
	sr.LifecycleRevision = latest.LifecycleRevision
	sr.NativeInstanceIdentity = latest.NativeInstanceIdentity
	sr.NativeInstanceRevision = protocol.Digest([]byte(stop.ID + "-revision"))
	must(s.AcceptReceipt(ctx, nodes[0], sr))
	d = detail()
	checkOriginal(d)
	m = d.Evidence.Members[0]
	if m.Inspection != nil || m.Current.Selection.OperationID != stop.ID || m.Current.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal("same spec lifecycle change retained stale inspection", m)
	}
	a = section(owner.get(path+"?lang=en", 200), 0)
	requirePanelText(t, a, "Intentionally stopped")
	if form(current(a)).Get("operation") != stop.ID {
		t.Fatal("stop record not selected")
	}
	t.Log("CONNECTION_MEMBER_MANAGEMENT_PG_PASS: exact current/original separation, scoped Job links, pending resume without replay, actual TUI edit, signed Web lifecycle, current selection invalidation, independent sibling preserved; synthetic native receipts")
}
