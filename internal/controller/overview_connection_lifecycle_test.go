package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOverviewLifecycleBucket(t *testing.T) {
	for _, tc := range []struct {
		states []string
		want   string
	}{
		{nil, "unknown"},
		{[]string{"running", "running"}, "running"},
		{[]string{"inactive", "inactive"}, "inactive"},
		{[]string{"running", "inactive"}, "mixed"},
		{[]string{"running", "inactive", "unknown"}, "unknown"},
		{[]string{"running", "unsupported"}, "unknown"},
	} {
		if got := overviewLifecycleBucket(tc.states); got != tc.want {
			t.Fatalf("%v: got %s want %s", tc.states, got, tc.want)
		}
	}
}

func TestOverviewQualifiedLifecycleReceipt(t *testing.T) {
	spec := protocol.Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:19001", Credential: "fixture"}}
	inspection := protocol.Command{Version: protocol.CommandInstanceLifecycleVersion, ID: "inspect", Node: "node-a", Epoch: "epoch-a", WriterGeneration: protocol.Digest([]byte("writer-a")), Fence: 7, Actor: "fixture", Resource: spec, Action: "inspect", InstanceLifecycle: &protocol.InstanceLifecycleSelection{}}
	r := protocol.NewReceipt(inspection, "verified", "fixture")
	r.Observed, r.DesiredLifecycle, r.NativeLifecycle = "present", protocol.InstanceActive, protocol.InstanceActive
	r.LifecycleRevision = protocol.Digest([]byte("ownership"))
	r.NativeInstanceIdentity = protocol.Digest([]byte("identity"))
	r.NativeInstanceRevision = protocol.Digest([]byte("native"))
	if err := inspection.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := r.ValidateFor(inspection, "remote"); err != nil {
		t.Fatal(err)
	}
	stop, err := protocol.InstanceActionFromInspection(inspection, r, "stop", "stop")
	if err != nil {
		t.Fatal(err)
	}
	if err := stop.Validate(); err != nil {
		t.Fatal(err)
	}
	if stop.Fence != inspection.Fence || stop.InstanceLifecycle.Revision != r.LifecycleRevision || stop.InstanceLifecycle.NativeIdentity != r.NativeInstanceIdentity || stop.InstanceLifecycle.NativeRevision != r.NativeInstanceRevision {
		t.Fatal("stop does not retain the inspected fence and lifecycle selection")
	}
	effect := protocol.NewReceipt(stop, "verified", "fixture")
	effect.Observed, effect.DesiredLifecycle, effect.NativeLifecycle = "present", protocol.InstanceStopped, protocol.InstanceStopped
	effect.LifecycleRevision, effect.NativeInstanceIdentity = stop.InstanceLifecycle.Revision, stop.InstanceLifecycle.NativeIdentity
	effect.NativeInstanceRevision = protocol.Digest([]byte("new"))
	if err := effect.ValidateFor(stop, "remote"); err != nil {
		t.Fatal(err)
	}
	commandRaw, err := json.Marshal(stop)
	if err != nil {
		t.Fatal(err)
	}
	receiptRaw, err := json.Marshal(effect)
	if err != nil {
		t.Fatal(err)
	}
	sel := InspectSelection{Node: stop.Node, Resource: spec.Key(), Source: "central", OperationID: stop.ID, Fence: stop.Fence, Epoch: stop.Epoch, WriterGeneration: stop.WriterGeneration}
	c, receipt, valid := overviewValidLifecycleReceipt(commandRaw, receiptRaw, stop.Fingerprint(), "remote", "verified", sel, spec, false)
	if !valid || overviewLifecycleReceipt(c, receipt) != "inactive" {
		t.Fatal("verified stop not qualified")
	}
	sel.Fence++
	if _, _, valid = overviewValidLifecycleReceipt(commandRaw, receiptRaw, stop.Fingerprint(), "remote", "verified", sel, spec, false); valid {
		t.Fatal("mismatched fence qualified")
	}
	sel.Fence = stop.Fence
	sel.OperationID = "superseded"
	if _, _, valid = overviewValidLifecycleReceipt(commandRaw, receiptRaw, stop.Fingerprint(), "remote", "verified", sel, spec, false); valid {
		t.Fatal("superseded receipt qualified")
	}
	sel.OperationID = stop.ID
	if _, _, valid = overviewValidLifecycleReceipt(commandRaw, receiptRaw, "invalid", "remote", "verified", sel, spec, false); valid {
		t.Fatal("invalid fingerprint qualified")
	}
}

func TestOverviewLifecycleReceiptStates(t *testing.T) {
	for _, tc := range []struct {
		action, desired, native, observed, want string
	}{
		{"ensure", "", "", "present", "unknown"},
		{"inspect", protocol.InstanceActive, protocol.InstanceActive, "present", "running"},
		{"inspect", protocol.InstanceStopped, protocol.InstanceStopped, "present", "inactive"},
		{"inspect", protocol.InstanceAbsent, protocol.InstanceAbsent, "absent", "inactive"},
		{"inspect", protocol.InstanceActive, protocol.InstanceDrifted, "present", "unknown"},
		{"inspect", protocol.InstanceDetached, protocol.InstanceActive, "present", "unknown"},
		{"remove", "", "", "absent", "inactive"},
	} {
		c := protocol.Command{Action: tc.action}
		r := protocol.Receipt{DesiredLifecycle: tc.desired, NativeLifecycle: tc.native, Observed: tc.observed}
		if got := overviewLifecycleReceipt(c, r); got != tc.want {
			t.Fatalf("%+v: got %s", tc, got)
		}
	}
}

// Runs in the dedicated overview fixture. The same two members back a group
// and a workflow so each qualified bucket must count both catalog entries.
func checkOverviewLifecycleReceipts(t *testing.T, ctx context.Context, s *Store, actor, owner string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	pair := CreationPair{NodeA: "lifecycle-a", NodeB: "lifecycle-b"}
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		cert, secret := protocol.Digest([]byte(node+"-cert")), node+"-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
	}
	draft := PairCreationDraft{WorkflowID: "lifecycle-workflow", Pair: pair}
	for i, node := range []string{pair.NodeA, pair.NodeB} {
		draft.Transfer = append(draft.Transfer, PairEndpoint{Node: node, Resource: protocol.Resource{Engine: "frp", Instance: fmt.Sprintf("life-%d", i), FRP: &protocol.FRP{Credential: "fixture-ref", Server: &protocol.FRPServer{Control: fmt.Sprintf("127.0.0.1:%d", 27001+i)}}}})
	}
	review, err := s.PreviewPanelCreationPair(ctx, draft, owner)
	must(err)
	_, err = s.ConfirmPanelCreation(ctx, review, owner)
	must(err)
	poll := func(node, action string) protocol.Command {
		t.Helper()
		result, err := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp", "probe"}, ProbeControl: true, ResourceFeatures: protocol.ResourceFeatures()})
		must(err)
		if len(result.Commands) != 1 || result.Commands[0].Action != action {
			t.Fatalf("expected %s: %+v", action, result.Commands)
		}
		return result.Commands[0]
	}
	var selections []InspectSelection
	s.creationCleanupAuthority.Store(&creationCleanupAuthority{panelOwner: owner})
	defer s.creationCleanupAuthority.Store(nil)
	for _, node := range []string{pair.NodeA, pair.NodeB} {
		c := poll(node, "ensure")
		r := protocol.NewReceipt(c, "verified", "fixture")
		r.Observed = "present"
		r.CreationNativeIdentity = protocol.Digest([]byte(c.ID + "-native"))
		r.CreationNativeRevision = protocol.Digest([]byte(c.ID + "-revision"))
		must(s.AcceptReceipt(ctx, node, r))
		selections = append(selections, InspectSelection{Node: node, Resource: c.Resource.Key(), Source: "central", OperationID: c.ID, Fence: c.Fence, Epoch: c.Epoch, WriterGeneration: c.WriterGeneration})
	}
	group := ConnectionChange{ID: "lifecycle-group", CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: ConnectionDocument{Name: "lifecycle", Pair: &pair, Members: selections}}
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	check := func(bucket string, want int64) {
		t.Helper()
		overview, err := s.ReadMonitoringOverview(ctx)
		must(err)
		var total, got int64
		for _, c := range overview.ConnectionLifecycle {
			total += c.Count
			if c.State == bucket {
				got = c.Count
			}
		}
		var active int64
		targets := map[[2]string]bool{}
		q := BrowseQuery{State: "active", Limit: 7}
		for {
			page, err := s.ListConnections(ctx, q)
			must(err)
			active += int64(len(page.Items))
			for _, item := range page.Items {
				targets[[2]string{item.Kind, item.ID}] = true
			}
			if page.NextCursor == "" {
				break
			}
			q.Cursor = page.NextCursor
		}
		var matching int64
		for _, tile := range overview.ConnectionPreview {
			key := [2]string{tile.Kind, tile.ID}
			if !targets[key] {
				t.Fatal("missing detail target")
			}
			delete(targets, key)
			if tile.State == bucket {
				matching++
			}
		}
		if matching > want || (active <= 64 && matching != want) || int64(len(overview.ConnectionPreview)) != min(active, 64) {
			t.Fatalf("preview differs from lifecycle counts: %+v", overview.ConnectionPreview)
		}
		if total != active || got != want {
			t.Fatalf("bucket %s=%d want %d, status total %d active %d", bucket, got, want, total, active)
		}
	}
	check("running", 0) // Verified ensure is not proof of activation.
	var queued int
	must(s.db.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE command->>'action'='inspect' AND id LIKE 'check-%'`).Scan(&queued))
	if queued != 2 {
		t.Fatalf("expected two automatic inspections, got %d", queued)
	}
	advance := func(who string) error {
		return s.inspectAfterCreation(ctx, selections[0].OperationID, creationCleanupAuthority{panelOwner: who})
	}
	if advance("wrong-owner") == nil {
		t.Fatal("owner recheck failed")
	}
	must(advance(owner))
	must(advance(owner))
	auto := 2
	inspect := func(index int, id, state string) {
		t.Helper()
		sel := selections[index]
		sel.ID, sel.Lifecycle = id, true
		if auto > 0 {
			auto--
		} else {
			must(s.QueueResourceInspection(ctx, sel, actor))
		}
		c := poll(sel.Node, "inspect")
		if s.writerGeneration == "" {
			var hasWriter bool
			must(s.db.QueryRow(ctx, `SELECT command ? 'writer_generation' FROM jobs WHERE id=$1`, c.ID).Scan(&hasWriter))
			if hasWriter {
				t.Fatal("unbound inspection unexpectedly serialized an empty writer generation")
			}
		}
		r := protocol.NewReceipt(c, "verified", "fixture")
		r.Observed, r.DesiredLifecycle, r.NativeLifecycle = "present", state, state
		r.LifecycleRevision = protocol.Digest([]byte(id + "-ownership"))
		r.NativeInstanceIdentity = protocol.Digest([]byte(id + "-native"))
		r.NativeInstanceRevision = protocol.Digest([]byte(id + "-revision"))
		must(s.AcceptReceipt(ctx, sel.Node, r))
	}
	inspect(0, "life-inspect-a1", protocol.InstanceActive)
	check("running", 0) // Missing second member remains unknown.
	inspect(1, "life-inspect-b1", protocol.InstanceStopped)
	check("mixed", 2)
	inspect(1, "life-inspect-b2", protocol.InstanceActive)
	check("running", 2)

	// Same key/spec is insufficient when the selected receipt or fence differs.
	tx, _, err := beginBrowse(ctx, s)
	must(err)
	stale := selections[0]
	stale.OperationID = "old-operation"
	fence := selections[0]
	fence.Fence++
	writer := selections[0]
	writer.WriterGeneration = protocol.Digest([]byte("old-writer"))
	tiles := make([]OverviewConnectionTile, 3)
	buckets, err := s.overviewRecordedLifecycle(ctx, tx, [][]CreationPairMember{
		{{Selection: selections[0]}}, {{Selection: stale}}, {{Selection: fence}}, {{Selection: writer}},
	}, tiles)
	must(err)
	if tiles[0].State != "running" || tiles[1].State != "unknown" || tiles[2].State != "unknown" {
		t.Fatalf("preview selection: %+v", tiles)
	}
	must(tx.Rollback(ctx))
	if len(buckets) != 4 || buckets[0].Count != 1 || buckets[3].Count != 3 {
		t.Fatalf("exact selection qualification: %+v", buckets)
	}
	inspect(0, "life-inspect-a2", protocol.InstanceStopped)
	inspect(1, "life-inspect-b3", protocol.InstanceStopped)
	check("inactive", 2)
	group.ExpectedRevision, group.Retired = 1, true
	_, err = s.SaveConnection(ctx, group, actor)
	must(err)
	check("inactive", 1)

	inspect(0, "life-inspect-a3", protocol.InstanceActive)
	// The second restart must compare against this check's reviewed
	// records, even when the native spec and fence did not change.
	first, err := s.ReadConnectionProbePlan(ctx, connectionWorkflow, draft.WorkflowID, ConnectionProbeEdit{})
	must(err)
	web := protocol.NativeProbeSpec{ID: "life-history", Kind: "http", Layer: "application", Address: "192.0.2.4", Port: 80, PathRef: &protocol.ProbeObjectRef{ID: first.ID, Revision: first.Revision}, Dependencies: first.Dependencies}
	add, err := s.PreviewOperation(ctx, protocol.Command{ID: "add-life-history", Action: "ensure", Node: pair.NodeA, Resource: protocol.Resource{Engine: "probe", Instance: web.ID, Probe: &protocol.ProbeDefinition{Spec: web, Interval: "1m"}}}, actor)
	must(err)
	must(s.SubmitConnectionProbe(ctx, add, first, actor))
	applied := poll(pair.NodeA, "ensure")
	r := protocol.NewReceipt(applied, "verified", "fixture")
	r.Observed, r.ProbeRevision = "present", applied.Fingerprint()
	must(s.AcceptReceipt(ctx, pair.NodeA, r))
	// Model the earlier restart in the retained check only. The connection
	// and the other member keep their original records.
	_, err = s.db.Exec(ctx, `UPDATE jobs SET probe_selection=jsonb_set(probe_selection,'{selections,0,operation_id}','"previous-start"') WHERE id=$1`, add.ID)
	must(err)
	edit := ConnectionProbeEdit{Node: add.Node, ID: web.ID, Revision: r.ProbeRevision}
	again, err := s.ReadConnectionProbePlan(ctx, connectionWorkflow, draft.WorkflowID, edit)
	must(err)
	if len(again.Changes) != 1 || again.Changes[0].Previous.OperationID != "previous-start" || again.Changes[0].Current.OperationID != first.Selections[0].OperationID {
		t.Fatalf("wrong previous member: %+v", again.Changes)
	}
	next := add
	next.ID, next.PreviousProbeRevision = "next-life-history", edit.Revision
	must(s.SubmitConnectionProbe(ctx, next, again, actor))
	applied = poll(pair.NodeA, "ensure")
	r = protocol.NewReceipt(applied, "verified", "fixture")
	r.Observed, r.ProbeRevision = "present", applied.Fingerprint()
	must(s.AcceptReceipt(ctx, pair.NodeA, r))
	retry, err := s.ReadConnectionProbePlan(ctx, connectionWorkflow, draft.WorkflowID, edit)
	must(err)
	if retry.Snapshot() != again.Snapshot() {
		t.Fatal("receipt invalidated the signed retry")
	}
	must(s.SubmitConnectionProbe(ctx, next, retry, actor))
	next.ID = "unrelated-stale-edit"
	if err = s.SubmitConnectionProbe(ctx, next, retry, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale edit: %v", err)
	}
	var jobs int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE node=$1 AND resource=$2", add.Node, add.Resource.Key()).Scan(&jobs))
	if jobs != 2 {
		t.Fatalf("unexpected check jobs: %d", jobs)
	}
	edit.Revision = protocol.Digest([]byte("unrelated"))
	other, err := s.ReadConnectionProbePlan(ctx, connectionWorkflow, draft.WorkflowID, edit)
	must(err)
	if len(other.Changes) != 0 {
		t.Fatal("another revision inherited the binding")
	}

	// An unchanged check can still be paused on the origin after the
	// far end is revoked. No job or positive evidence is granted to it.
	must(s.Revoke(ctx, pair.NodeB))
	plan, err := s.ReadConnectionProbePlan(ctx, connectionWorkflow, draft.WorkflowID, ConnectionProbeEdit{})
	must(err)
	if len(plan.Dependencies) != 2 || len(plan.Changes) != 0 {
		t.Fatal(plan)
	}
	spec := protocol.NativeProbeSpec{ID: "life-web", Kind: "http", Layer: "application", Address: "192.0.2.4", Port: 80, PathRef: &protocol.ProbeObjectRef{ID: plan.ID, Revision: plan.Revision}, Dependencies: plan.Dependencies}
	cmd, err := s.PreviewOperation(ctx, protocol.Command{ID: "pause-life-web", Action: "ensure", Node: pair.NodeA, PreviousProbeRevision: protocol.Digest([]byte("prior")), Resource: protocol.Resource{Engine: "probe", Instance: spec.ID, Probe: &protocol.ProbeDefinition{Spec: spec, Interval: "1m", Paused: true}}}, actor)
	must(err)
	must(s.SubmitConnectionProbe(ctx, cmd, plan, actor))
	must(s.SubmitConnectionProbe(ctx, cmd, plan, actor))
	var count int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE node=$1 AND resource=$2", pair.NodeB, cmd.Resource.Key()).Scan(&count))
	if count != 0 {
		t.Fatal("sent probe job to revoked peer")
	}
	tx, at, err := beginBrowse(ctx, s)
	must(err)
	composition, err := readProbeComposition(ctx, tx, at, s.epoch, s.writerGeneration, spec)
	must(tx.Rollback(ctx))
	must(err)
	if composition.State == "exact_records" {
		t.Fatal("revoked dependency qualified")
	}
	must(s.Revoke(ctx, pair.NodeA))
	if err = s.SubmitConnectionProbe(ctx, cmd, plan, actor); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked initiator: %v", err)
	}
}
