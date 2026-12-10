package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/diagnostic"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Real PostgreSQL admission and dispatch; synthetic native receipts only.
func TestNativeCreationCleanupTuningArbitration(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_CREATION_CLEANUP_TUNING_DSN")
	if dsn == "" {
		t.Skip("requires a new private PostgreSQL fixture")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasPrefix(cfg.Database, "nodrix_stage_b_test_") || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select disposable private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	s, err := Open(ctx, dsn, "epoch-a")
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
	var count int
	must(s.db.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&count))
	if count != 0 {
		t.Fatal("fixture not empty")
	}
	for _, node := range []string{"node-a", "node-b"} {
		cert := protocol.Digest([]byte(node + "-cert"))
		secret := node + "-fixture-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, Secret: secret})
		must(err)
	}
	actor := "local-uid:0"
	authority := creationCleanupAuthority{owner: func(uid uint32) bool { return uid == 0 }}
	poll := func(node string) map[string]protocol.Command {
		t.Helper()
		p, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"stl"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		out := map[string]protocol.Command{}
		for _, c := range p.Commands {
			out[c.ID] = c
		}
		return out
	}
	receipt := func(c protocol.Command, state, observed string, proof bool) {
		t.Helper()
		r := protocol.NewReceipt(c, state, "synthetic fixture")
		r.Observed = observed
		if proof {
			r.CreationNativeIdentity = protocol.Digest([]byte(c.ID + "-native"))
			r.CreationNativeRevision = protocol.Digest([]byte(c.ID + "-revision"))
		}
		if c.STLTuning != nil && state == "verified" {
			r.DesiredLifecycle = c.STLTuning.Activation
			r.NativeLifecycle = r.DesiredLifecycle
			r.LifecycleRevision = c.STLTuning.Selection.Revision
			r.NativeInstanceIdentity = c.STLTuning.Selection.NativeIdentity
			r.NativeInstanceRevision = protocol.Digest([]byte(c.ID + "-updated"))
		}
		must(s.AcceptReceipt(ctx, c.Node, r))
	}
	resource := func(i int) protocol.Resource {
		return protocol.Resource{Engine: "stl", Instance: fmt.Sprintf("lnk_%032x", i), Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.10", UnderlayPeer: "192.0.2.11", Local: fmt.Sprintf("10.171.%d.1/30", i), Peer: fmt.Sprintf("10.171.%d.2/30", i)}}
	}
	prepare := func(c protocol.Command) protocol.Command {
		t.Helper()
		p, e := s.PreviewOperation(ctx, c, actor)
		must(e)
		return p
	}
	targets := []protocol.Command{}
	for i := 1; i <= 3; i++ {
		c := prepare(protocol.Command{ID: fmt.Sprintf("tune-target-%d", i), Node: "node-a", Action: "ensure", Resource: resource(i)})
		must(s.SubmitPrepared(ctx, c, actor))
		targets = append(targets, c)
	}
	got := poll("node-a")
	if len(got) != len(targets) {
		t.Fatal("independent targets not dispatched", got)
	}
	for _, c := range targets {
		receipt(got[c.ID], "verified", "present", true)
	}
	var endpoints []PairEndpoint
	for i := 4; i <= 7; i++ {
		node := "node-a"
		if i == 7 {
			node = "node-b"
		}
		endpoints = append(endpoints, PairEndpoint{Node: node, Resource: resource(i)})
	}
	plan, err := (PairCreationDraft{WorkflowID: "tune-cleanup-pair", Pair: CreationPair{"node-a", "node-b"}, Connectivity: endpoints}).submission()
	must(err)
	review, err := s.previewOwnerCreation(ctx, plan, actor)
	must(err)
	_, err = s.confirmHumanCreation(ctx, review, actor, creationLocalOwnerOrigin, creationOwnerAuthorizer(actor, authority.owner))
	must(err)
	members := map[string]protocol.Command{}
	for _, node := range []string{"node-a", "node-b"} {
		for _, c := range poll(node) {
			members[c.Resource.Instance] = c
			if node == "node-a" {
				receipt(c, "verified", "present", true)
			} else {
				receipt(c, "rejected", "", false)
			}
		}
	}
	if len(members) != 4 {
		t.Fatal("partial fixture admission", members)
	}
	first, second, trigger := members[resource(4).Instance], members[resource(5).Instance], members[resource(6).Instance]
	removed := prepare(protocol.Command{ID: "trigger-failure", Node: trigger.Node, Action: "remove", Resource: trigger.Resource})
	must(s.SubmitPrepared(ctx, removed, actor))
	if c, ok := poll("node-a")[removed.ID]; ok {
		receipt(c, "verified", "absent", false)
	} else {
		t.Fatal("trigger not dispatched")
	}
	view, err := s.ReadCreationPlan(ctx, plan.WorkflowID)
	must(err)
	if view.Progress.State != "failed" {
		t.Fatal(view.Progress)
	}
	tune := func(id string, target protocol.Command, deps ...string) protocol.Command {
		digest := func(s string) string { return protocol.Digest([]byte(id + s)) }
		return protocol.Command{ID: id, Node: target.Node, Action: protocol.STLTuneAction, Resource: target.Resource, STLTuning: &protocol.STLTuning{Selection: protocol.InstanceLifecycleSelection{Revision: digest("revision"), NativeIdentity: digest("native"), NativeRevision: digest("native-revision"), NativeState: protocol.InstanceActive}, Activation: protocol.InstanceActive, MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1400}, AllowDependent: len(deps) > 0, ExpectedDependents: deps}}
	}
	earlier := prepare(tune("tune-first", targets[0], first.Resource.Instance))
	must(s.SubmitPrepared(ctx, earlier, actor))
	laterRaw := tune("cleanup-first", targets[1], second.Resource.Instance)
	stale := prepare(laterRaw)
	s.creationCleanupAuthority.Store(&authority)
	got = poll("node-a")
	var cleanup protocol.Command
	for _, c := range got {
		if c.CreationCleanup != nil {
			if c.Resource.Key() == first.Resource.Key() {
				t.Fatal("earlier admitted tuning dependent did not win")
			}
			if c.Resource.Key() != second.Resource.Key() {
				t.Fatal("unexpected cleanup", c)
			}
			cleanup = c
		}
	}
	if cleanup.ID == "" || got[earlier.ID].ID == "" || len(got) != 2 {
		t.Fatal("independent dispatch selection", got)
	}
	conflict := func(e error) {
		t.Helper()
		if !errors.Is(e, errCleanupInFlight) || !IsCreationCleanupConflictDiagnostic(diagnostic.Describe(e).Cause) {
			t.Fatal("missing exact actionable cleanup conflict", e)
		}
	}
	_, err = s.PreviewOperation(ctx, laterRaw, actor)
	conflict(err)
	conflict(s.SubmitPrepared(ctx, stale, actor))
	receipt(earlier, "uncertain", "", false)
	receipt(cleanup, "uncertain", "", false)
	for _, c := range poll("node-a") {
		if c.CreationCleanup != nil && c.Resource.Key() == first.Resource.Key() {
			t.Fatal("uncertain tuning lost dependent protection")
		}
	}
	_, err = s.PreviewOperation(ctx, laterRaw, actor)
	conflict(err)
	conflict(s.SubmitPrepared(ctx, stale, actor))
	unrelated := prepare(tune("unrelated-tune", targets[2]))
	must(s.SubmitPrepared(ctx, unrelated, actor))
	got = poll("node-a")
	if got[unrelated.ID].ID == "" {
		t.Fatal("unrelated tuning blocked")
	}
	receipt(unrelated, "verified", "present", false)
	receipt(earlier, "rejected", "", false)
	receipt(cleanup, "rejected", "", false)
	later := prepare(laterRaw)
	must(s.SubmitPrepared(ctx, later, actor))
	got = poll("node-a")
	if got[later.ID].ID == "" {
		t.Fatal("settled cleanup still blocks tuning", got)
	}
	var after protocol.Command
	for _, c := range got {
		if c.CreationCleanup != nil {
			if c.Resource.Key() != first.Resource.Key() {
				t.Fatal("unexpected settled cleanup replay", c)
			}
			after = c
		}
	}
	if after.ID == "" {
		t.Fatal("settled tuning still blocks eligible cleanup", got)
	}
	receipt(after, "rejected", "", false)
	receipt(later, "verified", "present", false)
	if got = poll("node-a"); len(got) != 0 {
		t.Fatal("settled jobs repeated", got)
	}
	t.Log("R1_STL_TUNING_CLEANUP_BOTH_ORDERINGS_PASS queued/dispatched/uncertain/settled and unrelated")
}
