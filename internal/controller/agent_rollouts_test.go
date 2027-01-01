package controller

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestRolloutBatchAndUncertainty(t *testing.T) {
	for _, count := range []int{30, 100} {
		a := AgentRollout{Batch: 7, State: "active", Progress: make([]RolloutProgress, count)}
		for i := range a.Progress {
			a.Progress[i].State = "queued"
		}
		if !slices.Equal(a.pendingBatch(), []int{0}) {
			t.Fatal("pilot")
		}
		a.Progress[0] = RolloutProgress{State: "active", Operation: "exact"}
		a.observe(0, AgentUpdateStatus{State: "activated_waiting_reconnect"}, true)
		if a.State != "paused" || a.Progress[0].State != "awaiting" || a.control("retry") == nil || a.control("resume") == nil || len(a.pendingBatch()) != 0 {
			t.Fatal("unconfirmed activation repeated")
		}
		a.observe(0, AgentUpdateStatus{State: "verified"}, true)
		if a.control("resume") != nil || !slices.Equal(a.pendingBatch(), []int{1, 2, 3, 4, 5, 6, 7}) {
			t.Fatal("next batch")
		}
		a.Progress[1] = RolloutProgress{State: "active", Operation: "old"}
		a.observe(1, AgentUpdateStatus{State: "rolled_back"}, false)
		if a.State != "paused" || a.control("retry") != nil || !slices.Equal(a.pendingBatch(), []int{1}) || !slices.Equal(a.Progress[1].PreviousAttempts, []string{"old"}) {
			t.Fatal("retry only affected members")
		}
		a.Progress[1].State = "active"
		if a.control("pause") != nil || a.control("stop") != nil || a.Progress[0].State != "verified" || a.Progress[1].State != "active" || a.Progress[2].State != "stopped" {
			t.Fatal("stop must not change inflight attempts")
		}
		a.observe(1, AgentUpdateStatus{State: "verified"}, false)
		a.settle()
		if a.State != "stopped" || a.running() {
			t.Fatal("late completion reopened stopped plan")
		}
	}
}

// Exercise the actual writer, node locks, authenticated exchange and recovery
// after a Store restart. The dedicated database must be empty.
func TestRolloutPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_ROLLOUT_DSN")
	if dsn == "" {
		t.Skip("requires empty nodrix_stage_b_test_rollout")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Database != "nodrix_stage_b_test_rollout" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("dedicated private Unix socket required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	db, e := pgx.ConnectConfig(ctx, cfg)
	must(e)
	defer db.Close(ctx)
	var tables int
	must(db.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&tables))
	if tables != 0 {
		t.Fatal("fixture must be empty")
	}
	const epoch, owner = "fixture-epoch", "fixture-owner"
	s, e := Open(ctx, dsn, epoch)
	must(e)
	defer func() { s.Close() }()
	s.SetUpdateOwner(owner)
	r := RolloutReview{ID: "agents-plan", Source: "mirror", Release: "v1.2.0", Channel: "stable", Generation: "one", Writer: s.WriterGeneration()}
	identities := map[string]protocol.AgentRuntimeIdentity{}
	poll := func(n string, sources ...string) *protocol.AgentUpdateRequest {
		t.Helper()
		x, e := s.Poll(ctx, n, protocol.PollRequest{Version: protocol.Version, Node: n, Epoch: epoch, WriterGeneration: r.Writer, ConfiguredAdapters: []string{}, AgentUpdate: true, Runtime: &protocol.AgentRuntimeReport{Identity: identities[n], ReleaseVersion: "v1.1.0", ReleaseGeneration: "one", UpdateSources: sources}})
		must(e)
		return x.AgentUpdate
	}
	for i := 0; i < 8; i++ {
		n := fmt.Sprintf("agent-%d", i)
		cert, secret := protocol.Digest([]byte(n)), "fixture-enrollment-secret-long-"+n
		must(s.Register(ctx, protocol.NodeRegistration{Node: n, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret))}))
		joined, e := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Epoch: epoch, Node: n, WriterGeneration: r.Writer, Secret: secret})
		must(e)
		if !joined.GuidedUpdates {
			t.Fatal("negotiation")
		}
		id := protocol.AgentRuntimeIdentity{OS: "linux", Arch: "amd64", PID: 4, BootID: "boot", StartTicks: "21", Artifact: artifact.Identity{Bytes: 5, SHA256: protocol.Digest([]byte("prior"))}}
		identities[n] = id
		poll(n, "mirror")
		r.Targets = append(r.Targets, RolloutTarget{Node: n, OS: id.OS, Arch: id.Arch, Previous: id.Artifact, Version: "v1.1.0", Target: artifact.Identity{Bytes: 3, SHA256: protocol.Digest([]byte("new"))}})
	}
	overlap := r
	overlap.ID = "overlap"
	overlap.Targets = r.Targets[6:]
	r.Targets = r.Targets[:6]
	if _, e = s.SubmitRollout(ctx, r, 2, "other"); !errors.Is(e, ErrDenied) {
		t.Fatal("permission", e)
	}
	poll("agent-1", "other")
	if _, e = s.SubmitRollout(ctx, r, 2, owner); !errors.Is(e, ErrConflict) {
		t.Fatal("lost source", e)
	}
	poll("agent-1", "mirror")
	first, e := s.SubmitRollout(ctx, r, 2, owner)
	must(e)
	again, e := s.SubmitRollout(ctx, r, 2, owner)
	must(e)
	if first.Progress[0].Operation == "" || again.Progress[0].Operation != first.Progress[0].Operation || poll("agent-1", "mirror") != nil {
		t.Fatal("pilot admission")
	}
	if _, e = s.SubmitRollout(ctx, r, 3, owner); !errors.Is(e, ErrConflict) {
		t.Fatal("changed selection", e)
	}
	if _, e = s.ControlRollout(ctx, r.ID, owner, "pause", 99); !errors.Is(e, ErrConflict) {
		t.Fatal("stale action")
	}
	a, e := s.ControlRollout(ctx, r.ID, owner, "pause", first.Revision)
	must(e)
	if a.State != "paused" {
		t.Fatal("pause")
	}
	get := func() AgentRollout {
		t.Helper()
		must(s.advanceRollouts(ctx, time.Second*5))
		all, e := s.AgentRollouts(ctx, owner)
		must(e)
		if len(all) != 1 {
			t.Fatal("plan count", len(all))
		}
		return all[0]
	}
	finish := func(i int, phase string) {
		t.Helper()
		n := r.Targets[i].Node
		req := poll(n, "mirror")
		if req == nil || req.Guided == nil {
			t.Fatalf("no guided request for %s", n)
		}
		next := identities[n]
		next.PID++
		next.StartTicks = "30"
		receipt := protocol.AgentUpdateReport{Operation: req.ID, Fingerprint: req.Fingerprint(), Phase: phase}
		if phase == protocol.UpdateActivated {
			next.Artifact = req.Artifact
		}
		x := protocol.AgentUpdateExchange{Version: protocol.Version, Node: n, Epoch: epoch, WriterGeneration: r.Writer, Report: &receipt}
		if phase != protocol.UpdateRejected {
			receipt.Activated = &next
			_, e := s.ExchangeAgentUpdate(ctx, n, x)
			must(e)
			if get().Progress[i].State == "verified" {
				t.Fatal("receipt without reconnect")
			}
			x.Runtime = &next
		} else {
			receipt.Failure = "verification_failed"
		}
		_, e := s.ExchangeAgentUpdate(ctx, n, x)
		must(e)
	}
	finish(0, protocol.UpdateActivated)
	a = get()
	if a.State != "paused" || a.Progress[0].State != "verified" || a.Progress[1].State != "queued" {
		t.Fatal("paused state")
	}
	s.Close()
	s, e = Open(ctx, dsn, epoch)
	must(e)
	s.SetUpdateOwner(owner)
	a, e = s.ControlRollout(ctx, r.ID, owner, "resume", a.Revision)
	must(e)
	if a.Progress[1].State != "active" || a.Progress[2].State != "active" || a.Progress[3].State != "queued" {
		t.Fatal("batch after restart")
	}
	finish(1, protocol.UpdateRolledBack)
	finish(2, protocol.UpdateActivated)
	a = get()
	if a.State != "paused" || a.Progress[1].State != "rolled_back" || a.Progress[2].State != "verified" {
		t.Fatal("partial results")
	}
	old := a.Progress[1].Operation
	a, e = s.ControlRollout(ctx, r.ID, owner, "retry", a.Revision)
	must(e)
	if a.Progress[1].Operation == old || a.Progress[3].State != "queued" || a.Progress[0].Operation != first.Progress[0].Operation {
		t.Fatal("mixed retry")
	}
	must(s.Revoke(ctx, "agent-4"))
	finish(1, protocol.UpdateActivated)
	a = get()
	if a.State != "paused" || a.Progress[3].State != "queued" || a.Progress[4].State != "rejected" {
		t.Fatal("permission recheck", a.Progress)
	}
	a, e = s.ControlRollout(ctx, r.ID, owner, "resume", a.Revision)
	must(e)
	if a.Progress[3].State != "active" || a.Progress[5].State != "active" {
		t.Fatal("deliberate continuation")
	}
	_, e = db.Exec(ctx, "UPDATE agent_updates SET created_at=now()-interval '1 day' WHERE id=$1", a.Progress[3].Operation)
	must(e)
	finish(5, protocol.UpdateActivated)
	a = get()
	if a.State != "paused" || a.Progress[3].Reason != "offline" || poll("agent-3", "mirror") != nil {
		t.Fatal("offline pre-dispatch retirement")
	}
	held, e := s.SubmitRollout(ctx, overlap, 1, owner)
	must(e)
	second := overlap
	second.ID = "another-tab"
	second.Targets = overlap.Targets[1:]
	if _, e = s.SubmitRollout(ctx, second, 1, owner); !errors.Is(e, ErrConflict) || poll("agent-7", "mirror") != nil {
		t.Fatal("overlapping selection bypassed pilot", e)
	}
	again, e = s.SubmitRollout(ctx, overlap, 1, owner)
	must(e)
	if held.Progress[0].Operation != again.Progress[0].Operation {
		t.Fatal("pilot replay")
	}
	_, e = s.ControlRollout(ctx, overlap.ID, owner, "stop", held.Revision)
	must(e)
	released, e := s.SubmitRollout(ctx, second, 1, owner)
	must(e)
	if released.Progress[0].State != "active" {
		t.Fatal("stopped plan retained queued member")
	}
	t.Log("PILOT_REPLAY_RESTART_RECONNECT_PARTIAL_RETRY_REVOCATION_OFFLINE_OVERLAP_STOP_PASS")
}

func TestRolloutRetryContinuesAfterPilot(t *testing.T) {
	a := AgentRollout{State: "paused", Batch: 2, Progress: []RolloutProgress{{State: "rejected", Operation: "old"}, {State: "queued"}, {State: "queued"}}}
	if a.control("retry") != nil || !slices.Equal(a.pendingBatch(), []int{0}) {
		t.Fatal("retry must start with failed pilot")
	}
	a.Progress[0].State = "active"
	if len(a.pendingBatch()) != 0 {
		t.Fatal("waiting for pilot")
	}
	a.observe(0, AgentUpdateStatus{State: "verified"}, false)
	a.settle()
	if !slices.Equal(a.pendingBatch(), []int{1, 2}) {
		t.Fatal("verified retry must continue remaining queue")
	}
}
