package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestManagedPreparationSeparateAuthenticatedCycles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	a := &fakeEngine{state: map[string]bool{}}
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	j.ConfigureEngineProvisioning(func(ctx context.Context, req EngineRequirement) (engine.Registry, error) {
		calls.Add(1)
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return engine.Registry{"stl": a}, nil
	})
	v := link("11111111111111111111111111111111", "10.1.0.1/30", "10.1.0.2/30")
	other := link("22222222222222222222222222222222", "10.2.0.1/30", "10.2.0.2/30")
	c := cmd("prepare-then-ensure", "ensure", v, 0)
	sibling := cmd("independent-inspection", "inspect", other, 0)
	var polls atomic.Int32
	// The first poll dispatches one new ensure. Further polls continue
	// even while local acquisition is blocked; independent inspection
	// produces a normal receipt. Later we deliberately withhold the job.
	var sendEnsure atomic.Bool
	sendEnsure.Store(true)
	seen := make(chan protocol.Receipt, 8)
	s := telemetryFixtureSyncer(t, j, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/session":
			json.NewEncoder(w).Encode(protocol.JoinResult{Version: protocol.Version, Node: "node-a", Epoch: "epoch-a", ResourceFeatures: protocol.ResourceFeatures()})
		case "/v1/poll":
			n := polls.Add(1)
			result := protocol.PollResult{Version: protocol.Version, Epoch: "epoch-a"}
			if sendEnsure.Load() {
				result.Commands = append(result.Commands, c)
			}
			if n == 2 {
				result.Commands = append(result.Commands, sibling)
			}
			json.NewEncoder(w).Encode(result)
		case "/v1/receipt":
			var rcp protocol.Receipt
			if json.NewDecoder(r.Body).Decode(&rcp) != nil {
				http.Error(w, "invalid", 400)
				return
			}
			seen <- rcp
			json.NewEncoder(w).Encode(map[string]bool{"accepted": true})
		default:
			http.NotFound(w, r)
		}
	}))
	s.c.EffectTimeout = 100 * time.Millisecond
	defer s.stopEnginePreparation()
	cycle := func() {
		t.Helper()
		op, done := context.WithTimeout(ctx, 3*time.Second)
		defer done()
		// A cycle's own caller context is also the preparation lifetime.
		// Use the daemon context here; the timeout only observes the test.
		ch := make(chan error, 1)
		go func() { ch <- s.scheduledCycle(ctx) }()
		select {
		case err := <-ch:
			if err != nil {
				t.Fatal(err)
			}
		case <-op.Done():
			t.Fatal("management cycle blocked during provider preparation")
		}
	}
	cycle()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("preparation did not start")
	}
	// Simulate a real acquisition longer than an ordinary effect budget.
	// No resource operation is running yet.
	time.Sleep(150 * time.Millisecond)
	cycle()
	select {
	case r := <-seen:
		if r.ID != sibling.ID || r.State != "rejected" {
			t.Fatal("independent inspection did not complete normally", r)
		}
	default:
		t.Fatal("ordinary receipt was blocked behind preparation")
	}
	if calls.Load() != 1 || s.enginePreparationSnapshot() == nil {
		t.Fatal("repeated dispatch started duplicate preparation or consumed effect deadline")
	}
	sendEnsure.Store(false)
	close(release)
	s.preparationWG.Wait()
	if calls.Load() != 1 || a.count != 0 {
		t.Fatal("provider preparation performed the resource effect")
	}
	cycle()
	if a.count != 0 {
		t.Fatal("effect applied without fresh dispatch")
	}
	sendEnsure.Store(true)
	cycle()
	select {
	case r := <-seen:
		if r.ID != c.ID || r.State != "verified" || !r.Match(c) {
			t.Fatal("original operation did not continue with fresh effect budget", r)
		}
	default:
		t.Fatal("missing terminal receipt")
	}
	cycle()
	if a.count != 1 || calls.Load() != 1 {
		t.Fatal("exact replay duplicated native effect")
	}
}

func TestManagedPreparationCancellationAndReadmission(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := link("33333333333333333333333333333333", "10.3.0.1/30", "10.3.0.2/30")
	c := cmd("preparation-cancel", "ensure", v, 0)
	var calls atomic.Int32
	entered := make(chan struct{})
	a := &fakeEngine{state: map[string]bool{}}
	j.ConfigureEngineProvisioning(func(ctx context.Context, req EngineRequirement) (engine.Registry, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return engine.Registry{"stl": a}, nil
	})
	if _, err := j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareDeferred); !errors.Is(err, errEnginePreparationDeferred) {
		t.Fatal("expected preparation deferral", err)
	}
	op, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := j.executeWithPreparation(op, c, "remote", nil, false, false, false, false, prepareOnly)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("preparation not entered")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 0 {
		t.Fatal("interrupted preparation manufactured a terminal result", out, err)
	}
	r, err := j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareOnly)
	if err != nil || r.ID != "" || a.count != 0 || calls.Load() != 2 {
		t.Fatal("exact readmission failed or applied resource", r, err)
	}
	r, err = j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareDeferred)
	if err != nil || r.State != "verified" || a.count != 1 {
		t.Fatal("prepared resource did not continue", r, err)
	}
	// Preparation-only must never resume or replay an effect.
	r, err = j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareOnly)
	if err != nil || r.State != "verified" || a.count != 1 {
		t.Fatal("terminal replay changed effect", r, err)
	}
}

func TestManagedPreparationLockOverlap(t *testing.T) {
	v := link("11111111111111111111111111111111", "10.1.0.1/30", "10.1.0.2/30")
	same := cmd("same-resource", "inspect", v, 0)
	other := link("22222222222222222222222222222222", "10.2.0.1/30", "10.2.0.2/30")
	p := &activeEnginePreparation{commandID: "first", locks: commandLockRequests(cmd("first", "ensure", v, 0))}
	if !p.blocks(same) || p.blocks(cmd("disjoint", "inspect", other, 0)) {
		t.Fatal("preparation did not preserve the existing lock contract")
	}
}
