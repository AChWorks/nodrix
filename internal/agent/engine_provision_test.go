package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestOperationScopedEngineProvisioning(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	a := &fakeEngine{state: map[string]bool{}}
	v := link("11111111111111111111111111111111", "10.1.0.1/30", "10.1.0.2/30")
	other := link("22222222222222222222222222222222", "10.2.0.1/30", "10.2.0.2/30")
	var calls atomic.Int32
	j.ConfigureEngineProvisioning(func(ctx context.Context, req EngineRequirement) (engine.Registry, error) {
		calls.Add(1)
		if req != (EngineRequirement{Component: "stl", Mode: "gre"}) {
			return nil, errors.New("unexpected provider selection")
		}
		// Provisioning may observe the journal; no SQL transaction is
		// retained by the caller across this external preparation.
		if _, err := j.Status(ctx, v.Key()); err != nil {
			return nil, err
		}
		return engine.Registry{"stl": a}, nil
	})
	execute(t, j, cmd("read", "inspect", v, 0), "remote", "rejected")
	execute(t, j, cmd("stale", "ensure", v, 1), "remote", "rejected")
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "rejected")
	if _, err = j.Execute(ctx, cmd("denied", "ensure", v, 0), "remote", func(protocol.Command) error { return errors.New("denied") }); err == nil {
		t.Fatal("denied command accepted")
	}
	if calls.Load() != 0 {
		t.Fatal("read, stale, removal or denied request provisioned an engine")
	}
	// Two legitimate resources share one provider installation. Other
	// readers can observe the immutable registry while it is published.
	var wg sync.WaitGroup
	for i, c := range []protocol.Command{cmd("one", "ensure", v, 0), cmd("two", "ensure", other, 0)} {
		wg.Add(1)
		go func(i int, c protocol.Command) {
			defer wg.Done()
			r, e := j.Execute(ctx, c, "remote", nil)
			if e != nil || r.State != "verified" {
				t.Errorf("operation %d: %s %v", i, r.State, e)
			}
		}(i, c)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 1000; i++ {
			_ = j.adapterRegistry().Configured()
		}
	}()
	wg.Wait()
	if calls.Load() != 1 || a.count != 2 {
		t.Fatal("provider prepared more than once or native operation did not continue")
	}
	execute(t, j, cmd("one", "ensure", v, 0), "remote", "verified")
	if calls.Load() != 1 || a.count != 2 {
		t.Fatal("replayed command caused new effect")
	}
}

func TestEngineProvisioningFailureAndRoleSelection(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := link("33333333333333333333333333333333", "10.3.0.1/30", "10.3.0.2/30")
	calls := 0
	a := &fakeEngine{state: map[string]bool{}}
	j.ConfigureEngineProvisioning(func(context.Context, EngineRequirement) (engine.Registry, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("native prerequisite unavailable")
		}
		return engine.Registry{"stl": a}, nil
	})
	fail := execute(t, j, cmd("failed", "ensure", v, 0), "remote", "rejected")
	if !strings.Contains(fail.Detail, "native prerequisite unavailable") || a.count != 0 || len(j.adapterRegistry()) != 0 {
		t.Fatal("failed preparation masked or published capability")
	}
	execute(t, j, cmd("failed", "ensure", v, 0), "remote", "rejected")
	if calls != 1 {
		t.Fatal("terminal failure replayed provisioning")
	}
	execute(t, j, cmd("retry", "ensure", v, 0), "remote", "verified")
	if calls != 2 || a.count != 1 {
		t.Fatal("explicit retry did not continue native operation")
	}
	r := engine.Registry{"frp": engine.FRP{Server: &engine.FRPRoleRuntime{}}}
	if engineRequirementMissing(r, EngineRequirement{Component: "frps"}) || !engineRequirementMissing(r, EngineRequirement{Component: "frpc"}) {
		t.Fatal("FRP role availability conflated")
	}
}

func TestManagedEngineExplicitSTLAdoptionReuseOnly(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.1.0.1/30", "10.1.0.2/30")
	other := link("22222222222222222222222222222222", "10.2.0.1/30", "10.2.0.2/30")
	a := &fakeEngine{state: map[string]bool{v.Key(): true}}
	var requests []EngineRequirement
	j.ConfigureEngineProvisioning(func(_ context.Context, req EngineRequirement) (engine.Registry, error) {
		requests = append(requests, req)
		return engine.Registry{"stl": a}, nil
	})
	execute(t, j, cmd("stale-adopt", "adopt", v, 1), "remote", "rejected")
	if _, err = j.Execute(ctx, cmd("denied-adopt", "adopt", v, 0), "remote", func(protocol.Command) error { return errors.New("denied") }); err == nil {
		t.Fatal("denied adoption accepted")
	}
	if len(requests) != 0 {
		t.Fatal("unauthorized adoption attempted provider binding")
	}
	c := cmd("adopt-existing", "adopt", v, 0)
	if _, err = j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareDeferred); !errors.Is(err, errEnginePreparationDeferred) {
		t.Fatal(err)
	}
	r, err := j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareOnly)
	if err != nil || r.ID != "" || a.count != 0 || len(requests) != 1 || !requests[0].ReuseOnly {
		t.Fatal("adoption preparation installed or adopted a resource", r, err, requests)
	}
	r, err = j.executeWithPreparation(ctx, c, "remote", nil, false, false, false, false, prepareDeferred)
	if err != nil || r.State != "verified" || !r.Match(c) || a.count != 0 {
		t.Fatal("exact adoption did not verify existing native resource", r, err)
	}
	execute(t, j, c, "remote", "verified")
	execute(t, j, cmd("new-ensure", "ensure", other, 0), "remote", "verified")
	if len(requests) != 2 || requests[1].ReuseOnly || a.count != 1 {
		t.Fatal("reuse-only binding falsely marked prerequisites prepared", requests, a.count)
	}
}

func TestManagedEngineModeFailureRetainsConfiguredCapability(t *testing.T) {
	ctx := context.Background()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.1.0.1/30", "10.1.0.2/30")
	a := &fakeEngine{state: map[string]bool{}}
	calls := 0
	j.ConfigureEngineProvisioning(func(context.Context, EngineRequirement) (engine.Registry, error) {
		calls++
		r := engine.Registry{"stl": a}
		if calls == 1 {
			return r, errors.New("selected native mode not ready")
		}
		return r, nil
	})
	first := execute(t, j, cmd("first", "ensure", v, 0), "remote", "rejected")
	if !strings.Contains(first.Detail, "selected native mode not ready") || a.count != 0 || j.adapterRegistry()["stl"] == nil {
		t.Fatal("configured provider lost or resource effected", first, a.count)
	}
	execute(t, j, cmd("inspect", "inspect", v, 0), "remote", "verified")
	execute(t, j, cmd("retry", "ensure", v, 0), "remote", "verified")
	if calls != 2 || a.count != 1 {
		t.Fatal("failed mode incorrectly cached as ready", calls, a.count)
	}
}
