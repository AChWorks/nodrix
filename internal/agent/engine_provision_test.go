package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// The real partially configured FRP adapter deliberately resolves through
// Registry.For even when the requested role is absent. Hold the second
// command at its existing authorization boundary until preparation publishes
// the complete registry. Use the existing synthetic migration adapter for
// effects: this qualifies journal admission, not installed FRP services.
func TestFRPPartialRoleConcurrentPreparation(t *testing.T) {
	for _, initialServer := range []bool{true, false} {
		name := "client-to-server"
		if initialServer {
			name = "server-to-client"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			root := t.TempDir()
			a := newMigrationFixture(root)
			artifact := a.choices[0]
			runtime := &engine.FRPRoleRuntime{
				Binary: artifact.Binary, Digest: artifact.Digest,
				Template: artifact.Template, TemplateDigest: artifact.TemplateDigest,
				Root: root, Credentials: root, Systemctl: "/fixture/systemctl",
				SS: "/fixture/ss", EngineUID: 65534, EngineGID: 65534,
				ObserveInterval: time.Second,
			}
			partial := engine.FRP{Client: runtime}
			server := frpServerResource("configured-server", "127.0.0.1:19001", "")
			client := frpClientResource("configured-client", "", "127.0.0.1:19002")
			configured := client
			missing := []protocol.Resource{
				frpServerResource("new-server-one", "127.0.0.1:19003", ""),
				frpServerResource("new-server-two", "127.0.0.1:19004", ""),
			}
			if initialServer {
				partial = engine.FRP{Server: runtime}
				configured = server
				missing = []protocol.Resource{
					frpClientResource("new-client-one", "", "127.0.0.1:19005"),
					frpClientResource("new-client-two", "", "127.0.0.1:19006"),
				}
			}
			independent := &addressFixtureEngine{routeFixtureEngine{state: map[string]bool{}}}
			j, err := Open(ctx, filepath.Join(root, "journal.db"), "node-a", "epoch-a", engine.Registry{"frp": partial, "address": independent})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			var wg sync.WaitGroup
			defer func() { cancel(); wg.Wait() }()
			command := func(id, action string, v protocol.Resource) protocol.Command {
				c := cmd(id, action, v, 0)
				c.Version = c.WireVersion()
				return c
			}
			first := command("first", "ensure", missing[0])
			second := command("second", "ensure", missing[1])
			req := requirementFor(first.Resource)
			if !engineRequirementMissing(j.adapterRegistry(), req) || engineRequirementMissing(j.adapterRegistry(), requirementFor(configured)) {
				t.Fatal("fixture must start with exactly one configured FRP role")
			}
			binding, err := partial.NativeBinding(configured)
			if err != nil || binding.ValidateFor(configured) != nil {
				t.Fatal("invalid configured-role fixture", err)
			}
			entered, publish := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			j.ConfigureEngineProvisioning(func(ctx context.Context, got EngineRequirement) (engine.Registry, error) {
				if calls.Add(1) != 1 || got != req {
					return nil, errors.New("unexpected or repeated role preparation")
				}
				close(entered)
				select {
				case <-publish:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return engine.Registry{"frp": a, "address": independent}, nil
			})
			run := func(c protocol.Command, authorize func(protocol.Command) error, mode preparationMode) (protocol.Receipt, error) {
				return j.executeWithPreparation(ctx, c, "remote", authorize, false, false, false, false, mode)
			}
			type result struct {
				receipt protocol.Receipt
				err     error
			}
			async := func(c protocol.Command, authorize func(protocol.Command) error, mode preparationMode) <-chan result {
				done := make(chan result, 1)
				wg.Add(1)
				go func() {
					defer wg.Done()
					r, err := run(c, authorize, mode)
					done <- result{r, err}
				}()
				return done
			}
			await := func(ch <-chan result) result {
				t.Helper()
				select {
				case v := <-ch:
					return v
				case <-ctx.Done():
					t.Fatal("admitted operation did not progress", ctx.Err())
					return result{}
				}
			}
			wait := func(ch <-chan struct{}) {
				t.Helper()
				select {
				case <-ch:
				case <-ctx.Done():
					t.Fatal("fixture interleaving not reached", ctx.Err())
				}
			}
			if _, err := run(first, nil, prepareDeferred); !errors.Is(err, errEnginePreparationDeferred) {
				t.Fatal("missing role did not defer preparation", err)
			}
			prepared := async(first, nil, prepareOnly)
			wait(entered)
			admitting, resume := make(chan struct{}), make(chan struct{})
			var once sync.Once
			secondResult := async(second, func(protocol.Command) error {
				once.Do(func() { close(admitting) })
				select {
				case <-resume:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}, prepareDeferred)
			wait(admitting)

			// While the missing role is being acquired, the original role's
			// typed native selection is still available, and a disjoint
			// ordinary operation can complete without waiting for acquisition.
			adapter, err := j.adapterFor(ctx, configured)
			if err != nil {
				t.Fatal(err)
			}
			got, err := adapter.(engine.NativeVersionAdapter).NativeBinding(configured)
			if err != nil || got != binding {
				t.Fatal("configured role selection changed during preparation", err)
			}
			addr := protocol.Resource{Engine: "address", Instance: "independent", Address: &protocol.LogicalAddress{IP: "192.0.2.10"}}
			unrelated := command("unrelated", "ensure", addr)
			r, err := run(unrelated, nil, prepareDeferred)
			if err != nil || r.State != "verified" || !r.Match(unrelated) || independent.count != 1 {
				t.Fatal("unrelated operation blocked or changed", r, err)
			}
			close(publish)
			p := await(prepared)
			if p.err != nil || p.receipt.ID != "" || calls.Load() != 1 || a.control.ensures.Load() != 0 {
				t.Fatal("preparation did not publish exactly once without native effects", p, calls.Load(), a.control.ensures.Load())
			}
			out, err := j.Outbox(ctx)
			if err != nil || len(out) != 1 || out[0].Receipt.ID != unrelated.ID {
				t.Fatal("preparation produced a resource receipt", out, err)
			}

			// Publication is now complete. The second command was already
			// dispatched, but its effect admission must use the current role.
			close(resume)
			s := await(secondResult)
			if s.err != nil || s.receipt.State != "verified" || !s.receipt.Match(second) {
				t.Fatalf("concurrent prepared FRP role falsely rejected: %+v %v", s.receipt, s.err)
			}
			f, err := run(first, nil, prepareDeferred)
			if err != nil || f.State != "verified" || !f.Match(first) || calls.Load() != 1 || a.control.ensures.Load() != 2 {
				t.Fatal("fresh dispatch did not continue exactly once", f, err, calls.Load(), a.control.ensures.Load())
			}
			for _, prior := range []struct {
				c protocol.Command
				r protocol.Receipt
			}{{first, f}, {second, s.receipt}} {
				replay, err := run(prior.c, nil, prepareDeferred)
				if err != nil || !replay.Equal(prior.r) || a.control.ensures.Load() != 2 || calls.Load() != 1 {
					t.Fatal("exact replay changed preparation or native effect", replay, err)
				}
			}
			// Both roles remain usable after publication. Exercise a retained
			// per-instance native choice using the existing migration fixture;
			// an ordinary operation must resolve it, not the registry default.
			c := command("configured-role", "ensure", configured)
			execute(t, j, c, "remote", "verified")
			execute(t, j, migrationCommand(t, j, "select-retained", configured, a.choices[0], a.choices[1], 0), "remote", "verified")
			verifyMigrationSelection(t, j, configured, a.choices[1])
			execute(t, j, command("retained-role", "ensure", configured), "remote", "verified")
			if a.control.ensures.Load() != 3 || a.control.applied != 1 || calls.Load() != 1 {
				t.Fatal("retained selection or previously configured role changed", a.control.ensures.Load(), a.control.applied, calls.Load())
			}
		})
	}
}
