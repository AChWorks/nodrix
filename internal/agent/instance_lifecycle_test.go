package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

type lifecycleFixture struct {
	mu      sync.Mutex
	states  map[string]engine.InstanceObservation
	calls   map[string]int
	serial  int
	loseAck bool
}

func (a *lifecycleFixture) ObserveInstance(_ context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if o, ok := a.states[v.Key()]; ok {
		return o, nil
	}
	return engine.InstanceObservation{State: protocol.InstanceAbsent}, nil
}
func (a *lifecycleFixture) Inspect(ctx context.Context, v protocol.Resource) (engine.Observation, error) {
	o, e := a.ObserveInstance(ctx, v)
	return engine.Observation{Present: o.Owned, Owned: o.Owned, Exact: !o.Owned || o.State == protocol.InstanceActive}, e
}
func (a *lifecycleFixture) Ensure(_ context.Context, v protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.serial++
	id := protocol.Digest([]byte(fmt.Sprintf("%s:%d", v.Key(), a.serial)))
	a.states[v.Key()] = engine.InstanceObservation{State: protocol.InstanceActive, Owned: true, Identity: id, Revision: id}
	a.calls["ensure:"+v.Key()]++
	return nil
}
func (a *lifecycleFixture) Remove(_ context.Context, v protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.states, v.Key())
	a.calls["remove:"+v.Key()]++
	return nil
}
func (a *lifecycleFixture) RemoveInstance(_ context.Context, v protocol.Resource, selected engine.InstanceObservation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if current, ok := a.states[v.Key()]; !ok || !current.Owned || current != selected {
		return engine.NoEffect(engine.ErrForeign)
	}
	delete(a.states, v.Key())
	a.calls["remove:"+v.Key()]++
	if a.loseAck {
		a.loseAck = false
		return errors.New("fixture removal acknowledgement lost")
	}
	return nil
}
func (a *lifecycleFixture) Claims(v protocol.Resource) []string {
	return []string{"fixture:" + v.Key()}
}
func (a *lifecycleFixture) ChangeInstance(_ context.Context, v protocol.Resource, action string, selected engine.InstanceObservation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.states[v.Key()]
	if o != selected {
		return engine.NoEffect(engine.ErrForeign)
	}
	if action == "stop" {
		o.State = protocol.InstanceStopped
	} else {
		o.State = protocol.InstanceActive
	}
	a.serial++
	o.Revision = protocol.Digest([]byte(fmt.Sprint(a.serial)))
	a.states[v.Key()] = o
	a.calls[action+":"+v.Key()]++
	if a.loseAck {
		a.loseAck = false
		return errors.New("fixture lost ACK")
	}
	return nil
}
func TestInstanceLifecycleJournal(t *testing.T) {
	testInstanceLifecycleJournal(t, false)
}

func TestNativeBackhaulInstanceLifecycleJournal(t *testing.T) {
	testInstanceLifecycleJournal(t, true)
}

func testInstanceLifecycleJournal(t *testing.T, native bool) {
	ctx := context.Background()
	a := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	reopen := func() *Journal {
		j, e := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	j := reopen()
	defer func() { j.Close() }()
	v := repairSpec()
	journalVersion, boundVersion := journalCurrent, journalRecovered
	if native {
		v.Backhaul.Transport = protocol.BackhaulTCPMux
		pool := 3
		v.Backhaul.Native = &protocol.BackhaulNativeConfig{Options: protocol.BackhaulOptions{ConnectionPool: &pool}}
		journalVersion, boundVersion = journalCurrent, journalRecovered
	}
	other := v
	other.Instance = "other"
	run := func(c protocol.Command, source, state string) protocol.Receipt {
		t.Helper()
		r := execute(t, j, c, source, state)
		if e := r.ValidateFor(c, source); e != nil {
			t.Fatalf("%s: %v receipt=%+v", c.ID, e, r)
		}
		return r
	}
	inspect := func(id, source string, fence int64) (protocol.Command, protocol.Receipt) {
		c := cmd(id, "inspect", v, fence)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		return c, run(c, source, "verified")
	}
	prepare := func(id, action, source string, fence int64) protocol.Command {
		c, r := inspect(id+"-read", source, fence)
		out, e := protocol.InstanceActionFromInspection(c, r, id, action)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	check := func(want string, managed bool) {
		t.Helper()
		status, e := j.Status(ctx, v.Key())
		if e != nil || status["desired_lifecycle"] != want || status["managed"] != managed {
			t.Fatalf("status=%+v error=%v want=%s managed=%t", status, e, want, managed)
		}
	}
	countClaims := func(v protocol.Resource, want int) {
		t.Helper()
		var n int
		if e := j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", v.Key()).Scan(&n); e != nil || n != want {
			t.Fatalf("claims=%d error=%v want=%d", n, e, want)
		}
	}
	run(cmd("ensure-a", "ensure", v, 0), "remote", "verified")
	run(cmd("ensure-b", "ensure", other, 0), "remote", "verified")
	before, _ := a.ObserveInstance(ctx, other)
	stop := prepare("stop-a", "stop", "remote", 0)
	r := run(stop, "remote", "verified")
	if r.DesiredLifecycle != protocol.InstanceStopped || r.NativeLifecycle != protocol.InstanceStopped || !r.ManagedConfigurationPresent(stop) {
		t.Fatal(r)
	}
	if again := run(stop, "remote", "verified"); again != r || a.calls["stop:"+v.Key()] != 1 {
		t.Fatal("lost-ACK replay repeated an effect")
	}
	countClaims(v, 1)
	j.Close()
	j = reopen()
	check(protocol.InstanceStopped, true)
	var version int
	if e := j.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil || version != journalVersion {
		t.Fatalf("lifecycle journal schema=%d err=%v", version, e)
	}
	run(cmd("ensure-paused", "ensure", v, 0), "remote", "rejected")
	stale := stop
	stale.ID = "stale"
	stale.Action = "restart"
	run(stale, "remote", "rejected")
	run(prepare("start-a", "start", "remote", 0), "remote", "verified")
	check(protocol.InstanceActive, true)
	run(prepare("restart-a", "restart", "remote", 0), "remote", "verified")
	if a.calls["restart:"+v.Key()] != 1 {
		t.Fatal("restart not executed")
	}
	nativeBefore, _ := a.ObserveInstance(ctx, v)
	d := prepare("detach-a", "detach", "remote", 0)
	r = run(d, "remote", "verified")
	check(protocol.InstanceDetached, false)
	nativeAfter, _ := a.ObserveInstance(ctx, v)
	if nativeAfter != nativeBefore || r.NativeLifecycle != protocol.InstanceActive || r.ManagedConfigurationPresent(d) {
		t.Fatal("detach changed native activation or management evidence")
	}
	countClaims(v, 0)
	countClaims(other, 1)
	run(cmd("no-implicit-adopt", "ensure", v, 0), "remote", "rejected")
	run(prepare("readopt-a", "adopt", "remote", 0), "remote", "verified")
	check(protocol.InstanceActive, true)
	countClaims(v, 1)
	a.loseAck = true
	lost := prepare("lost-stop", "stop", "remote", 0)
	run(lost, "remote", "uncertain")
	j.Close()
	j = reopen()
	run(cmd("reconcile-stop", "reconcile", v, 0), "remote", "verified")
	r = run(lost, "remote", "verified")
	if r.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal(r)
	}
	check(protocol.InstanceStopped, true)
	// Offline snapshot and staging keep the paused intent and its exact
	// typed history, without activating the staged workload.
	j.Close()
	root := t.TempDir()
	archive, stage := filepath.Join(root, "archive"), filepath.Join(root, "stage")
	manifest, e := BackupOfflineState(ctx, path, "node-a", "epoch-a", archive)
	if e != nil {
		t.Fatal(e)
	}
	obs, e := StageOfflineManagement(ctx, archive, stage, manifest)
	if e != nil || obs.Evidence == nil || manifest.Components[0].SchemaVersion != journalVersion {
		t.Fatalf("snapshot lifecycle evidence: %+v %v", obs, e)
	}
	found := false
	for _, r := range obs.Evidence.Resources {
		if r.Resource == v.Key() && r.Local != nil && r.Local.Managed && r.Local.DesiredLifecycle == protocol.InstanceStopped {
			found = true
		}
	}
	if !found {
		t.Fatal("staged evidence lost paused intent")
	}
	key := protocol.Digest([]byte("restored-writer-fixture"))
	restored := filepath.Join(stage, recovery.AgentJournalMember)
	if _, e = BindWriterGeneration(ctx, restored, "node-a", "epoch-a", "", key); e != nil {
		t.Fatal(e)
	}
	staged, e := Open(ctx, restored, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if e != nil {
		t.Fatal(e)
	}
	var schema int
	e = staged.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema)
	status, se := staged.Status(ctx, v.Key())
	staged.Close()
	if e != nil || se != nil || schema != boundVersion || status["desired_lifecycle"] != protocol.InstanceStopped {
		t.Fatal("bound staged intent", schema, status, e, se)
	}
	predecessor := selectedLifecyclePredecessor(t)
	if native {
		predecessor = selectedNativeBackhaulPredecessor(t)
	}
	if predecessor != "" {
		// Real bound V11 journal retaining paused intent, not a fabricated marker.
		before := fileDigest(t, restored)
		starts := a.calls["start:"+v.Key()]
		config, socket := registrationAgentConfig(t, restored, false)
		waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		raw, err := exec.CommandContext(waitCtx, predecessor, "agent", "-config", config).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(raw), fmt.Sprintf("unsupported SQLite schema %d", boundVersion)) {
			t.Fatalf("actual predecessor did not refuse bound lifecycle journal: %v %s", err, raw)
		}
		if _, err = os.Stat(socket); !os.IsNotExist(err) {
			t.Fatal("incompatible journal admitted local executor", err)
		}
		bad := filepath.Join(root, "incompatible-bound-backup")
		raw, err = exec.CommandContext(waitCtx, predecessor, "recovery", "node", "backup", "-config", config, "-artifact", bad).CombinedOutput()
		if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(raw), "unsupported saved Agent SQLite schema") {
			t.Fatalf("actual predecessor accepted bound offline recovery: %v %s", err, raw)
		}
		if _, err = os.Stat(bad); !os.IsNotExist(err) || fileDigest(t, restored) != before {
			t.Fatal("incompatible reader modified state or published backup", err)
		}
		again, err := Open(ctx, restored, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if err != nil {
			t.Fatal(err)
		}
		got, err := again.Status(ctx, v.Key())
		again.Close()
		if err != nil || got["desired_lifecycle"] != protocol.InstanceStopped || a.calls["start:"+v.Key()] != starts {
			t.Fatal("compatible reader did not preserve paused intent without an effect", got, err)
		}
		t.Logf("INSTANCE_LIFECYCLE_BOUND_JOURNAL_PREDECESSOR_PASS schema=%d actual startup and backup refusal, compatible paused readback", boundVersion)
	}
	j = reopen()
	d = prepare("detach-stopped", "detach", "remote", 0)
	r = run(d, "remote", "verified")
	check(protocol.InstanceDetached, false)
	if r.NativeLifecycle != protocol.InstanceStopped {
		t.Fatal(r)
	}
	run(prepare("adopt-stopped", "adopt", "remote", 0), "remote", "verified")
	check(protocol.InstanceStopped, true)
	run(cmd("take", "takeover", v, 0), "local", "verified")
	run(cmd("legacy-release", "release", v, 1), "local", "rejected")
	r = run(prepare("release-stopped", "release", "local", 1), "local", "verified")
	if r.CurrentFence != 2 || r.DesiredLifecycle != protocol.InstanceStopped || r.LocalAuthority {
		t.Fatal(r)
	}
	run(prepare("start-again", "start", "remote", 2), "remote", "verified")
	a.loseAck = true
	restart := prepare("lost-restart", "restart", "remote", 2)
	run(restart, "remote", "uncertain")
	run(cmd("reconcile-restart", "reconcile", v, 2), "remote", "verified")
	run(restart, "remote", "rejected")
	check(protocol.InstanceActive, true)
	c := prepare("foreign-stop", "stop", "remote", 2)
	if e := a.Ensure(ctx, v); e != nil {
		t.Fatal(e)
	}
	run(c, "remote", "rejected")
	if o, _ := a.ObserveInstance(ctx, v); o.State != protocol.InstanceActive {
		t.Fatal("stale native identity mutated")
	}
	run(prepare("final-stop", "stop", "remote", 2), "remote", "verified")
	run(cmd("remove-stopped", "remove", v, 2), "remote", "verified")
	check(protocol.InstanceAbsent, false)
	countClaims(v, 0)
	if after, _ := a.ObserveInstance(ctx, other); after != before {
		t.Fatal("unrelated instance changed")
	}
	j.Close()
	j = reopen()
	check(protocol.InstanceAbsent, false)
	t.Log("verified stop/start/restart/detach/adopt, scoped claims, durable pause, replay, reconciliation, local return, stale native selection and removal")
}

// The opt-in process tests share the same independently selected real binary.
func selectedLifecyclePredecessor(t *testing.T) string {
	t.Helper()
	path := os.Getenv("NODRIX_TEST_PRE_LIFECYCLE_BINARY")
	digest := os.Getenv("NODRIX_TEST_PRE_LIFECYCLE_SHA256")
	if path == "" && digest == "" {
		return ""
	}
	if !filepath.IsAbs(path) || !protocol.ValidDigest(digest) || fileDigest(t, path) != digest {
		t.Fatal("select the exact independently verified pre-lifecycle executable")
	}
	return path
}

func selectedNativeBackhaulPredecessor(t *testing.T) string {
	t.Helper()
	path := os.Getenv("NODRIX_TEST_PRE_BACKHAUL_BINARY")
	digest := os.Getenv("NODRIX_TEST_PRE_BACKHAUL_SHA256")
	if path == "" && digest == "" {
		return ""
	}
	if !filepath.IsAbs(path) || !protocol.ValidDigest(digest) || fileDigest(t, path) != digest {
		t.Fatal("select the exact independently verified pre-Backhaul executable")
	}
	return path
}

func TestSelectedInstanceRemovalRejection(t *testing.T) {
	identity, revision := protocol.Digest([]byte("identity")), protocol.Digest([]byte("revision"))
	guard := protocol.InstanceLifecycleSelection{NativeIdentity: identity, NativeRevision: revision}
	absentGuard := protocol.InstanceLifecycleSelection{NativeState: protocol.InstanceAbsent}
	active := engine.InstanceObservation{State: protocol.InstanceActive, Owned: true, Identity: identity, Revision: revision}
	stopped, drifted, replaced, revised := active, active, active, active
	stopped.State = protocol.InstanceStopped
	drifted.State = protocol.InstanceDrifted
	replaced.Identity = protocol.Digest([]byte("replacement"))
	revised.Revision = protocol.Digest([]byte("changed"))
	absent := engine.InstanceObservation{State: protocol.InstanceAbsent}
	present := engine.Observation{Present: true, Owned: true, Exact: true}
	incomplete := engine.Observation{Present: true, Owned: true}
	missing := engine.Observation{Exact: true}
	for _, tc := range []struct {
		name, want string
		guard      protocol.InstanceLifecycleSelection
		native     engine.InstanceObservation
		observed   engine.Observation
		err        error
	}{
		{"active", "", guard, active, present, nil},
		{"owned stopped", "", guard, stopped, incomplete, nil},
		{"owned drifted", "", guard, drifted, incomplete, nil},
		{"provider observation failure", "native instance observation unavailable", guard, active, present, errors.New("DO_NOT_RETAIN")},
		{"unqualified", "native instance identity or activation not qualified", guard, engine.InstanceObservation{}, present, nil},
		{"unexpected absence", "selected native instance is no longer present", guard, absent, missing, nil},
		{"identity changed", "native instance identity changed", guard, replaced, present, nil},
		{"revision changed", "native instance revision changed (current activation: active)", guard, revised, present, nil},
		{"ordinary absence", "native ownership not independently verified by resource readback", guard, active, missing, nil},
		{"ordinary foreign", "native ownership not independently verified by resource readback", guard, active, engine.Observation{Present: true}, nil},
		{"verified absence", "", absentGuard, absent, missing, nil},
		{"absent replaced", "native instance is no longer absent", absentGuard, active, present, nil},
		{"contradictory absence", "native absence not independently verified", absentGuard, absent, present, nil},
		{"uncertain absence", "native absence not independently verified", absentGuard, absent, engine.Observation{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := selectedRemovalRejection(tc.guard, tc.native, tc.observed, tc.err)
			if tc.want == "" {
				if got != "" {
					t.Fatal(got)
				}
			} else if !strings.HasPrefix(got, tc.want) || !strings.HasSuffix(got, "; inspect before removal") || strings.Contains(got, "DO_NOT_RETAIN") {
				t.Fatalf("want safe reason %q, got %q", tc.want, got)
			}
			// Equivalent to the existing guard: diagnostic changes never
			// widen selected removal or substitute one readback for another.
			matches := tc.err == nil && exactLifecycleObservation(tc.native)
			if tc.guard.NativeState == protocol.InstanceAbsent {
				matches = matches && tc.native.State == protocol.InstanceAbsent && tc.observed.Exact && !tc.observed.Present
			} else {
				matches = matches && tc.native.Owned && tc.native.Identity == tc.guard.NativeIdentity && tc.native.Revision == tc.guard.NativeRevision && tc.observed.Present && tc.observed.Owned
			}
			if matches != (got == "") {
				t.Fatal("selected removal admission changed")
			}
		})
	}
}

func TestSelectedInstanceRemovalJournal(t *testing.T) {
	ctx := context.Background()
	a := &lifecycleFixture{states: map[string]engine.InstanceObservation{}, calls: map[string]int{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Close() }()
	v := repairSpec()
	other := v
	other.Instance = "independent"
	run := func(c protocol.Command, state string) protocol.Receipt {
		t.Helper()
		r := execute(t, j, c, "remote", state)
		if e := r.ValidateFor(c, "remote"); e != nil {
			t.Fatalf("%s: %v", c.ID, e)
		}
		return r
	}
	selection := func(id, action string) protocol.Command {
		t.Helper()
		c := cmd(id+"-inspect", "inspect", v, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		r := run(c, "verified")
		out, e := protocol.InstanceActionFromInspection(c, r, id, action)
		if e != nil {
			t.Fatal(e)
		}
		return out
	}
	countClaims := func(resource protocol.Resource, want int) {
		t.Helper()
		var count int
		if e := j.db.QueryRow("SELECT count(*) FROM claims WHERE resource=?", resource.Key()).Scan(&count); e != nil || count != want {
			t.Fatalf("claims=%d want=%d err=%v", count, want, e)
		}
	}
	run(cmd("initial", "ensure", v, 0), "verified")
	run(cmd("independent", "ensure", other, 0), "verified")
	before, _ := a.ObserveInstance(ctx, other)
	stale := selection("stale-remove", "remove")
	run(selection("stop", "stop"), "verified")
	run(stale, "rejected")
	countClaims(v, 1)
	staleNative := selection("stale-native", "remove")
	a.mu.Lock()
	native := a.states[v.Key()]
	native.Revision = protocol.Digest([]byte("changed-outside-journal"))
	a.states[v.Key()] = native
	a.mu.Unlock()
	if r := run(staleNative, "rejected"); !strings.Contains(r.Detail, "native instance revision changed") {
		t.Fatal("stale native revision diagnostic", r.Detail)
	}
	if a.calls["remove:"+v.Key()] != 0 {
		t.Fatal("stale command removed an instance")
	}
	selected := selection("exact-stopped", "remove")
	a.loseAck = true
	run(selected, "uncertain")
	countClaims(v, 1)
	if a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("removal was not attempted exactly once")
	}
	j.Close()
	j, err = Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if err != nil {
		t.Fatal(err)
	}
	run(cmd("reconcile-remove", "reconcile", v, 0), "verified")
	r := run(selected, "verified")
	if r.Observed != "absent" || r.ManagedConfigurationPresent(selected) || a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("reconciliation repeated effect or lacked absence")
	}
	countClaims(v, 0)
	countClaims(other, 1)
	if after, _ := a.ObserveInstance(ctx, other); after != before {
		t.Fatal("independent resource changed")
	}
	// A new native incarnation must not be removed by replaying the old job.
	run(cmd("recreate", "ensure", v, 0), "verified")
	run(selected, "verified")
	if a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("replayed removal removed replacement")
	}
	countClaims(v, 1)
	a.mu.Lock()
	delete(a.states, v.Key())
	a.mu.Unlock()
	absent := selection("absent-remove", "remove")
	if absent.InstanceLifecycle.NativeState != protocol.InstanceAbsent {
		t.Fatal(absent)
	}
	// A replacement appearing after the exact absent observation is not
	// selected by that removal.
	a.mu.Lock()
	a.states[v.Key()] = native
	a.mu.Unlock()
	if r := run(absent, "rejected"); !strings.Contains(r.Detail, "native instance is no longer absent") {
		t.Fatal("changed absence diagnostic", r.Detail)
	}
	countClaims(v, 1)
	if a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("absent selection removed replacement")
	}
	a.mu.Lock()
	delete(a.states, v.Key())
	a.mu.Unlock()
	r = run(selection("settle-absent", "remove"), "verified")
	if r.Observed != "absent" || a.calls["remove:"+v.Key()] != 1 {
		t.Fatal("absent claim settlement invoked native removal")
	}
	countClaims(v, 0)
	run(cmd("ordinary-recreate", "ensure", v, 0), "verified")
	// The unselected ordinary native Remove remains available.
	run(cmd("ordinary-remove", "remove", v, 0), "verified")
	countClaims(v, 0)
}
