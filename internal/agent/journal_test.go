package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type fakeEngine struct {
	mu      sync.Mutex
	state   map[string]bool
	count   int
	fail    bool
	entered chan string
	release chan struct{}
}

func (f *fakeEngine) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return engine.Observation{Present: f.state[v.Key()], Exact: true, Detail: "observed"}, nil
}
func (f *fakeEngine) Ensure(ctx context.Context, v protocol.Resource) error {
	if f.entered != nil {
		f.entered <- v.Key()
		select {
		case <-f.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.count++
	f.state[v.Key()] = true
	if f.fail {
		return errors.New("lost effect acknowledgement")
	}
	return nil
}
func (f *fakeEngine) Remove(_ context.Context, v protocol.Resource) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.state, v.Key())
	return nil
}
func (f *fakeEngine) Claims(v protocol.Resource) []string { return []string{v.Link.Local} }
func link(id, local, peer string) protocol.Resource {
	return protocol.Resource{Engine: "stl", Instance: "lnk_" + id, Link: &protocol.Link{Backend: "gre", UnderlayLocal: "192.0.2.1", UnderlayPeer: "192.0.2.2", Local: local, Peer: peer}}
}
func cmd(id, action string, v protocol.Resource, fence int64) protocol.Command {
	c := protocol.Command{Version: 1, ID: id, Node: "node-a", Epoch: "epoch-a", Fence: fence, Actor: "local-uid:0", Action: action, Resource: v}
	if v.Backhaul != nil {
		c.Version = c.WireVersion()
	}
	return c
}
func open(t *testing.T, path string, a engine.Adapter) *Journal {
	t.Helper()
	j, e := Open(context.Background(), path, "node-a", "epoch-a", engine.Registry{"stl": a})
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func execute(t *testing.T, j *Journal, c protocol.Command, source, state string) protocol.Receipt {
	t.Helper()
	r, e := j.Execute(context.Background(), c, source, nil)
	if e != nil {
		t.Fatal(e)
	}
	if r.State != state || !r.Match(c) {
		t.Fatalf("receipt=%+v wanted %s", r, state)
	}
	return r
}

func TestJournalReplayAuthorityAndReconciliation(t *testing.T) {
	a := &fakeEngine{state: map[string]bool{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	j := open(t, path, a)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	c := cmd("op1", "ensure", v, 0)
	r := execute(t, j, c, "remote", "verified")
	if got := execute(t, j, c, "remote", "verified"); got != r || a.count != 1 {
		t.Fatal("duplicate effect or altered receipt")
	}
	if _, e := j.Execute(context.Background(), cmd("op1", "remove", v, 0), "remote", nil); e == nil {
		t.Fatal("changed fingerprint accepted")
	}
	j2, e := Open(context.Background(), path, "node-a", "epoch-a", engine.Registry{"stl": a})
	if e == nil {
		j2.Close()
		t.Fatal("second executor admitted")
	}
	take := execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
	if take.CurrentFence != 1 || !take.LocalAuthority {
		t.Fatal("local takeover did not fence")
	}
	stale := execute(t, j, cmd("stale", "remove", v, 0), "remote", "rejected")
	if stale.CurrentFence != 1 || !stale.LocalAuthority {
		t.Fatal("stale receipt did not expose current fence")
	}
	execute(t, j, cmd("local-remove", "remove", v, 1), "local", "verified")
	execute(t, j, cmd("release", "release", v, 1), "local", "verified")
	a.fail = true
	lost := cmd("lost", "ensure", v, 2)
	execute(t, j, lost, "remote", "uncertain")
	execute(t, j, cmd("take-blocked", "takeover", v, 2), "local", "rejected")
	execute(t, j, cmd("next-blocked", "ensure", v, 2), "remote", "rejected")
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	execute(t, j, lost, "remote", "uncertain")
	if a.count != 2 {
		t.Fatal("uncertain effect replayed")
	}
	execute(t, j, cmd("readback", "reconcile", v, 2), "local", "verified")
	execute(t, j, lost, "remote", "verified")
	if a.count != 2 {
		t.Fatal("reconcile applied instead of readback")
	}
	out, e := j.Outbox(context.Background())
	if e != nil || len(out) < 7 {
		t.Fatal("durable outbox missing", e)
	}
	for _, ev := range out {
		if e = j.MarkSent(context.Background(), ev); e != nil {
			t.Fatal(e)
		}
	}
	out, e = j.Outbox(context.Background())
	if e != nil || len(out) != 0 {
		t.Fatal("outbox ack failed", e)
	}
}
func TestConcurrentDisjointClaimsAndOwnership(t *testing.T) {
	a := &fakeEngine{state: map[string]bool{}, entered: make(chan string, 3), release: make(chan struct{})}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	v2 := link("22222222222222222222222222222222", "10.0.1.1/30", "10.0.1.2/30")
	v3 := link("33333333333333333333333333333333", "10.0.0.1/30", "10.0.0.2/30")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type result struct {
		r protocol.Receipt
		e error
	}
	done := make(chan result, 2)
	for _, c := range []protocol.Command{cmd("first", "ensure", v, 0), cmd("second", "ensure", v2, 0)} {
		go func(c protocol.Command) { r, e := j.Execute(ctx, c, "remote", nil); done <- result{r, e} }(c)
	}
	for range 2 {
		select {
		case <-a.entered:
		case <-ctx.Done():
			t.Fatal("disjoint effect blocked")
		}
	}
	// The conflicting allocation shares an actual native-address write
	// boundary. It must not cross the effect boundary while the first
	// allocation is admitted; after release the durable claim rejects it.
	conflictDone := make(chan result, 1)
	go func() {
		r, e := j.Execute(ctx, cmd("conflict", "ensure", v3, 0), "remote", nil)
		conflictDone <- result{r, e}
	}()
	close(a.release)
	for range 2 {
		res := <-done
		if res.e != nil || res.r.State != "verified" {
			t.Fatalf("effect failed %+v", res)
		}
	}
	select {
	case res := <-conflictDone:
		if res.e != nil || res.r.State != "rejected" {
			t.Fatalf("overlapping allocation admitted: %+v", res)
		}
	case <-ctx.Done():
		t.Fatal("overlapping allocation did not terminate after dependency released")
	}
	v4 := link("44444444444444444444444444444444", "10.0.2.1/30", "10.0.2.2/30")
	a.mu.Lock()
	a.state[v4.Key()] = true
	a.mu.Unlock()
	execute(t, j, cmd("foreign-remove", "remove", v4, 0), "remote", "rejected")
	execute(t, j, cmd("foreign-ensure", "ensure", v4, 0), "remote", "rejected")
	execute(t, j, cmd("adopt", "adopt", v4, 0), "remote", "verified")
	execute(t, j, cmd("remove", "remove", v4, 0), "remote", "verified")
	if a.count != 2 {
		t.Fatal("adopt/rejected command invoked effect")
	}
}

type crashAdapter struct {
	marker string
	crash  bool
}

func (a crashAdapter) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	_, e := os.Stat(a.marker)
	if e == nil {
		return engine.Observation{Present: true, Exact: true, Detail: "marker observed"}, nil
	}
	if os.IsNotExist(e) {
		return engine.Observation{Exact: true, Detail: "absent"}, nil
	}
	return engine.Observation{}, e
}
func (a crashAdapter) Ensure(_ context.Context, v protocol.Resource) error {
	f, e := os.OpenFile(a.marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if _, e = f.WriteString("verified local effect"); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if a.crash {
		os.Exit(73)
	}
	return nil
}
func (a crashAdapter) Remove(_ context.Context, v protocol.Resource) error {
	return os.Remove(a.marker)
}
func (a crashAdapter) Claims(v protocol.Resource) []string { return []string{v.Link.Local} }
func TestCrashHelper(t *testing.T) {
	root := os.Getenv("NODRIX_CRASH_HELPER")
	if root == "" {
		t.Skip("subprocess helper")
	}
	j := open(t, filepath.Join(root, "journal.db"), crashAdapter{filepath.Join(root, "effect"), true})
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	_, _ = j.Execute(context.Background(), cmd("crash", "ensure", v, 0), "remote", nil)
	t.Fatal("helper did not crash at actual effect boundary")
}
func TestCrashAfterEffectBeforeReceipt(t *testing.T) {
	root := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestCrashHelper$")
	child.Env = append(os.Environ(), "NODRIX_CRASH_HELPER="+root)
	out, e := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("expected exact effect crash: %v %s", e, out)
	}
	j := open(t, filepath.Join(root, "journal.db"), crashAdapter{filepath.Join(root, "effect"), false})
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("crash", "ensure", v, 0), "remote", "uncertain")
	execute(t, j, cmd("take", "takeover", v, 0), "local", "rejected")
	execute(t, j, cmd("reconcile", "reconcile", v, 0), "local", "verified")
	execute(t, j, cmd("crash", "ensure", v, 0), "remote", "verified")
}

// This adapter proves an exact absence after failing before an effect.
type noEffect struct{ fakeEngine }

func (a *noEffect) Ensure(context.Context, protocol.Resource) error {
	return errors.New("failed before applying any resource")
}
func TestReconcileProvenAbsenceAndUnavailableAdapter(t *testing.T) {
	ctx := context.Background()
	a := &noEffect{fakeEngine{state: map[string]bool{}}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("fail", "ensure", v, 0), "remote", "uncertain")
	execute(t, j, cmd("reconcile-fail", "reconcile", v, 0), "local", "verified")
	original := execute(t, j, cmd("fail", "ensure", v, 0), "remote", "rejected")
	if original.Observed != "absent" {
		t.Fatal("original failure was not preserved", original)
	}
	status, e := j.Status(ctx, v.Key())
	if e != nil || status["pending"] != "" || status["managed"] != false {
		t.Fatal(status, e)
	}
	// A separate resource can use the formerly held claim. This still
	// fails at the synthetic engine, not at stale claim admission.
	v2 := link("22222222222222222222222222222222", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("claim-reuse", "ensure", v2, 0), "remote", "uncertain")
	unsupported := protocol.Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &protocol.Backhaul{Role: "client", Transport: "tcp", Tunnel: "127.0.0.1:12345", Credential: "fixture"}}
	r := execute(t, j, cmd("unsupported", "ensure", unsupported, 0), "remote", "rejected")
	if r.Detail != "adapter backhaul not configured" {
		t.Fatal(r)
	}
	if again := execute(t, j, cmd("unsupported", "ensure", unsupported, 0), "remote", "rejected"); again != r {
		t.Fatal("unsupported operation was not durably rejected")
	}
}

// A failed engine start can leave a fully identified owned configuration,
// without a verified running service. Reconcile must retain the claim and
// allow explicit repair; it must not turn partial state into success.
type partialEngine struct {
	fakeEngine
	partial bool
}

func (a *partialEngine) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	present := a.state[v.Key()]
	return engine.Observation{Present: present, Exact: !present || !a.partial, Owned: present, Detail: "fixture owned state"}, nil
}
func (a *partialEngine) Ensure(_ context.Context, v protocol.Resource) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state[v.Key()] = true
	a.count++
	if a.partial {
		return errors.New("owned configuration published, service start failed")
	}
	return nil
}
func TestReconcileOwnedPartialThenRepair(t *testing.T) {
	a := &partialEngine{fakeEngine: fakeEngine{state: map[string]bool{}}, partial: true}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("partial", "ensure", v, 0), "remote", "uncertain")
	execute(t, j, cmd("pending", "ensure", v, 0), "remote", "rejected")
	execute(t, j, cmd("resolve", "reconcile", v, 0), "local", "verified")
	execute(t, j, cmd("partial", "ensure", v, 0), "remote", "rejected")
	s, e := j.Status(context.Background(), v.Key())
	if e != nil || s["managed"] != true || s["pending"] != "" {
		t.Fatal(s, e)
	}
	v2 := link("22222222222222222222222222222222", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("conflict", "ensure", v2, 0), "remote", "rejected")
	a.partial = false
	execute(t, j, cmd("repair", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("remove", "remove", v, 0), "remote", "verified")
}

func TestExactObservationAndChangedOutboxAcknowledgment(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	if r := execute(t, j, cmd("inspect-absent", "inspect", v, 0), "remote", "verified"); r.Observed != "absent" {
		t.Fatal(r)
	}
	a.fail = true
	c := cmd("lost-ack", "ensure", v, 0)
	execute(t, j, c, "remote", "uncertain")
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 2 || out[1].Receipt.State != "uncertain" {
		t.Fatal(out, err)
	}
	old := out[1]
	if r := execute(t, j, cmd("readback", "reconcile", v, 0), "local", "verified"); r.Observed != "present" {
		t.Fatal(r)
	}
	// Late acknowledgment of the uncertain snapshot must not mark a
	// newer, reconciled receipt as delivered.
	if err = j.MarkSent(ctx, old); err != nil {
		t.Fatal(err)
	}
	out, err = j.Outbox(ctx)
	if err != nil || len(out) != 3 || out[1].Receipt.State != "verified" || out[1].Receipt.Observed != "present" {
		t.Fatal(out, err)
	}
	if r := execute(t, j, cmd("inspect-present", "inspect", v, 0), "remote", "verified"); r.Observed != "present" {
		t.Fatal(r)
	}
	if a.count != 1 {
		t.Fatal("readback repeated effect")
	}
}
