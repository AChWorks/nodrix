package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Opt-in real-provider test. Only this test process crashes; the installed
// Agent, Controller, other Journals and all other native resources are
// outside the fixture. The explicit test-owned link and separate Journal
// are retained if any step fails; never automatically repeat an effect.
type nativeSTLReceiptCrashFixture struct {
	Resource  protocol.Resource `json:"resource"`
	STLBinary string            `json:"stl_binary"`
	STLDigest string            `json:"stl_digest"`
	IPBinary  string            `json:"ip_binary"`
}

type nativeSTLReceiptCrashAdapter struct {
	engine.STL
	phase             string
	ensures, removals int
}

func (a *nativeSTLReceiptCrashAdapter) Ensure(ctx context.Context, v protocol.Resource) error {
	a.ensures++
	if a.phase != "ensure" {
		return errors.New("unexpected repeated native ensure in receipt recovery fixture")
	}
	if err := a.STL.Ensure(ctx, v); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

func (a *nativeSTLReceiptCrashAdapter) EnsureCreated(ctx context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	a.ensures++
	if a.phase != "ensure" {
		return engine.InstanceObservation{}, errors.New("unexpected repeated native create in receipt recovery fixture")
	}
	o, err := a.STL.EnsureCreated(ctx, v)
	if err != nil {
		return o, err
	}
	os.Exit(73)
	return o, nil
}

func (a *nativeSTLReceiptCrashAdapter) Remove(ctx context.Context, v protocol.Resource) error {
	a.removals++
	if a.phase != "remove" {
		return errors.New("unexpected repeated native remove in receipt recovery fixture")
	}
	if err := a.STL.Remove(ctx, v); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

// An independent runner deliberately selects the fixture directory and
// native artifact. It is not safe to run on a production or shared node.
func TestNativeSTLReceiptCrashLab(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_NATIVE_STL_RECEIPT_CRASH")
	if dir == "" {
		t.Skip("explicit isolated native receipt crash fixture")
	}
	st, err := os.Lstat(dir)
	if os.Geteuid() != 0 || !filepath.IsAbs(dir) || err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatal("select a private, dedicated root-owned native fixture directory", err)
	}
	if owner, ok := st.Sys().(*syscall.Stat_t); !ok || owner.Uid != 0 {
		t.Fatal("fixture directory must be root-owned")
	}
	scope, err := os.ReadFile(filepath.Join(dir, "SCOPE"))
	if err != nil || strings.TrimSpace(string(scope)) != "AChWorks/nodrix isolated native receipt crash fixture" {
		t.Fatal("explicit dedicated fixture scope required", err)
	}
	n, ne := os.Readlink("/proc/self/ns/net")
	host, he := os.Readlink("/proc/1/ns/net")
	if ne != nil || he != nil || n == host {
		t.Fatal("private network namespace required")
	}
	a, ae := os.Stat(filepath.Join(dir, "stl-state"))
	b, be := os.Stat("/var/lib/simple-tun-link")
	if ae != nil || be != nil || !os.SameFile(a, b) {
		t.Fatal("private provider state mount required", ae, be)
	}
	if _, err := os.Stat("/run/systemd/system"); !os.IsNotExist(err) {
		t.Fatal("isolated systemd runtime required")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
	var f nativeSTLReceiptCrashFixture
	if err != nil || json.Unmarshal(raw, &f) != nil || f.Resource.Validate() != nil ||
		f.Resource.Engine != "stl" || f.Resource.Link == nil || f.Resource.Link.Backend != protocol.STLModeGREFou || f.Resource.Link.UDPPort == 0 ||
		!filepath.IsAbs(f.STLBinary) || !filepath.IsAbs(f.IPBinary) || !protocol.ValidDigest(f.STLDigest) {
		t.Fatal("invalid isolated native GRE-FOU fixture", err)
	}
	for _, s := range []string{f.Resource.Link.UnderlayLocal, f.Resource.Link.UnderlayPeer} {
		a, e := netip.ParseAddr(s)
		if e != nil || !a.Is4() || !a.IsPrivate() {
			t.Fatal("private IPv4 underlay required")
		}
	}
	for _, s := range []string{f.Resource.Link.Local, f.Resource.Link.Peer} {
		p, e := netip.ParsePrefix(s)
		if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
			t.Fatal("private IPv4 overlay required")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	stl := engine.STL{Binary: f.STLBinary, IP: f.IPBinary, Digest: f.STLDigest}
	if err := engine.VerifyExecutable(ctx, stl.Binary, stl.Digest); err != nil {
		t.Fatal("selected native artifact", err)
	}
	v := f.Resource
	claimCount := len(stl.Claims(v))
	if claimCount == 0 {
		t.Fatal("explicit native receiver claim required")
	}
	path := filepath.Join(dir, "journal.db")
	openJournal := func(a engine.Adapter) *Journal {
		t.Helper()
		j, err := Open(ctx, path, "receipt-crash-lab", "receipt-crash-lab", engine.Registry{"stl": a})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	command := func(id, action string, r protocol.Resource) protocol.Command {
		c := protocol.Command{ID: id, Action: action, Resource: r, Node: "receipt-crash-lab", Epoch: "receipt-crash-lab", Actor: "local-uid:0", Fence: 0}
		c.Version = c.WireVersion()
		return c
	}
	create := command("native-create", "ensure", v)
	remove := command("native-remove", "remove", v)
	if phase := os.Getenv("NODRIX_TEST_NATIVE_STL_RECEIPT_CRASH_CHILD"); phase != "" {
		a := &nativeSTLReceiptCrashAdapter{STL: stl, phase: phase}
		j := openJournal(a)
		defer j.Close()
		c := create
		if phase == "remove" {
			c = remove
		} else if phase != "ensure" {
			t.Fatal("unknown crash phase")
		}
		r, err := j.Execute(ctx, c, "remote", nil)
		t.Fatalf("native effect did not reach selected crash boundary: %+v %v", r, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture Journal must be fresh; reconcile existing evidence separately", err)
	}
	observe := func(wantPresent bool) engine.Observation {
		t.Helper()
		o, err := stl.Inspect(ctx, v)
		if err != nil || !o.Exact || o.Present != wantPresent || wantPresent && !o.Owned {
			t.Fatal("native fixture observation differs", o, err)
		}
		return o
	}
	crash := func(phase string) {
		t.Helper()
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeSTLReceiptCrashLab$", "-test.count=1", "-test.v")
		child.Env = append(os.Environ(), "NODRIX_TEST_NATIVE_STL_RECEIPT_CRASH_CHILD="+phase)
		out, err := child.CombinedOutput()
		var e *exec.ExitError
		if !errors.As(err, &e) || e.ExitCode() != 73 {
			t.Fatalf("native %s crash boundary unconfirmed: %v %s", phase, err, out)
		}
		t.Logf("NATIVE_EFFECT_BEFORE_RECEIPT phase=%s exit=73", phase)
	}
	do := func(j *Journal, c protocol.Command, source, want string) protocol.Receipt {
		t.Helper()
		r, err := j.Execute(ctx, c, source, nil)
		if err != nil || !r.Match(c) || r.State != want {
			t.Fatalf("%s: %+v %v, want %s", c.ID, r, err, want)
		}
		t.Logf("%s %s %s", c.ID, r.State, r.Detail)
		return r
	}
	claims := func(j *Journal, r protocol.Resource, want int) {
		t.Helper()
		var n int
		if err := j.db.QueryRowContext(ctx, "SELECT count(*) FROM claims WHERE resource=?", r.Key()).Scan(&n); err != nil || n != want {
			t.Fatal("fixture claim count", r.Key(), n, want, err)
		}
	}
	observe(false)
	crash("ensure")
	before := observe(true)
	nativeBefore, err := stl.ObserveInstance(ctx, v)
	if err != nil || !nativeBefore.Owned || nativeBefore.State != protocol.InstanceActive || nativeBefore.Identity == "" || nativeBefore.Revision == "" {
		t.Fatal("missing native creation identity", nativeBefore, err)
	}
	recoverAdapter := &nativeSTLReceiptCrashAdapter{STL: stl}
	j := openJournal(recoverAdapter)
	do(j, create, "remote", "uncertain")
	claims(j, v, claimCount)
	do(j, command("competing-effect", "ensure", v), "remote", "rejected")
	do(j, command("competing-takeover", "takeover", v), "local", "rejected")
	// The conflicting claim is not free during the unresolved effect.
	competing := v
	competing.Instance = "lnk_" + protocol.Digest([]byte(v.Instance + "-competing"))[:32]
	do(j, command("competing-claim", "ensure", competing), "remote", "rejected")
	claims(j, v, claimCount)
	claims(j, competing, 0)
	do(j, command("reconcile-create", "reconcile", v), "local", "verified")
	do(j, create, "remote", "verified")
	claims(j, v, claimCount)
	after := observe(true)
	nativeAfter, err := stl.ObserveInstance(ctx, v)
	if err != nil || nativeAfter != nativeBefore || before.PassiveLink == nil || after.PassiveLink == nil ||
		before.PassiveLink.Interface != after.PassiveLink.Interface || before.PassiveLink.IfIndex != after.PassiveLink.IfIndex {
		t.Fatal("reconciliation replaced or changed the native creation", nativeBefore, nativeAfter, err)
	}
	if recoverAdapter.ensures != 0 || recoverAdapter.removals != 0 {
		t.Fatal("recovery attempted another native effect")
	}
	j.Close()
	crash("remove")
	observe(false)
	j = openJournal(recoverAdapter)
	defer j.Close()
	do(j, remove, "remote", "uncertain")
	claims(j, v, claimCount)
	do(j, command("competing-recreate", "ensure", v), "remote", "rejected")
	do(j, command("reconcile-remove", "reconcile", v), "local", "verified")
	do(j, remove, "remote", "verified")
	claims(j, v, 0)
	state, err := j.Status(ctx, v.Key())
	if err != nil || state["pending"] != "" || state["managed"] != false {
		t.Fatal("native removal reconciliation not terminal", state, err)
	}
	observe(false)
	if recoverAdapter.ensures != 0 || recoverAdapter.removals != 0 {
		t.Fatal("recovery attempted another native effect")
	}
	t.Log("NATIVE_STL_RECEIPT_CRASH_PASS")
}
