package deployment

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/artifact"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func workerFixtureStore(t *testing.T, source string) (VersionStore, artifact.Identity) {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "store literal $HOME")
	s, err := CreateVersionStore(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	id := versionBytes(raw)
	if _, err = s.Install(ctx, id, source); err != nil {
		t.Fatal(err)
	}
	return s, id
}

func TestWorkerExactPrivateSubmissionAndRecovery(t *testing.T) {
	ctx := context.Background()
	bin, err := exec.LookPath("cat")
	if err != nil {
		t.Fatal(err)
	}
	s, worker := workerFixtureStore(t, bin)
	plan := []byte(`{"fixture":"nonsecret plan"}`)
	op := "selected-operation"
	unit := workerUnit(s.directory, op)
	exe, err := s.VerifiedExecutable(ctx, worker)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	reply := []byte(`{"type":"o","data":["/org/freedesktop/systemd1/job/12"]}`)
	lose := true
	run := func(_ context.Context, path string, args ...string) ([]byte, error) {
		calls++
		if path != "/fixture/busctl" {
			t.Fatal("native client changed")
		}
		dir := filepath.Join(s.directory, "."+strings.TrimSuffix(unit, ".service"))
		wantPlan := filepath.Join(dir, workerPlanFile)
		// Real private plan publication exists before any manager call.
		raw, err := os.ReadFile(wantPlan)
		if err != nil || !reflect.DeepEqual(raw, plan) {
			t.Fatal("durable exact plan unavailable", err)
		}
		want := workerBusArgs(unit, exe, wantPlan, protocol.Digest(plan), uint32(os.Geteuid()), uint32(os.Getegid()))
		if !slices.Equal(args, want) || !slices.Contains(args, "fail") || !slices.Contains(args, "oneshot") || !slices.Contains(args, strings.ReplaceAll(wantPlan, "$", "$$")) {
			t.Fatal("worker native argv differs", args)
		}
		if lose {
			return nil, errors.New("fixture manager reply lost")
		}
		return reply, nil
	}
	first, err := s.scheduleWorker(ctx, op, worker, plan, "/fixture/busctl", run)
	if err == nil || first.State != "submission_unconfirmed" || first.Job != "" || calls != 1 || first.Unit != unit {
		t.Fatal(first, err, calls)
	}
	// A different plan or worker cannot silently replace the original.
	changed := []byte(`{"fixture":"changed"}`)
	if _, err = s.scheduleWorker(ctx, op, worker, changed, "/fixture/busctl", run); err == nil || calls != 1 {
		t.Fatal("changed plan submitted", err, calls)
	}
	lose = false
	got, err := s.scheduleWorker(ctx, op, worker, plan, "/fixture/busctl", run)
	if err != nil || got.State != "submitted" || got.Unit != first.Unit || got.Plan != first.Plan || got.Job != "/org/freedesktop/systemd1/job/12" || calls != 2 {
		t.Fatal(got, err, calls)
	}
	// A native success response with malformed job identity is not proof.
	reply = []byte(`{"type":"o","data":["/org/freedesktop/systemd1/job/unknown"]}`)
	got, err = s.scheduleWorker(ctx, op, worker, plan, "/fixture/busctl", run)
	if err == nil || got.State != "submission_unconfirmed" || got.Job != "" || calls != 3 {
		t.Fatal(got, err, calls)
	}
	// Replacing plan bytes, even under the same owner, invalidates replay.
	if err = os.WriteFile(first.Plan, changed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.scheduleWorker(ctx, op, worker, plan, "/fixture/busctl", run); err == nil || calls != 3 {
		t.Fatal("modified private plan submitted", err, calls)
	}
	if selected, err := s.Selected(ctx, AgentRole); err != nil || selected != "" {
		t.Fatal("submission changed role selector", selected, err)
	}
}

// The reference manager is a real selected unprivileged systemd user
// instance, not the host's privileged service scope. Only the bus selector
// differs from production. The fixture worker is a harmless owned binary
// and never calls any engine, activation or existing service operation.
func TestWorkerNativeUserManager(t *testing.T) {
	if os.Getenv("NODRIX_TEST_NATIVE_USER_WORKER") != "1" {
		t.Skip("requires explicitly selected existing unprivileged systemd user manager")
	}
	if os.Geteuid() == 0 || os.Getenv("XDG_RUNTIME_DIR") != filepath.Join("/run/user", strconv.Itoa(os.Geteuid())) {
		t.Fatal("selected unprivileged native user manager required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	root := t.TempDir()
	source := filepath.Join(root, "worker.go")
	const code = `package main
import ("crypto/sha256";"encoding/hex";"encoding/json";"os";"path/filepath")
func main(){
 if len(os.Args)!=6||os.Args[1]!="deployment-worker"||os.Args[2]!="-plan"||os.Args[4]!="-plan-sha256"{os.Exit(2)}
 raw,e:=os.ReadFile(os.Args[3]);if e!=nil{os.Exit(3)}
 id:=sha256.Sum256(raw);if hex.EncodeToString(id[:])!=os.Args[5]{os.Exit(4)}
 exe,e:=os.Readlink("/proc/self/exe");if e!=nil{os.Exit(5)}
 cg,e:=os.ReadFile("/proc/self/cgroup");if e!=nil{os.Exit(6)}
 out,_:=json.Marshal(map[string]any{"argv":os.Args,"uid":os.Geteuid(),"gid":os.Getegid(),"pid":os.Getpid(),"exe":exe,"cgroup":string(cg)})
 dir:=filepath.Dir(os.Args[3]);p:=filepath.Join(dir,"observed.partial")
 if e=os.WriteFile(p,out,0600);e!=nil{os.Exit(7)}
 if e=os.Rename(p,filepath.Join(dir,"observed.json"));e!=nil{os.Exit(8)}
}`
	file(t, source, []byte(code))
	bin := filepath.Join(root, "worker")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", bin, source).CombinedOutput(); err != nil {
		t.Fatal("fixture compile", err, string(out))
	}
	s, worker := workerFixtureStore(t, bin)
	plan := []byte(`{"fixture":"owned native user manager"}`)
	op := "native-worker-" + protocol.Digest([]byte(root))[:20]
	client, err := exec.LookPath("busctl")
	if err != nil {
		t.Fatal(err)
	}
	run := func(ctx context.Context, path string, args ...string) ([]byte, error) {
		args = slices.Clone(args)
		if args[0] != "--system" {
			t.Fatal("unexpected scope")
		}
		args[0] = "--user"
		raw, err := nativeSystemdCommand(ctx, path, args...)
		// Test-only native diagnostics: all inputs are disposable and
		// contain no credentials. Production keeps the redacted error.
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Logf("native fixture manager diagnostic: %s", strings.TrimSpace(string(exit.Stderr)))
		}
		return raw, err
	}
	got, err := s.scheduleWorker(ctx, op, worker, plan, client, run)
	if err != nil || got.State != "submitted" {
		t.Fatal("native user manager admission", got, err)
	}
	// Cleanup only this exact task-owned transient unit, including failure.
	t.Cleanup(func() {
		c, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		_ = exec.CommandContext(c, "systemctl", "--user", "stop", "--", got.Unit).Run()
	})
	var observed struct {
		Argv          []string
		UID, GID, PID int
		Exe, Cgroup   string
	}
	marker := filepath.Join(filepath.Dir(got.Plan), "observed.json")
	for {
		raw, err := os.ReadFile(marker)
		if err == nil {
			if err = json.Unmarshal(raw, &observed); err != nil {
				t.Fatal(err)
			}
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal("native worker marker unavailable", got.Unit, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	exe, err := s.VerifiedExecutable(ctx, worker)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{exe, "deployment-worker", "-plan", got.Plan, "-plan-sha256", protocol.Digest(plan)}
	cgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	if observed.UID != os.Geteuid() || observed.GID != os.Getegid() || observed.PID == os.Getpid() || observed.Exe != exe ||
		!slices.Equal(observed.Argv, want) || observed.Cgroup == string(cgroup) || !strings.Contains(observed.Cgroup, got.Unit) {
		t.Fatal("actual native worker process identity differs", observed)
	}
	// Positive marker, followed by actual disappearance of the selected
	// transient worker, not merely manager job admission.
	for {
		raw, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--property=LoadState", "--property=ActiveState", "--", got.Unit).Output()
		if err == nil && strings.Contains(string(raw), "LoadState=not-found") && strings.Contains(string(raw), "ActiveState=inactive") {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("native worker collection unverified", got.Unit, ctx.Err())
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Log("NATIVE_USER_WORKER_PASS exact private plan and literal argv, actual independent cgroup and selected account, terminal transient unit collected")
}
