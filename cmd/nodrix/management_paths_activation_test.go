package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/AChWorks/nodrix/internal/artifact"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/deployment"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The ordinary CLI runs the exact candidate Agent in a private unit
// fixture. Only the native manager's transport is simulated. The
// executable, service ownership, config, journal, kernel process
// identity, local socket and peer-authorized readiness are real.
func TestLocalManagementPathsNativeActivation(t *testing.T) {
	binary, digest := os.Getenv("NODRIX_TEST_MANAGEMENT_BIN"), os.Getenv("NODRIX_TEST_MANAGEMENT_SHA256")
	if binary == "" && digest == "" {
		t.Skip("requires exact candidate and isolated administrator fixture")
	}
	if !filepath.IsAbs(binary) || !protocol.ValidDigest(digest) || os.Geteuid() != 0 {
		t.Fatal("select exact candidate and run in a private administrator fixture with trusted root-owned ancestry")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	obs, err := deployment.Observe(ctx, binary, nil)
	must(err)
	if obs.Disk.File == nil || obs.Disk.File.SHA256 != digest {
		t.Fatal("candidate identity mismatch")
	}
	selected := obs.Disk.File.Identity
	f := newInstallFixture(t)
	id := newIdentityFixture(t)
	blocked, _ := independentTCPPath(t, "")
	s := fixtureLocalManagement(t, id, "existing-local", "fixture-epoch", "https://"+blocked, blocked)
	req, err := prepareLocalAgentManagement(ctx, s)
	must(err)
	finishFixtureLocalManagement(t, id, s, req)
	raw, err := readIdentityPrivate(filepath.Join(s.Directory, nodeIdentityConfig))
	must(err)
	f.write(f.config, raw, 0600)
	var c agentConfig
	must(config(f.config, &c))
	f.input.Artifact, f.input.Source = selected, binary
	prepared, err := f.run(f.input, "install-prepare")
	must(err)
	if prepared.Unit == nil || prepared.Unit.Ownership == nil {
		t.Fatal("selected service was not prepared")
	}
	store, err := deployment.OpenVersionStore(ctx, f.input.Store)
	must(err)
	selection, err := store.Select(ctx, deployment.AgentRole, "", selected)
	must(err)

	native := newRouteNativeFixture(t, ctx, f, store, selection, selected)

	count := func() int { n, _ := native.counts(); return n }
	activate := func(operation string) (managementPathsActivationResult, error) {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, "recovery", "node", "management-paths", "activate",
			"-config", f.config, "-store", f.input.Store, "-unit-path", f.fragment,
			"-systemctl", f.input.Unit.Systemctl, "-busctl", f.input.Activation.Binding.Busctl,
			"-operation", operation, "-readiness-timeout", "5s")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		e := cmd.Run()
		var v managementPathsActivationResult
		if dec := json.Unmarshal(stdout.Bytes(), &v); dec != nil {
			t.Fatalf("invalid activation result: %v; %s; %s", dec, stdout.String(), stderr.String())
		}
		if e != nil {
			t.Logf("activation %s: %s", operation, stderr.String())
		}
		return v, e
	}
	first, err := activate("route-first")
	if err != nil || first.State != "local_ready" || first.Contact != "unverified" || first.Process == nil || count() != 1 {
		t.Fatal(first, err)
	}
	initialJournal, err := os.Stat(c.Journal)
	must(err)
	routes := configuredManagementPaths(c)
	routes.Primary = ""
	routes.Alternates = []string{blocked}
	saved, err := saveLocalManagementPaths(ctx, f.config, c, &routes)
	must(err)
	second, err := activate("route-second")
	if err != nil || second.State != "local_ready" || second.Contact != "unverified" || second.Process == nil ||
		second.Process.PID == first.Process.PID && second.Process.StartTicks == first.Process.StartTicks ||
		second.SelectionSHA256 != saved.Fingerprint() || count() != 2 {
		t.Fatal(second, err)
	}
	replayed, err := activate("route-second")
	if err != nil || replayed.State != "local_ready" || replayed.Process == nil || replayed.Process.PID != second.Process.PID || count() != 2 {
		t.Fatal(replayed, err)
	}
	if _, err = activate("route-first"); err == nil || count() != 2 {
		t.Fatal("conflicting retained route operation was repeated", err)
	}
	native.refuse()
	failed, err := activate("route-refused")
	if err == nil || failed.Activation == nil || failed.Activation.Phase != "restart_requested" || count() != 3 {
		t.Fatal("unchanged process was qualified as a requested restart", failed, err)
	}
	if _, err = activate("route-refused"); err == nil || count() != 3 {
		t.Fatal("uncertain native restart was replayed", err)
	}
	retained, err := os.ReadFile(f.config)
	must(err)
	journal, err := os.Stat(c.Journal)
	must(err)
	unit, err := os.ReadFile(f.fragment)
	must(err)
	if !bytes.Equal(retained, raw) || !os.SameFile(initialJournal, journal) || !bytes.Equal(unit, f.rawUnit) {
		t.Fatal("route activation replaced configuration, journal or unit")
	}
	t.Log("MANAGEMENT_PATHS_NATIVE_ACTIVATION_PASS: actual candidate, selected native process, exact replay, unchanged journal and unit, refusal reconciliation")
}

type routeNativeFixture struct {
	start  func() error
	stop   func()
	counts func() (int, int)
	refuse func()
}

func newRouteNativeFixture(t *testing.T, ctx context.Context, f *installFixture, store deployment.VersionStore, selection deployment.VersionSelection, selected artifact.Identity) *routeNativeFixture {
	t.Helper()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var mu sync.Mutex
	var child *exec.Cmd
	var done chan error
	var restarts int
	var refuse bool
	var submissions int
	var workers sync.WaitGroup
	log, err := os.Create(filepath.Join(f.dir, "agent.log"))
	must(err)

	stop := func() {
		if child == nil {
			return
		}
		_ = child.Process.Signal(os.Interrupt)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = child.Process.Kill()
			<-done
		}
		child = nil
	}
	start := func() error {
		cmd := exec.Command(selection.Executable, "agent", "-config", f.config)
		cmd.Stdout, cmd.Stderr = log, log
		if e := cmd.Start(); e != nil {
			return e
		}
		child, done = cmd, make(chan error, 1)
		ch := done
		go func() { ch <- cmd.Wait() }()
		return nil
	}
	workerExe, err := store.VerifiedExecutable(ctx, selected)
	must(err)
	manager := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/show":
			pid, active, sub := 0, "inactive", "dead"
			if child != nil {
				pid, active, sub = child.Process.Pid, "active", "running"
			}
			fmt.Fprintf(w, "Id=fixture-agent.service\nLoadState=loaded\nActiveState=%s\nSubState=%s\nMainPID=%d\nJob=\nNeedDaemonReload=no\nFragmentPath=%s\nUnitFileState=disabled\nDropInPaths=\nUser=%d\nGroup=%d\n", active, sub, pid, f.fragment, os.Getuid(), os.Getgid())
		case r.Method == "POST" && r.URL.Path == "/restart":
			restarts++
			if refuse {
				http.Error(w, "fixture refused restart", http.StatusServiceUnavailable)
				return
			}
			stop()
			if e := start(); e != nil {
				http.Error(w, e.Error(), 500)
			}
		case r.Method == "POST" && r.URL.Path == "/worker":
			data, e := io.ReadAll(io.LimitReader(r.Body, 32768))
			args := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			// The fake manager only accepts the independently retained owned plan.
			if e != nil || len(args) != 44 || args[8] != "StartTransientUnit" || args[11] != "fail" || args[31] != "ExecStart" || args[32] != "a(sasb)" || args[33] != "1" || args[34] != workerExe || args[35] != "6" || args[36] != workerExe || args[37] != "deployment-worker" || args[38] != "-plan" || args[40] != "-plan-sha256" {
				http.Error(w, "unexpected worker arguments", 400)
				return
			}
			planRaw, e := os.ReadFile(args[39])
			if e != nil || protocol.Digest(planRaw) != args[41] {
				http.Error(w, "invalid plan", 400)
				return
			}
			var p localDeploymentPlan
			if json.Unmarshal(planRaw, &p) != nil || p.Store != f.input.Store || p.Binding.Config != f.config || (p.ManagementChange == nil) == (p.TelemetryChange == nil) {
				http.Error(w, "invalid selected worker", 400)
				return
			}
			kept, e := store.ObserveWorkerPlan(ctx, p.Operation)
			if e != nil || kept.Plan != args[39] || kept.PlanIdentity.SHA256 != args[41] || kept.Unit != args[10] || kept.Worker != selected {
				http.Error(w, "worker retention mismatch", 400)
				return
			}
			cmd := exec.CommandContext(ctx, workerExe, "deployment-worker", "-plan", kept.Plan, "-plan-sha256", kept.PlanIdentity.SHA256)
			cmd.Stdout, cmd.Stderr = log, log
			if e = cmd.Start(); e != nil {
				http.Error(w, e.Error(), 500)
				return
			}
			submissions++
			workers.Add(1)
			go func() { defer workers.Done(); _ = cmd.Wait() }()
			fmt.Fprint(w, `{"type":"o","data":["/org/freedesktop/systemd1/job/123"]}`)

		default:
			http.Error(w, "unexpected native request", http.StatusBadRequest)
		}
	}))
	t.Cleanup(func() {
		mu.Lock()
		stop()
		mu.Unlock()
		workers.Wait()
		manager.Close()
		_ = log.Close()
		if t.Failed() {
			raw, _ := os.ReadFile(filepath.Join(f.dir, "agent.log"))
			if len(raw) > 16000 {
				raw = raw[len(raw)-16000:]
			}
			t.Logf("native fixture: %s", raw)
		}
	})
	f.write(f.input.Unit.Systemctl, []byte(fmt.Sprintf(`#!/bin/sh
for arg do last=$arg; done
[ "$last" = fixture-agent.service ] || exit 97
case "$4" in
show) exec curl -fsS %q/show ;;
cat) printf '# %%s\n' %q; cat %q ;;
restart) exec curl -fsS -X POST %q/restart ;;
*) exit 98;;
esac
`, manager.URL, f.fragment, f.fragment, manager.URL)), 0700)

	bus := f.input.Activation.Binding.Busctl
	must(os.Rename(bus, bus+".read"))
	f.write(bus, []byte(fmt.Sprintf(`#!/bin/sh
if [ "${9:-}" = StartTransientUnit ]; then
 printf '%%s\n' "$@" | curl -fsS -X POST --data-binary @- %q/worker
else exec %q "$@"; fi
`, manager.URL, bus+".read")), 0700)
	return &routeNativeFixture{
		start:  func() error { mu.Lock(); defer mu.Unlock(); return start() },
		stop:   func() { mu.Lock(); defer mu.Unlock(); stop() },
		counts: func() (int, int) { mu.Lock(); defer mu.Unlock(); return restarts, submissions },
		refuse: func() { mu.Lock(); defer mu.Unlock(); refuse = true },
	}
}
