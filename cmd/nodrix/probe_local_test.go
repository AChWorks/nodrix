package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/localapi"
)

// Real Unix peer credentials and the existing Agent policy. The normal
// unprivileged test qualifies unmatched-grant denial. Run the same binary
// in an isolated mapped-root user namespace to qualify the real authorized
// path without requiring root on the execution host.
func TestLocalProbeRouteAndCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	j, err := agent.Open(ctx, path, "fixture-node", "fixture-epoch", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	sp, err := agent.OpenTelemetrySpool(ctx, path, "fixture-node", "fixture-epoch", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	before, err := sp.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	started, finished := make(chan struct{}), make(chan struct{})
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/slow" {
			close(started)
			<-r.Context().Done()
			close(finished)
			return
		}
		w.WriteHeader(204)
	}))
	defer dest.Close()
	addr := netip.MustParseAddrPort(dest.Listener.Addr().String())
	spec := evidence.NativeProbeSpec{ID: "configured", Kind: "http", Layer: "endpoint", Address: addr.Addr().String(), Port: addr.Port(), ExpectedStatus: 204}
	slow := spec
	slow.ID, slow.Path = "slow", "/slow"
	config := &agent.ReachabilitySelection{Probes: []agent.ProbeSchedule{{Spec: spec, Interval: "1h"}, {Spec: slow, Interval: "1h"}}}
	var allow atomic.Bool
	allow.Store(true)
	native := j.Local(agent.Policy{}, 10*time.Second, config)
	completed := make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/slow/") {
			defer func() { completed <- struct{}{} }()
		}
		native.ServeHTTP(w, r)
	})
	sock := filepath.Join(root, "agent.sock")
	server, listener, err := localapi.Listen(sock, handler, func(uint32) bool { return allow.Load() })
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(listener)
	defer server.Close()
	transport := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "unix", sock)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	request := func(route string, want int) {
		t.Helper()
		req, e := http.NewRequestWithContext(ctx, "POST", "http://nodrix"+route, nil)
		if e != nil {
			t.Fatal(e)
		}
		res, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("route %s: got %d want %d", route, res.StatusCode, want)
		}
	}
	// Actual CLI contract (also exercise the built executable when supplied).
	cli := func(c context.Context, id string, success bool) {
		t.Helper()
		args := []string{"-socket", sock, "-id", id, "local-probe"}
		var out, stderr bytes.Buffer
		var e error
		if bin := os.Getenv("NODRIX_LOCAL_PROBE_BIN"); bin != "" {
			cmd := exec.CommandContext(c, bin, append([]string{"ops"}, args...)...)
			cmd.Stdout, cmd.Stderr = &out, &stderr
			e = cmd.Run()
		} else {
			e = runOpsCommand(c, args, strings.NewReader(""), &out, &stderr)
		}
		if (e == nil) != success {
			t.Fatalf("CLI success=%t err=%v output=%s stderr=%s", success, e, out.String(), stderr.String())
		}
		if success {
			var report evidence.ProbeEvidence
			if e = json.Unmarshal(out.Bytes(), &report); e != nil || report.ValidateReport() != nil || report.Outcome != "success" || report.SpecSHA256 != spec.Revision() || report.Node != "fixture-node" || report.SourceAnchor != "" || report.RuntimeOrder.Valid() {
				t.Fatal("direct measurement evidence mismatch", report, e)
			}
		} else if !strings.Contains(out.String(), "error") {
			t.Fatal("missing structured CLI error", out.String())
		}
	}
	// Invalid identifier/query rejected; handler without Unix identity denied.
	request("/v1/probes/bad%20id/measure", 400)
	request("/v1/probes/configured/measure?target=other", 400)
	rr := httptest.NewRecorder()
	native.ServeHTTP(rr, httptest.NewRequest("POST", "/v1/probes/configured/measure", nil))
	if rr.Code != 403 {
		t.Fatal("missing peer credential accepted")
	}
	allow.Store(false)
	request("/v1/probes/configured/measure", 403)
	cli(ctx, "configured", false)
	allow.Store(true)
	if os.Geteuid() != 0 {
		request("/v1/probes/configured/measure", 403)
		cli(ctx, "configured", false)
		if hits.Load() != 0 {
			t.Fatal("unmatched grant caused measurement")
		}
		t.Log("LOCAL_PROBE_UNMATCHED_GRANT_PASS real non-root Unix peer denied, no measurement")
	} else {
		request("/v1/probes/unknown/measure", 404)
		if hits.Load() != 0 {
			t.Fatal("rejected or unknown selection caused measurement")
		}
		cli(ctx, "configured", true)
		if hits.Load() != 1 {
			t.Fatal("CLI did not execute exact configured target", hits.Load())
		}
		// The real HTTP cancellation crosses the Unix socket and stops the
		// active destination request; no synthetic observer or policy seam.
		c, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			var out bytes.Buffer
			done <- runOpsCommand(c, []string{"-socket", sock, "-id", "slow", "local-probe"}, strings.NewReader(""), &out, &out)
		}()
		select {
		case <-started:
		case <-ctx.Done():
			stop()
			t.Fatal("slow measurement never started")
		}
		stop()
		select {
		case e := <-done:
			if e == nil || !errors.Is(c.Err(), context.Canceled) {
				t.Fatal("cancellation did not propagate", e)
			}
		case <-ctx.Done():
			t.Fatal("CLI cancellation stalled")
		}
		for _, ch := range []<-chan struct{}{finished, completed} {
			select {
			case <-ch:
			case <-ctx.Done():
				t.Fatal("native measurement did not terminate on cancellation")
			}
		}
		if hits.Load() != 2 {
			t.Fatal("unexpected measurement count")
		}
		t.Log("LOCAL_PROBE_AUTHORIZED_CLI_PASS real root Unix peer, exact configured target, rejection and cancellation")
	}
	after, err := sp.Stats(ctx)
	if err != nil || before != after {
		t.Fatal("direct route mutated spool", before, after, err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var operations, resources int
	if err = db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM operations),(SELECT count(*) FROM resources)").Scan(&operations, &resources); err != nil || operations != 0 || resources != 0 {
		t.Fatal("direct route created native state or receipt", operations, resources, err)
	}
	t.Log("LOCAL_PROBE_NO_RETAINED_EFFECT_PASS unchanged SQLite spool, no resource or receipt")
}
