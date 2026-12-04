//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Explicitly selected private lab guest and existing exact managed Link.
// The fixture Journal has no remote writer and uses only read-only adoption
// and explicit path measurement. Never replaces installed runtime or Link.
func TestSTLPathOfficialGuest(t *testing.T) {
	host := os.Getenv("NODRIX_TEST_STL_GUEST")
	if host == "" {
		t.Skip("select existing dedicated lab guest")
	}
	actual, err := os.Hostname()
	if err != nil || actual != host || os.Geteuid() != 0 {
		t.Fatal("exact lab guest required")
	}
	dir := os.Getenv("NODRIX_TEST_STL_GUEST_DIR")
	if filepath.Dir(dir) != "/var/lib/nodrix" || !strings.HasPrefix(filepath.Base(dir), "nodrix-stl140-") {
		t.Fatal("private lab fixture required")
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		t.Fatal("private fixture directory", err)
	}
	var run protocol.PathRun
	var resources map[string]protocol.Resource
	read := func(name string, v any) {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(raw, v); e != nil {
			t.Fatal(e)
		}
	}
	read("run.json", &run)
	read("resources.json", &resources)
	if run.Validate() != nil || len(run.Directions) != 1 {
		t.Fatal("exact isolated single direction required")
	}
	v, ok := resources[host]
	if !ok || v.Validate() != nil || v.Link == nil {
		t.Fatal("exact existing native link specification required")
	}
	d := run.Directions[0]
	role := "sender"
	if d.Receiver.Node == host {
		role = "receiver"
	} else if d.Sender.Node != host {
		t.Fatal("fixture not a selected endpoint")
	}
	task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: d, Role: role}
	c := protocol.Command{Version: protocol.Version, ID: task.OperationID(), Node: host, Epoch: "stl140-fixture", Actor: "fixture-owner", Action: protocol.PathDirectAction, Path: &task}
	rawSpec, _ := json.Marshal(v)
	if len(task.Endpoint().Dependencies) != 1 || task.Endpoint().Dependencies[0] != (protocol.ProbeDependency{Node: host, Epoch: c.Epoch, Resource: v.Key(), Fence: 0, SpecSHA256: protocol.Digest(rawSpec)}) {
		t.Fatal("exact dependency required")
	}
	digest := os.Getenv("NODRIX_TEST_STL_DIGEST")
	if !protocol.ValidDigest(digest) {
		t.Fatal("exact official digest required")
	}
	adapter := engine.STL{Binary: filepath.Join(dir, "stl"), IP: "/usr/sbin/ip", Digest: digest}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(run.WindowSeconds)*time.Second)
	defer cancel()
	path := filepath.Join(dir, "journal.db")
	j, err := Open(ctx, path, host, c.Epoch, engine.Registry{"stl": adapter})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Close() }()
	// Adopt is a verified read-only observation in this private fixture;
	// it cannot call Ensure or Remove on the installed native Link.
	adopt := protocol.Command{Version: protocol.Version, ID: "fixture-adopt", Node: host, Epoch: c.Epoch, Actor: "fixture-owner", Action: "adopt", Resource: v}
	r, err := j.Execute(ctx, adopt, "remote", nil)
	if err != nil || r.State != "verified" {
		t.Fatal("exact native adoption", r, err)
	}
	if role == "sender" {
		o, e := adapter.Inspect(ctx, v)
		if e != nil || !o.Exact || !protocol.ValidSTLThroughputRevision(o.ThroughputRevision) {
			t.Fatal("released provider exact selection unavailable", e, o.Detail)
		}
	}
	receiverToken := os.Getenv("NODRIX_TEST_STL_RECEIVER_TOKEN")
	if role == "sender" && !protocol.ValidDigest(receiverToken) {
		t.Fatal("actual receiver readiness required")
	}
	dispatch := protocol.PathDispatch{StartAllowed: true, ReceiverProcess: receiverToken}
	ready := func(token string) {
		if token != "" {
			if e := os.WriteFile(filepath.Join(dir, "ready"), []byte(token), 0600); e != nil {
				t.Error(e)
			}
		}
	}
	r, err = j.executePath(ctx, c, engine.PathRunner{}, dispatch, ready, true)
	if err != nil || r.PathResult == nil {
		t.Fatal("native attempt unavailable", r.State, err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "receipt.json"), b, 0600); err != nil {
		t.Fatal(err)
	}
	a := r.PathResult
	if a.Outcome != "completed" || a.Cleanup != "reaped" || a.Native == nil {
		t.Fatal("actual native attempt", a.Outcome, a.Reason)
	}
	if role == "sender" && a.Native.Executor != protocol.PathSTLExecutor {
		t.Fatal("provider not selected", a.Native.Executor, a.Native.Selection)
	}
	if role == "receiver" && a.Native.Executor != "iperf3" {
		t.Fatal("receiver was not independent", a.Native.Executor)
	}
	if _, e := evidence.DecodePathReport(task, c.Epoch, *a); e != nil {
		t.Fatal("actual report not qualified", e)
	}
	// Reopen the actual SQLite journal and replay the same admitted work.
	j.Close()
	j, err = Open(ctx, path, host, c.Epoch, engine.Registry{"stl": adapter})
	if err != nil {
		t.Fatal(err)
	}
	got, err := j.executePath(ctx, c, engine.PathRunner{}, dispatch, func(string) { t.Error("replay created listener") }, true)
	if err != nil || !got.Equal(r) {
		t.Fatal("retained exact receipt replay failed", err)
	}
	t.Logf("STL140_GUEST_EXECUTOR_PASS role=%s executor=%s report=%s", role, a.Native.Executor, a.ReportSHA256)
}

// Independently acquired real guest receipts are paired through the
// actual NODRIX correlation code, not through sender estimated totals.
func TestSTLPathOfficialGuestPair(t *testing.T) {
	dir := os.Getenv("NODRIX_TEST_STL_PAIR_DIR")
	if dir == "" {
		t.Skip("select retained independent guest captures")
	}
	read := func(name string, v any) {
		t.Helper()
		raw, e := os.ReadFile(filepath.Join(dir, name))
		if e != nil {
			t.Fatal(e)
		}
		if e = json.Unmarshal(raw, v); e != nil {
			t.Fatal(e)
		}
	}
	var run protocol.PathRun
	read("run.json", &run)
	if run.Validate() != nil || len(run.Directions) != 1 {
		t.Fatal("invalid retained run")
	}
	task := func(role string) protocol.Command {
		p := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: run.Directions[0], Role: role}
		return protocol.Command{Version: protocol.Version, ID: p.OperationID(), Node: p.Endpoint().Node, Epoch: "stl140-fixture", Actor: "fixture-owner", Action: protocol.PathDirectAction, Path: &p}
	}
	var sr, rr protocol.Receipt
	read("sender.json", &sr)
	read("receiver.json", &rr)
	sc, rc := task("sender"), task("receiver")
	if sr.ValidateFor(sc, "remote") != nil || rr.ValidateFor(rc, "remote") != nil || sr.PathResult == nil || rr.PathResult == nil {
		t.Fatal("retained receipt identity")
	}
	m, e := evidence.CorrelatePathReports(sc, rc, *sr.PathResult, *rr.PathResult)
	if e != nil || m.Bytes == 0 || m.GoodputBPS <= 0 || m.ReportSHA256 != rr.PathResult.ReportSHA256 {
		t.Fatal("independent native receiver correlation", m, e)
	}
	t.Logf("STL140_INDEPENDENT_PAIR_PASS protocol=%s bytes=%d goodput_bps=%.2f receiver_sha256=%s", run.Directions[0].Protocol, m.Bytes, m.GoodputBPS, m.ReportSHA256)
}
