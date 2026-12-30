package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func fixturePathCommand(runID string) protocol.Command {
	dir := protocol.PathDirection{Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: "node-b", Address: "127.0.0.2"}, Receiver: protocol.PathEndpoint{Node: "node-a", Address: "127.0.0.1"}, Port: 5201, Protocol: "tcp", DurationSeconds: 1, Streams: 1}
	run := protocol.PathRun{ID: runID, PlanID: "fixture", Revision: 1, WindowSeconds: 20, Directions: []protocol.PathDirection{dir}}
	task := protocol.PathTask{RunID: run.ID, RunSHA256: run.Fingerprint(), PlanID: run.PlanID, Revision: run.Revision, WindowSeconds: run.WindowSeconds, Direction: dir, Role: "receiver"}
	return protocol.Command{Version: protocol.Version, ID: task.OperationID(), Node: "node-a", Epoch: "epoch-a", Actor: "owner", Action: "path_measure", Path: &task}
}

// Interrupted durable admission must not become a new native process
// after reopening, and must not leave a resource mutation pointer.
func TestPathAdmissionRecovery(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	c := fixturePathCommand("recovery-run")
	if _, ok, err := j.admitPath(ctx, c, false); err != nil || !ok {
		t.Fatal("admission", err)
	}
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateOfflineJournal(ctx, tx, 2, "node-a", "epoch-a"); err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 1 || out[0].Receipt.State != "uncertain" || out[0].Receipt.PathResult != nil {
		t.Fatal("interrupted path result", out, err)
	}
	prior := out[0].Receipt
	child, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	got, err := j.executePath(child, c, nil, protocol.PathDispatch{StartAllowed: true}, func(string) { t.Error("replayed receiver") }, false)
	if err != nil || !got.Equal(prior) {
		t.Fatal("replay changed interruption", err)
	}
	var count int
	if err = j.db.QueryRow("SELECT count(*) FROM resources").Scan(&count); err != nil || count != 0 {
		t.Fatal("fake authority", count, err)
	}
}

func TestWriterPathHistoryProjection(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	j := open(t, path, &fakeEngine{state: map[string]bool{}})
	for _, state := range []string{"rejected", "pending"} {
		c := fixturePathCommand(state)
		if _, admitted, err := j.admitPath(ctx, c, state == "rejected"); err != nil || admitted != (state == "pending") {
			t.Fatal("admit", state, err)
		}
	}
	j.Close()
	first := protocol.Digest([]byte("first"))
	if _, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", first); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "bound")
	_, manifest, err := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", archive, first, protocol.Digest([]byte("successor")))
	if err != nil {
		t.Fatal(err)
	}
	h, err := StageWriterHandover(ctx, archive, filepath.Join(root, "selected"), manifest)
	if err != nil || len(h.Resources) != 0 || len(h.Operations) != 2 {
		t.Fatal("stage independent workloads", err)
	}
	if !h.RetiredWriters[""] || !h.RetiredWriters[first] || h.RetiredWriters[h.Generation] {
		t.Fatal("wrong retired writer history")
	}
	for i, state := range []string{"rejected", "pending"} {
		c := fixturePathCommand(state)
		op := h.Operations[i]
		if op.Evidence.State != state || op.Evidence.Resource != c.Scope() || op.Evidence.Identity.ID != c.ID || op.Evidence.Fingerprint != c.Fingerprint() {
			t.Errorf("saved %s path identity changed", state)
		}
		key := op.Evidence.Identity
		project := func(c protocol.Command, scope string, receipt []byte) error {
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			_, err = recovery.ProjectManagementOperation(key, c.Node, c.Epoch, state, &scope, nil, raw, receipt, nil)
			return err
		}
		if project(c, c.Scope(), op.Receipt) != nil || project(c, c.Resource.Key(), op.Receipt) == nil {
			t.Fatal("wrong stored workload scope accepted")
		}
		key.Source = "local"
		if project(c, c.Scope(), op.Receipt) == nil {
			t.Fatal("local workload accepted")
		}
		key.Source = "remote"
		if state == "rejected" {
			r := protocol.NewReceipt(c, state, "fixture")
			r.CurrentFence = 1
			if project(c, c.Scope(), mustJSON(r)) == nil {
				t.Fatal("workload fence accepted")
			}
			r.CurrentFence, r.LocalAuthority = 0, true
			if project(c, c.Scope(), mustJSON(r)) == nil {
				t.Fatal("local workload authority accepted")
			}
		}
		c.Path.Role = "sender"
		if project(c, c.Scope(), op.Receipt) == nil {
			t.Fatal("substituted role accepted")
		}
	}
}
