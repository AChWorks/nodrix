package agent

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/protocol"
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
