package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
	"github.com/jackc/pgx/v5"
)

type writerPathRunner struct{ t *testing.T }

func (r writerPathRunner) Run(_ context.Context, task protocol.PathTask, _ string, _ func(string)) protocol.PathAttempt {
	return syntheticUDPAttempt(r.t, protocol.Command{ID: task.OperationID(), Path: &task})
}

func writerPathRuns() []protocol.PathRun {
	a := protocol.PathEndpoint{Node: "node-a", Address: "192.0.2.1"}
	b := protocol.PathEndpoint{Node: "node-b", Address: "192.0.2.2"}
	run := protocol.PathRun{ID: "writer-direct", PlanID: "writer", Revision: 1, WindowSeconds: 60, Directions: []protocol.PathDirection{
		{Direction: "a_to_b", Sender: a, Receiver: b, Port: 5201, Protocol: "udp", Streams: 1, DurationSeconds: 2},
		{Direction: "b_to_a", Sender: b, Receiver: a, Port: 5202, Protocol: "udp", Streams: 1, DurationSeconds: 2},
	}}
	service := run
	service.ID = "writer-service"
	service.Directions = append([]protocol.PathDirection(nil), run.Directions...)
	for i := range service.Directions {
		d := &service.Directions[i]
		d.Protocol = "tcp"
		d.Service = &protocol.PathService{Entry: "192.0.2.3:8100", ConnectorRole: "receiver"}
	}
	return []protocol.PathRun{run, service}
}

// Full includes the exact retained runs. Compact predates the runs, so
// each Agent contributes only its own half in an independent admission.
func captureWriterPathHistory(t *testing.T, ctx context.Context, dir string, s *controller.Store, a *Journal) {
	t.Helper()
	b, err := Open(ctx, filepath.Join(dir, "node-b.db"), "node-b", "epoch-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	nodes := []*Journal{a, b}
	for _, run := range writerPathRuns() {
		if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		ready := map[string][]protocol.PathReady{}
		dispatched := map[string]protocol.Command{}
		for range 3 {
			for _, j := range nodes {
				p, err := s.Poll(ctx, j.node, protocol.PollRequest{Version: protocol.Version, Node: j.node, Epoch: j.epoch, ConfiguredAdapters: []string{}, PathWorkload: true, PathService: true, PathReady: ready[j.node]})
				if err != nil {
					t.Fatal(err)
				}
				ready[j.node] = nil
				for _, c := range p.Commands {
					if !c.IsPathWorkload() || c.Path.RunID != run.ID {
						continue
					}
					dispatched[c.ID] = c
					if !c.Path.IsConnector() {
						ready[j.node] = append(ready[j.node], protocol.PathReady{OperationID: c.ID, Fingerprint: c.Fingerprint(), Process: protocol.Digest([]byte(c.ID)), RemainingMS: 10000})
					}
				}
			}
		}
		if len(dispatched) != 4 {
			t.Fatal("missing workload dispatch", len(dispatched))
		}
		for _, j := range nodes {
			for _, c := range dispatched {
				if c.Node != j.node {
					continue
				}
				if c.Action == protocol.PathServiceAction && !c.Path.IsConnector() && j == a {
					// The stopped journal holds an interrupted job, no receipt.
					if _, ok, err := j.admitPath(ctx, c, false); err != nil || !ok {
						t.Fatal(err)
					}
					continue
				}
				d := protocol.PathDispatch{StartAllowed: c.Action == protocol.PathDirectAction}
				if c.Path.IsConnector() {
					d.ReceiverProcess = protocol.Digest([]byte(c.Path.PeerOperationID()))
				}
				r, err := j.executePath(ctx, c, writerPathRunner{t}, d, nil, false)
				if err != nil || d.StartAllowed && (r.PathResult == nil || r.PathResult.Outcome != "completed") || !d.StartAllowed && r.State != "rejected" {
					t.Fatal("path result", err, r.State)
				}
			}
			out, err := j.Outbox(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range out {
				if !ev.Command.IsPathWorkload() {
					continue
				}
				if err := s.AcceptReceipt(ctx, j.node, ev.Receipt); err != nil {
					t.Fatal(err)
				}
				if err := j.MarkSent(ctx, ev); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func testRestoredWriterPaths(t *testing.T, ctx context.Context, s *controller.Store, generation string) {
	t.Helper()
	page, _, err := s.PathRunResults(ctx, controller.BrowseQuery{})
	if err != nil || len(page.Items) != 2 {
		t.Fatal("restored run list", err, len(page.Items))
	}
	for _, run := range writerPathRuns() {
		v, err := s.PathRun(ctx, run.ID)
		if err != nil || len(v.Children) != 4 || v.Intent.Fingerprint() != run.Fingerprint() {
			t.Fatal("restored workload identity", err)
		}
		if run.ID == "writer-direct" && v.State != "complete" {
			t.Fatal("lost receiver observations", v.Directions)
		}
		if err := s.EnqueuePathRun(ctx, run, "fixture-owner"); err == nil {
			t.Fatal("retired run replay accepted")
		}
		for _, child := range v.Children {
			c := child.Command
			want := "verified"
			if c.Action == protocol.PathServiceAction {
				want = "rejected"
				if !c.Path.IsConnector() && c.Node == "node-a" {
					want = "uncertain"
				}
			}
			if child.Receipt == nil || child.State != want || child.Receipt.Resource != c.Scope() || c.WriterGeneration == generation || v.CanCancel {
				t.Fatal("changed historical workload", c.Scope(), child.State)
			}
			if _, err := s.Authority(ctx, c.Node, c.Scope()); err == nil {
				t.Fatal("fabricated workload authority")
			}
		}
	}
	t.Log("RESTORED_WRITER_PATH_PASS bidirectional=true correlated_synthetic_udp=true rejected=true interrupted=true no_replay=true")
}

// A self-consistent pending operation must still agree with the journal
// writer chain and the independently retained sibling direction.
func testWriterPathConflicts(t *testing.T, ctx context.Context, conn *pgx.Conn, s *controller.Store, h recovery.WriterHandover, selection controller.WriterHandoverSelection) {
	t.Helper()
	for i, op := range h.Operations {
		if op.Evidence.State != "pending" {
			continue
		}
		var c protocol.Command
		if err := json.Unmarshal(op.Command, &c); err != nil {
			t.Fatal(err)
		}
		if !c.IsPathWorkload() {
			continue
		}
		before := databaseContent(t, ctx, conn)
		for _, field := range []string{"writer", "run"} {
			if field == "writer" {
				c.WriterGeneration = protocol.Digest([]byte("unbound writer"))
			} else {
				c.WriterGeneration = ""
				c.Path.RunSHA256 = protocol.Digest([]byte("different run"))
			}
			bad := h
			bad.Operations = append([]recovery.SavedWriterOperation(nil), h.Operations...)
			bad.Operations[i].Command = mustJSON(c)
			bad.Operations[i].Evidence.Fingerprint = c.Fingerprint()
			result, err := s.AdmitWriterHandover(ctx, bad, selection)
			if err == nil || result.State != "not_admitted" || !reflect.DeepEqual(before, databaseContent(t, ctx, conn)) {
				t.Fatal("workload contradiction not rejected atomically", field, err)
			}
		}
		return
	}
	t.Fatal("no interrupted path job")
}
