package controller

import (
	"context"
	"testing"
	"time"
)

func TestRecoveryPayloadRequiresCurrentAdmittedDirection(t *testing.T) {
	at := time.Now().UTC()
	accepted := at.Add(-time.Minute)
	n := RecoveryNodeStatus{Node: "node-b", State: "contact_observed", AcceptedAt: &accepted}
	run := rankFixture("test", "baseline", 100, 0, at).View
	for i := range run.Children {
		run.Children[i].Command.WriterGeneration = "writer"
		run.Children[i].Command.Epoch = "epoch"
	}
	for _, d := range run.Directions {
		d.Receiver.Bytes = 11
	}
	got := recoveryPayload(n, run, "epoch", "writer")
	if len(got) != 1 || got[0].Sender != "node-a" || got[0].Receiver != "node-b" || got[0].Bytes != 11 {
		t.Fatalf("wrong direction: %+v", got)
	}
	none := func() {
		t.Helper()
		if len(recoveryPayload(n, run, "epoch", "writer")) != 0 {
			t.Fatal("unproven measurement credited")
		}
	}
	n.Node = "other"
	none()
	n.Node = "node-a"
	n.State = "admitted_no_contact"
	none()
	n.State = "contact_observed"
	n.AcceptedAt = nil
	none()
	n.AcceptedAt = &at
	none()
	n.AcceptedAt = &accepted
	run.Children[0].Command.Epoch = "other"
	none()
	run.Children[0].Command.Epoch = "epoch"
	run.Children[0].Command.WriterGeneration = "previous"
	none()
	run.Children[0].Command.WriterGeneration = "writer"
	run.Directions[0].State = "partial"
	none()
	run.Directions[0].State = "observed"
	run.Directions[0].Receiver.Bytes = 0
	none()
	run.Directions[0].Receiver.Bytes = 11
	run.Children[0].FinishedAt = &accepted
	none()
}

// The path fixture has a current-generation run and retained prior history.
// Exercise the exact recovery search path, including the batched run reader.
func testRecoveryNodeSnapshot(t *testing.T, ctx context.Context, s *Store) {
	t.Helper()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO writer_transitions(generation,predecessor_key,restore_operation) VALUES($1,'previous','fixture')", s.writerGeneration)
	exec("INSERT INTO writer_handover_receipts(generation,node,journal_sha256,manifest_sha256,certificate,previous_generation) VALUES($1,'a','journal','manifest','cert','')", s.writerGeneration)
	exec("UPDATE nodes SET contact_generation=$1,last_seen=now() WHERE id='a'", s.writerGeneration)
	exec("UPDATE nodes SET writer_generation='',contact_generation='',last_seen=now() WHERE id='b'")
	exec("SET LOCAL search_path=pg_catalog")
	basic, err := observeRecoveryNodes(ctx, tx, s.epoch, s.writerGeneration, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range basic {
		if n.AcceptedAt != nil || n.Name != "" || len(n.Payload) > 0 {
			t.Fatal("basic status read optional metadata")
		}
	}
	nodes, err := observeRecoveryNodes(ctx, tx, s.epoch, s.writerGeneration, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || nodes[0].State != "contact_observed" || nodes[0].AcceptedAt == nil || len(nodes[0].Payload) > 0 || nodes[1].State != "not_admitted" || nodes[1].LastContact != nil || nodes[1].Handover {
		t.Fatalf("mixed recovery evidence: %+v", nodes)
	}
}
