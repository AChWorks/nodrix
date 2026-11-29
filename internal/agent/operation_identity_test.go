package agent

import (
	"context"
	"path/filepath"
	"testing"
)

func TestOperationIdentitySeparateSources(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	local := cmd("shared", "takeover", v, 0)
	remote := cmd("shared", "ensure", v, 0)
	l := execute(t, j, local, "local", "verified")
	r := execute(t, j, remote, "remote", "rejected")
	if a.count != 0 || !r.LocalAuthority || r.CurrentFence != 1 || r == l {
		t.Fatal("fencing or source identity lost", l, r)
	}
	execute(t, j, cmd("release", "release", v, 1), "local", "verified")
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	if got := execute(t, j, local, "local", "verified"); got != l {
		t.Fatal("local replay changed")
	}
	if got := execute(t, j, remote, "remote", "rejected"); got != r {
		t.Fatal("remote replay changed")
	}
	if _, err := j.Execute(ctx, cmd("shared", "inspect", v, 2), "remote", nil); err == nil {
		t.Fatal("same-source changed fingerprint admitted")
	}
	execute(t, j, cmd("after-collision", "ensure", v, 2), "remote", "verified")
	if a.count != 1 {
		t.Fatal("new effect did not progress exactly once")
	}
	out, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range out {
		if ev.Command.ID == "shared" && ev.Source == "local" {
			if err = j.MarkSent(ctx, ev); err != nil {
				t.Fatal(err)
			}
		}
	}
	out, err = j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range out {
		if ev.Command.ID == "shared" {
			if ev.Source != "remote" || ev.Receipt != r {
				t.Fatal("ack crossed namespaces", ev)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("remote receipt lost")
	}
}

func TestOperationIdentityMigrationAndPendingReconcile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}, fail: true}
	j := open(t, path, a)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	prior := cmd("legacy-pending", "ensure", v, 0)
	execute(t, j, prior, "remote", "uncertain")
	// Reconstruct the exact v1 on-disk representation including a pending
	// operation before its terminal receipt, simulating interruption.
	if _, err := j.db.ExecContext(ctx, "UPDATE operations SET id=substr(id,instr(id,':')+1),state='pending',receipt=NULL; UPDATE resources SET pending='legacy-pending'; PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	s, err := j.Status(ctx, v.Key())
	if err != nil || s["pending"] != prior.ID || s["pending_source"] != "remote" {
		t.Fatalf("pending identity lost: %+v %v", s, err)
	}
	execute(t, j, prior, "remote", "uncertain")
	// A local reconciliation can even use the same wire ID. It updates
	// only the original remote receipt and its own local receipt.
	local := cmd(prior.ID, "reconcile", v, 0)
	execute(t, j, local, "local", "verified")
	r := execute(t, j, prior, "remote", "verified")
	if r.Observed != "present" || a.count != 1 {
		t.Fatal("migration repeated or lost original effect", r)
	}
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 2 {
		t.Fatal("migration lost either evidence", out, err)
	}
	if out[0].Source != "remote" || out[0].Command.ID != prior.ID || out[1].Source != "local" || out[1].Command.ID != prior.ID {
		t.Fatal("wrong evidence identity", out)
	}
	// Same-source fingerprint is still immutable.
	changed := prior
	changed.Action = "remove"
	if _, err := j.Execute(ctx, changed, "remote", nil); err == nil {
		t.Fatal("changed replay admitted")
	}
}

func TestOperationIdentityMigrationPreservesReceiptsAndClaims(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, path, a)
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	create := cmd("legacy-ensure", "ensure", v, 0)
	inspect := cmd("legacy-local", "inspect", v, 0)
	created := execute(t, j, create, "remote", "verified")
	inspected := execute(t, j, inspect, "local", "verified")
	out, err := j.Outbox(ctx)
	if err != nil || len(out) != 2 || out[0].Receipt != created || out[1].Receipt != inspected {
		t.Fatal("initial evidence", out, err)
	}
	if err = j.MarkSent(ctx, out[0]); err != nil {
		t.Fatal(err)
	}
	if _, err = j.db.ExecContext(ctx, "UPDATE operations SET id=substr(id,instr(id,':')+1); PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	j.Close()
	j = open(t, path, a)
	defer j.Close()
	out, err = j.Outbox(ctx)
	if err != nil || len(out) != 1 || out[0].Receipt != inspected || out[0].Source != "local" {
		t.Fatal("migration changed outbox", out, err)
	}
	if execute(t, j, create, "remote", "verified") != created || execute(t, j, inspect, "local", "verified") != inspected || a.count != 1 {
		t.Fatal("migration changed terminal receipts or duplicated effect")
	}
	conflict := link("22222222222222222222222222222222", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("conflicting", "ensure", conflict, 0), "remote", "rejected")
	if a.count != 1 {
		t.Fatal("migration lost existing claim")
	}
}
