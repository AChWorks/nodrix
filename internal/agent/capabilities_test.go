package agent

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNodeCapabilitiesDoesNotChangeJournal(t *testing.T) {
	ctx := context.Background()
	a := &fakeEngine{state: map[string]bool{}}
	j := open(t, filepath.Join(t.TempDir(), "journal.db"), a)
	defer j.Close()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	state, err := j.Status(ctx, v.Key())
	if err != nil {
		t.Fatal(err)
	}
	report, err := j.ObserveCapabilities(ctx)
	if err != nil || report.Node != "node-a" || report.Epoch != "epoch-a" || len(report.Adapters) != 1 || report.Adapters[0].Adapter != "stl" || report.Adapters[0].Qualification != "unknown" {
		t.Fatalf("report %+v err=%v", report, err)
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) || a.count != 1 {
		t.Fatal("observation changed effect receipts", err)
	}
	current, err := j.Status(ctx, v.Key())
	if err != nil || !reflect.DeepEqual(state, current) {
		t.Fatal("observation changed resource state", err)
	}
}
