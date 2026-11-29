package agent

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// The journal is tested independently of the native filesystem fixture.
// This adapter exposes exactly the partial-owned observation contract.
type interruptedBackhaulFixture struct {
	engine.Backhaul
	present map[string]bool
	partial map[string]bool
	fail    bool
}

func (a *interruptedBackhaulFixture) Inspect(_ context.Context, v protocol.Resource) (engine.Observation, error) {
	present := a.present[v.Key()]
	return engine.Observation{Present: present, Exact: !present || !a.partial[v.Key()], Owned: present, Detail: "fixture readback"}, nil
}
func (a *interruptedBackhaulFixture) Ensure(_ context.Context, v protocol.Resource) error {
	if a.partial[v.Key()] {
		return engine.NoEffect(errors.New("finish owned removal"))
	}
	a.present[v.Key()] = true
	return nil
}
func (a *interruptedBackhaulFixture) Remove(_ context.Context, v protocol.Resource) error {
	if a.fail {
		a.partial[v.Key()] = true
		return errors.New("injected interruption of owned removal")
	}
	delete(a.present, v.Key())
	delete(a.partial, v.Key())
	return nil
}

func TestBackhaulRemovalJournalRecovery(t *testing.T) {
	ctx := context.Background()
	a := &interruptedBackhaulFixture{present: map[string]bool{}, partial: map[string]bool{}}
	path := filepath.Join(t.TempDir(), "journal.db")
	openJournal := func() *Journal {
		t.Helper()
		j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	j := openJournal()
	defer func() { j.Close() }()
	resource := func(id, ctl, entry string) protocol.Resource {
		return protocol.Resource{Engine: "backhaul", Instance: id, Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: ctl, Entry: entry, Backend: "localhost:9002", Credential: "fixture", UDP: true}}
	}
	v := resource("interrupted", "127.0.0.1:9000", "127.0.0.1:9001")
	sibling := resource("sibling", "127.0.0.1:9010", "127.0.0.1:9011")
	replacement := resource("replacement", v.Backhaul.Tunnel, v.Backhaul.Entry)
	execute(t, j, cmd("create", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
	a.fail = true
	old := cmd("remove-interrupted", "remove", v, 0)
	execute(t, j, old, "remote", "uncertain")
	j.Close()
	j = openJournal()
	execute(t, j, old, "remote", "uncertain")
	for _, stage := range []string{"before", "after"} {
		if stage == "after" {
			execute(t, j, cmd("reconcile", "reconcile", v, 0), "local", "verified")
			execute(t, j, old, "remote", "rejected")
		}
		r := execute(t, j, cmd("conflict-"+stage, "ensure", replacement, 0), "remote", "rejected")
		if !strings.Contains(r.Detail, "claim:") {
			t.Fatal("claim was not retained", r)
		}
	}
	execute(t, j, cmd("ensure-partial", "ensure", v, 0), "remote", "rejected")
	a.fail = false
	r := execute(t, j, cmd("finish-remove", "remove", v, 0), "remote", "verified")
	if r.Observed != "absent" {
		t.Fatal("absence not verified", r)
	}
	execute(t, j, cmd("replacement", "ensure", replacement, 0), "remote", "verified")
	if !a.present[sibling.Key()] {
		t.Fatal("sibling affected")
	}
}
