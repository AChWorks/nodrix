package agent

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Use the real Controller/SQLite/mTLS fixture, not mock HTTP admission.
// The native effect adapter is intentionally a fixture: this does not
// qualify kernel or peer traffic behavior.
func testTypedRouteNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	r := &routeFixtureEngine{state: map[string]bool{}}
	n.registry["route"] = r
	n.reopen(t, ctx)
	legacy := fixtureBinding("typed-route", "lnk_11111111111111111111111111111111", 20)
	typed := legacy
	binding := *legacy.Route
	ref := binding.Attachment()
	binding.LinkID = ""
	binding.AttachmentRef = &ref
	typed.Route = &binding
	enqueue := func(id, action string, v protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, v, 0)
		c.Node = n.id
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("typed-head", "ensure", typed)
	second := enqueue("typed-successor", "inspect", legacy)
	sibling := enqueue("typed-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"route", "address"}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent poll did not preserve typed head or sibling", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		j, err := s.Job(ctx, c.ID)
		if err != nil || j.State != "queued" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred job altered", j, err)
		}
	}
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	j, err := s.Job(ctx, first.ID)
	if err != nil || j.State != "verified" || j.Receipt == nil || !j.Receipt.Match(first) || r.count != 1 {
		t.Fatal("typed route negotiation or exact receipt failed", j, err)
	}
	if err = n.sync.cycle(ctx); err != nil {
		t.Fatal(err)
	}
	j, err = s.Job(ctx, second.ID)
	if err != nil || j.State != "verified" || j.Receipt == nil || !j.Receipt.Match(second) {
		t.Fatal("successor did not progress", j, err)
	}
	j, err = s.Job(ctx, sibling.ID)
	if err != nil || j.State != "verified" || n.adapter.count != 1 {
		t.Fatal("independent operation did not progress", j, err)
	}
}
