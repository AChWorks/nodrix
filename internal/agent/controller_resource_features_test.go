package agent

import (
	"context"
	"crypto/tls"
	"os"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testGREFouNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode, serverCert tls.Certificate, caDER []byte) {
	t.Helper()
	a := &fakeEngine{state: map[string]bool{}}
	n.registry["stl"] = a
	n.reopen(t, ctx)
	legacy, _ := recoveryResources()
	fou := legacy
	config := *legacy.Link
	config.Backend, config.UDPPort = protocol.STLModeGREFou, 55347
	fou.Link = &config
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
	first := enqueue("fou-head", "ensure", fou)
	second := enqueue("fou-successor", "inspect", fou)
	sibling := enqueue("fou-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"}}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("old Agent did not defer extended mode", p, err)
	}
	for _, c := range []protocol.Command{first, second} {
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "queued" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred job altered", j, e)
		}
	}
	if binary := os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER"); binary != "" {
		url, stop := startFixtureController(t, ctx, os.Getenv("NODRIX_TEST_PG_DSN"), binary, os.Getenv("NODRIX_TEST_TYPED_ROUTE_LEGACY_CONTROLLER_SHA256"), serverCert, caDER)
		currentURL := n.sync.c.URL
		n.sync.c.URL = url
		if err = n.sync.cycle(ctx); err != nil {
			stop()
			t.Fatal(err)
		}
		if a.count != 0 || n.adapter.count != 1 {
			stop()
			t.Fatal("legacy Controller executed FOU or blocked sibling", a.count, n.adapter.count)
		}
		job, e := s.Job(ctx, first.ID)
		if e != nil || job.Receipt != nil || job.Command.Fingerprint() != first.Fingerprint() {
			stop()
			t.Fatal("old Controller changed exact job", job, e)
		}
		n.sync.c.URL = currentURL
		stop()
	}
	for i, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "verified" || job.Receipt == nil || !job.Receipt.Match(c) || a.count != 1 || n.adapter.count != 1 {
			t.Fatal(i, job, e, a.count, n.adapter.count)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalTyped)
	// An earlier unsupported extended command cannot disappear from a
	// resource queue when another feature filter excludes it.
	measure := enqueue("fou-measure-block", "measure", fou)
	successor := enqueue("fou-inspect-block", "inspect", legacy)
	sibling = enqueue("fou-sibling-inspect", "inspect", n.spec)
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("unsupported earlier command overtaken", p, err)
	}
	for _, c := range []protocol.Command{measure, successor} {
		job, e := s.Job(ctx, c.ID)
		if e != nil || job.State != "queued" {
			t.Fatal("queue identity changed", job, e)
		}
	}
}
