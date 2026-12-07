package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func plainFixtureResource() protocol.Resource {
	v, _ := recoveryResources()
	v.Link.Backend = protocol.STLModeIPIPGue
	v.Link.UDPPort = 55348
	v.Link.Native = &protocol.STLPlainConfig{MTU: &protocol.STLMTUPolicy{Mode: "manual", Bytes: 1280}}
	return v
}

func testSTLPlainNegotiation(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := &fakeEngine{state: map[string]bool{}}
	n.registry["stl"] = a
	n.reopen(t, ctx)
	v := plainFixtureResource()
	enqueue := func(id, action string, r protocol.Resource) protocol.Command {
		t.Helper()
		c := cmd(id, action, r, 0)
		c.Node, c.Version = n.id, c.WireVersion()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		job, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return job.Command
	}
	first := enqueue("plain-head", "ensure", v)
	second := enqueue("plain-successor", "inspect", v)
	sibling := enqueue("plain-independent", "ensure", n.spec)
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: "epoch-a", ConfiguredAdapters: []string{"stl", "address"}, ResourceFeatures: slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == protocol.ResourceFeatureSTLPlain })}
	p, err := s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("predecessor agent queue boundary", p, err)
	}
	for _, c := range []protocol.Command{first, second, sibling} {
		if err = n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "verified" || j.Receipt == nil || j.Command.Fingerprint() != c.Fingerprint() || j.Receipt.ValidateFor(c, "remote") != nil || a.count != 1 || n.adapter.count != 1 {
			t.Fatal("plain native negotiated receipt", j, e)
		}
	}
	assertSQLiteVersion(t, n.j.db, journalSTLPlain)
	n.reopen(t, ctx)
	assertSQLiteVersion(t, n.j.db, journalSTLPlain)
	legacy, _ := recoveryResources()
	measure := enqueue("plain-measure-block", "measure", v)
	successor := enqueue("plain-legacy-inspect", "inspect", legacy)
	sibling = enqueue("plain-independent-inspect", "inspect", n.spec)
	p, err = s.Poll(ctx, n.id, report)
	if err != nil || len(p.Commands) != 1 || p.Commands[0].ID != sibling.ID {
		t.Fatal("unsupported earlier command overtaken", p, err)
	}
	for _, c := range []protocol.Command{measure, successor} {
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != "queued" || j.Command.Fingerprint() != c.Fingerprint() {
			t.Fatal("deferred operation altered", j, e)
		}
	}
	conn, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var version int
	if err = conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version); err != nil || version != 9 {
		t.Fatal("plain controller schema", version, err)
	}
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	out, err := reopened.Authority(ctx, n.id, v.Key())
	raw, _ := json.Marshal(out["central_desired"])
	var desired struct {
		Spec    protocol.Resource
		Present bool
	}
	if err != nil || json.Unmarshal(raw, &desired) != nil || !desired.Present || !reflect.DeepEqual(desired.Spec, v) {
		t.Fatal("lost native desired intent", string(raw), err)
	}
	t.Log("STL_PLAIN_POSTGRES_MTLS_PASS")
}

func TestSTLPlainWriterBinding(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	a := &fakeEngine{state: map[string]bool{}}
	v := plainFixtureResource()
	j := open(t, path, a)
	c := cmd("plain-ensure", "ensure", v, 0)
	c.Version = c.WireVersion()
	execute(t, j, c, "remote", "verified")
	assertSQLiteVersion(t, j.db, journalSTLPlain)
	j.Close()
	generation := protocol.Digest([]byte("stl-plain-writer"))
	backup := filepath.Join(root, "bound-backup")
	b, m, e := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", backup, "", generation)
	if e != nil || b.Generation != generation || m.Components[0].SchemaVersion != journalSTLPlainBound {
		t.Fatal(b, m, e)
	}
	h, e := StageWriterHandover(ctx, backup, filepath.Join(root, "handover"), m)
	if e != nil || h.Generation != generation || h.PreviousGeneration != "" {
		t.Fatal("bound plain history", e)
	}
	j = open(t, path, a)
	defer j.Close()
	if j.writerGeneration != generation {
		t.Fatal("lost new writer")
	}
	if _, e = j.Execute(ctx, c, "remote", nil); e == nil {
		t.Fatal("retired writer accepted")
	}
	c.ID, c.WriterGeneration = "plain-successor", generation
	execute(t, j, c, "remote", "verified")
	if a.count != 1 {
		t.Fatal("retained native effect replayed", a.count)
	}
	assertSQLiteVersion(t, j.db, journalSTLPlainBound)
	t.Log("STL_PLAIN_BOUND_WRITER_PASS")
}
