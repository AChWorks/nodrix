package agent

import (
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func writerPlainMode() bool {
	return os.Getenv("NODRIX_TEST_RECOVERY_WRITER_STL_PLAIN") == "1"
}

func writerPlainResource() protocol.Resource {
	v := plainFixtureResource()
	v.Instance = "lnk_55555555555555555555555555555555"
	v.Link.Local, v.Link.Peer = "10.0.4.1/30", "10.0.4.2/30"
	return v
}

type writerPlainEvidence struct {
	Command protocol.Command
	Receipt protocol.Receipt
}

func captureWriterPlainHistory(t *testing.T, dir string, submit func(protocol.Command) (protocol.Command, protocol.Receipt)) {
	t.Helper()
	c := cmd("writer-plain-ensure", "ensure", writerPlainResource(), 0)
	c.Version = c.WireVersion()
	c, r := submit(c)
	writeManagementFixture(t, dir, "writer-stl-plain.json", writerPlainEvidence{Command: c, Receipt: r})
	t.Log("WRITER_STL_PLAIN_CAPTURE_PASS exact_config=true")
}

func testRestoredWriterPlain(t *testing.T, ctx context.Context, dir string, s *controller.Store, j *Journal, syncer *Syncer, a *fakeEngine, compact bool) {
	t.Helper()
	var saved writerPlainEvidence
	readManagementFixture(t, dir, "writer-stl-plain.json", &saved)
	v := writerPlainResource()
	historical := func() {
		t.Helper()
		got, err := s.Job(ctx, saved.Command.ID)
		if err != nil || got.State != "verified" || got.Receipt == nil ||
			!got.Receipt.Equal(saved.Receipt) || got.Command.Fingerprint() != saved.Command.Fingerprint() ||
			got.Receipt.ValidateFor(got.Command, "remote") != nil || !reflect.DeepEqual(got.Command.Resource, v) {
			t.Fatal("exact historical STL command lost", got, err)
		}
	}
	historical()
	if _, err := j.Execute(ctx, saved.Command, "remote", nil); err == nil {
		t.Fatal("retired native STL writer accepted")
	}
	unchanged := func() {
		t.Helper()
		status, err := j.Status(ctx, v.Key())
		if err != nil || status["managed"] != true || !reflect.DeepEqual(status["spec"], v) || a.count != 0 || !a.state[v.Key()] {
			t.Fatal("native config history replayed or lost", status, err)
		}
	}
	unchanged()
	fence := int64(0)
	cycle := func() {
		t.Helper()
		if err := syncer.cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if compact {
		// The source snapshot predates the selected Agent's exact native
		// configuration. Handover must not invent new central desired state.
		before, err := s.Authority(ctx, "node-a", v.Key())
		if err != nil || before["central_desired"] != nil {
			t.Fatal("unexpected invented desired state", before, err)
		}
		take := cmd("writer-plain-take", "takeover", v, 0)
		take.Version = take.WireVersion()
		r := execute(t, j, take, "local", "verified")
		if !r.LocalAuthority || r.CurrentFence != 1 {
			t.Fatal("takeover fence", r)
		}
		release := cmd("writer-plain-return", "release", v, 1)
		release.Version = release.WireVersion()
		r = execute(t, j, release, "local", "verified")
		if r.LocalAuthority || r.CurrentFence != 2 {
			t.Fatal("release fence", r)
		}
		fence = r.CurrentFence
		cycle()
		out, err := s.Authority(ctx, "node-a", v.Key())
		d, ok := out["returned_state"].(map[string]any)
		if err != nil || !ok || d["present"] != true || !reflect.DeepEqual(d["spec"], v) {
			t.Fatal("exact native authority return lost", out, err)
		}
		t.Log("RESTORED_POST_SNAPSHOT_STL_PLAIN_INTENT_PASS exact_local_return=true no_native_effect=true")
	} else {
		out, err := s.Authority(ctx, "node-a", v.Key())
		d, ok := out["central_desired"].(map[string]any)
		if err != nil || !ok || d["present"] != true || !reflect.DeepEqual(d["spec"], v) {
			t.Fatal("exact native central desired lost", out, err)
		}
	}
	read := cmd("writer-plain-current-read", "inspect", v, fence)
	read.WriterGeneration = j.writerGeneration
	read.Version = read.WireVersion()
	if err := s.Enqueue(ctx, read, read.Actor); err != nil {
		t.Fatal(err)
	}
	cycle()
	got, err := s.Job(ctx, read.ID)
	if err != nil || got.State != "verified" || got.Receipt == nil || got.Command.WriterGeneration != j.writerGeneration ||
		got.Command.Fingerprint() != read.Fingerprint() || got.Receipt.ValidateFor(got.Command, "remote") != nil {
		t.Fatal("current native STL inspection lost", got, err)
	}
	cycle()
	historical()
	unchanged()
	assertSQLiteVersion(t, j.db, journalSTLPlainBound)
	t.Log("STL_PLAIN_WRITER_HANDOVER_PASS exact_history=true old_writer_rejected=true no_native_replay=true")
}
