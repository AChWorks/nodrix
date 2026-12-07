//go:build linux

package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Exit only the disposable executor process after the real selected native
// effect has completed, before its Journal can commit the final receipt.
type crashFRPMigration struct{ engine.FRP }

func (a crashFRPMigration) ApplyNativeMigration(ctx context.Context, v protocol.Resource, p engine.NativeMigrationPlan) error {
	if err := a.FRP.ApplyNativeMigration(ctx, v, p); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

func TestFRPInstalledJournalCrashHelper(t *testing.T) {
	raw := os.Getenv("NODRIX_TEST_FRP_JOURNAL_CRASH_COMMAND")
	if raw == "" {
		t.Skip("installed migration executor subprocess")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	base, _, root, _ := engine.FRPInstalledMigrationAdaptersForTest(t, ctx)
	var c protocol.Command
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	j, err := agent.Open(ctx, filepath.Join(filepath.Dir(root), "journal.db"), "node-a", "epoch-a", engine.Registry{"frp": crashFRPMigration{base}})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	r, err := j.Execute(ctx, c, "remote", nil)
	t.Fatal("expected actual native effect then executor interruption", r, err)
}

func TestFRPInstalledJournalVersionMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	base, next, root, credentials := engine.FRPInstalledMigrationAdaptersForTest(t, ctx)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(os.Mkdir(credentials, 0700))
	path := filepath.Join(filepath.Dir(root), "journal.db")
	open := func() *agent.Journal {
		t.Helper()
		j, err := agent.Open(ctx, path, "node-a", "epoch-a", engine.Registry{"frp": base})
		must(err)
		return j
	}
	j := open()
	defer func() { j.Close() }()
	command := func(id, action string, v protocol.Resource) protocol.Command {
		return protocol.Command{Version: protocol.Version, ID: id, Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Action: action, Resource: v}
	}
	execute := func(c protocol.Command, source, state string) protocol.Receipt {
		t.Helper()
		r, err := j.Execute(ctx, c, source, nil)
		if err != nil || r.State != state || !r.Match(c) {
			t.Fatalf("%s wanted %s: %+v %v", c.ID, state, r, err)
		}
		return r
	}
	type pair struct {
		s, c protocol.Resource
		echo func(context.Context, string)
	}
	create := func(label string) pair {
		t.Helper()
		s, c, release, retire, echo := engine.FRPMigrationPairForTest(t, credentials, label)
		for _, v := range []protocol.Resource{s, c} {
			o, err := base.Inspect(ctx, v)
			if err != nil || o.Present || !o.Exact {
				t.Fatal("fixture not independently absent", o, err)
			}
		}
		release()
		execute(command(label+"-server", "ensure", s), "remote", "verified")
		execute(command(label+"-client", "ensure", c), "remote", "verified")
		must(retire())
		echo(ctx, label+" initial")
		return pair{s, c, echo}
	}
	selected, sibling := create("selected"), create("sibling")
	must(os.Remove(credentials))
	pid := func(a engine.FRP, v protocol.Resource) int { return engine.FRPMigrationPIDForTest(t, ctx, a, v) }
	siblingS, siblingC := pid(base, sibling.s), pid(base, sibling.c)
	initialS := pid(base, selected.s)
	selection := func(a engine.FRP, v protocol.Resource) string {
		t.Helper()
		b, e := a.NativeBinding(v)
		must(e)
		return b.Selection.ID()
	}
	verifySelected := func(a engine.FRP, v protocol.Resource) {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		m, ok := s["engine_selection"].(map[string]any)
		if !ok || m["selected"] != selection(a, v) || s["pending"] != "" || s["managed"] != true {
			t.Fatal("wrong durable selection", s)
		}
	}
	migrate := func(id string, from, to engine.FRP, v protocol.Resource) protocol.Command {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		revision, ok := s["repair_revision"].(string)
		if !ok || !protocol.ValidDigest(revision) {
			t.Fatal("missing exact managed revision", s)
		}
		c := command(id, protocol.EngineMigrateAction, v)
		c.EngineMigration = &protocol.EngineMigration{From: selection(from, v), To: selection(to, v), Revision: revision}
		return c
	}

	// Native services and receiver stay running while a separate actual
	// executor owns the Journal and is interrupted at the receipt boundary.
	upgrade := migrate("client-upgrade", base, next, selected.c)
	raw, e := json.Marshal(upgrade)
	must(e)
	j.Close()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFRPInstalledJournalCrashHelper$")
	child.Env = append(os.Environ(), "NODRIX_TEST_FRP_JOURNAL_CRASH_COMMAND="+string(raw))
	output, e := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("expected native-effect interruption: %v %s", e, output)
	}
	targetPID := pid(next, selected.c)
	j = open()
	execute(upgrade, "remote", "uncertain")
	execute(command("blocked-removal", "remove", selected.c), "remote", "rejected")
	execute(command("reconcile", "reconcile", selected.c), "local", "verified")
	execute(upgrade, "remote", "verified")
	verifySelected(next, selected.c)
	execute(command("effective-inspect", "inspect", selected.c), "remote", "verified")
	execute(command("effective-ensure", "ensure", selected.c), "remote", "verified")
	if pid(next, selected.c) != targetPID || pid(base, selected.s) != initialS {
		t.Fatal("reconciliation or ordinary ensure restarted a service")
	}
	selected.echo(ctx, "journal recovered client upgrade")
	sibling.echo(ctx, "sibling after recovered upgrade")
	t.Log("FRP_INSTALLED_JOURNAL_CRASH_RECOVERY_PASS")

	for _, step := range []struct {
		id          string
		from, to    engine.FRP
		v, peer     protocol.Resource
		peerAdapter engine.FRP
	}{
		{"server-upgrade", base, next, selected.s, selected.c, next},
		{"server-rollback", next, base, selected.s, selected.c, next},
		{"client-rollback", next, base, selected.c, selected.s, base},
	} {
		peerPID := pid(step.peerAdapter, step.peer)
		c := migrate(step.id, step.from, step.to, step.v)
		execute(c, "remote", "verified")
		targetPID := pid(step.to, step.v)
		j.Close()
		j = open()
		verifySelected(step.to, step.v)
		execute(c, "remote", "verified")
		execute(command(step.id+"-inspect", "inspect", step.v), "remote", "verified")
		if pid(step.to, step.v) != targetPID || pid(step.peerAdapter, step.peer) != peerPID || pid(base, sibling.s) != siblingS || pid(base, sibling.c) != siblingC {
			t.Fatal("selected replay or unrelated service restarted")
		}
		selected.echo(ctx, "journal "+step.id)
		sibling.echo(ctx, "sibling "+step.id)
		t.Log("FRP_INSTALLED_JOURNAL_SELECTION_PASS", step.id)
	}
	for _, p := range []pair{selected, sibling} {
		for _, v := range []protocol.Resource{p.c, p.s} {
			execute(command(v.Instance+"-retire", "remove", v), "remote", "verified")
			o, e := base.Inspect(ctx, v)
			if e != nil || o.Present || !o.Exact {
				t.Fatal("fixture retirement not verified", o, e)
			}
		}
	}
	entries, e := os.ReadDir(root)
	must(e)
	if len(entries) != 0 {
		t.Fatal("fixture instance root not empty after verified retirement")
	}
	t.Log("FRP_INSTALLED_JOURNAL_RETIRED_PASS")
}
