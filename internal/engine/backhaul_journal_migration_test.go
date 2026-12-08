//go:build linux

package engine_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/agent"
	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type backhaulMigrationPair struct {
	Server, Client protocol.Resource
}
type backhaulMigrationPhase struct {
	BootID, Root, Old, Target string
	Selected, Sibling         backhaulMigrationPair
	Commands                  []protocol.Command
	Receipts                  []protocol.Receipt
}

// Explicit roundtrip or two-phase reboot qualification. The harness does
// not reboot the host. Roundtrip uses the same upgrade, replay, reverse
// migration and retirement path in one boot; it never claims reboot evidence.
// Synthetic credentials stay in the protected native snapshot.
func TestBackhaulInstalledJournalVersionMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	base, next, root := engine.BackhaulInstalledMigrationAdaptersForTest(t, ctx)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	phase := os.Getenv("NODRIX_TEST_BACKHAUL_MIGRATION_PHASE")
	dir := filepath.Dir(root)
	path, manifest := filepath.Join(dir, "journal.db"), filepath.Join(dir, "phase.json")
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	must(err)
	bootID := strings.TrimSpace(string(boot))
	selection := func(a engine.Backhaul, v protocol.Resource) string {
		t.Helper()
		b, e := a.NativeBinding(v)
		must(e)
		return b.Selection.ID()
	}
	command := func(id, action string, v protocol.Resource) protocol.Command {
		return protocol.Command{Version: protocol.Version, ID: id, Node: "node-a", Epoch: "epoch-a", Actor: "fixture", Action: action, Resource: v}
	}
	if phase == "prepare" || phase == "roundtrip" {
		for _, f := range []string{manifest, path, base.Credentials} {
			if _, e := os.Lstat(f); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("fixture already initialized", f, e)
			}
		}
		entries, e := os.ReadDir(root)
		must(e)
		if len(entries) != 0 {
			t.Fatal("fixture root is not empty")
		}
	} else if phase != "after-reboot" {
		t.Fatal("select roundtrip, prepare or after-reboot fixture phase")
	}
	var state backhaulMigrationPhase
	if phase == "after-reboot" {
		raw, e := os.ReadFile(manifest)
		must(e)
		must(json.Unmarshal(raw, &state))
		if state.Root != root || state.BootID == bootID || state.BootID == "" ||
			len(state.Commands) != 2 || len(state.Receipts) != 2 {
			t.Fatal("no exact prepared fixture crossing a different boot")
		}
		for _, item := range []struct {
			label string
			pair  backhaulMigrationPair
		}{{"selected", state.Selected}, {"sibling", state.Sibling}} {
			p := item.pair
			for _, v := range []protocol.Resource{p.Server, p.Client} {
				if v.Validate() != nil || v.Engine != "backhaul" || v.Backhaul.Credential != item.label {
					t.Fatal("invalid retained fixture resource")
				}
				for _, a := range []string{v.Backhaul.Tunnel, v.Backhaul.Entry, v.Backhaul.Backend} {
					if a == "" {
						continue
					}
					ap, e := netip.ParseAddrPort(a)
					if e != nil || !ap.Addr().IsLoopback() {
						t.Fatal("retained fixture is not loopback-only")
					}
				}
			}
			if p.Server.Instance != item.label+"-server" || p.Client.Instance != item.label+"-client" ||
				p.Server.Backhaul.Role != "server" || p.Client.Backhaul.Role != "client" ||
				p.Server.Backhaul.Tunnel != p.Client.Backhaul.Tunnel {
				t.Fatal("wrong retained pair identity")
			}
		}
		if state.Old != selection(base, state.Selected.Server) || state.Target != selection(next, state.Selected.Server) {
			t.Fatal("retained fixture artifact identity changed")
		}
		if _, e := os.Stat(path); e != nil {
			t.Fatal("missing original Journal", e)
		}
		if _, e := os.Lstat(base.Credentials); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("provisioner inputs unexpectedly present", e)
		}
	}
	open := func() *agent.Journal {
		t.Helper()
		j, e := agent.Open(ctx, path, "node-a", "epoch-a", engine.Registry{"backhaul": base})
		must(e)
		return j
	}
	j := open()
	defer func() { j.Close() }()
	execute := func(c protocol.Command) protocol.Receipt {
		t.Helper()
		r, e := j.Execute(ctx, c, "remote", nil)
		if e != nil || r.State != "verified" || !r.Match(c) {
			t.Fatalf("%s: %+v %v", c.ID, r, e)
		}
		return r
	}
	migrate := func(id string, from, to engine.Backhaul, v protocol.Resource) (protocol.Command, protocol.Receipt) {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		rev, ok := s["repair_revision"].(string)
		if !ok || !protocol.ValidDigest(rev) {
			t.Fatal("missing exact managed revision", s)
		}
		c := command(id, protocol.EngineMigrateAction, v)
		c.EngineMigration = &protocol.EngineMigration{From: selection(from, v), To: selection(to, v), Revision: rev}
		return c, execute(c)
	}
	verify := func(a engine.Backhaul, v protocol.Resource) int {
		t.Helper()
		s, e := j.Status(ctx, v.Key())
		must(e)
		m, ok := s["engine_selection"].(map[string]any)
		if !ok || m["selected"] != selection(a, v) || s["pending"] != "" || s["managed"] != true {
			t.Fatal("wrong durable selection", s)
		}
		// The ordinary managed observer must resolve the persisted selection
		// rather than inspecting the static default's inactive unit.
		o, e := j.ObserveManagedBackhaul(ctx, v)
		if e != nil || o.Reading == nil || o.Reading.ProcessState != "verified" ||
			o.Reading.ConfigurationState != "verified" || o.Reading.UnitActiveState != "active" ||
			o.Reading.UnitFileState != "enabled" || o.Reading.MainPID == nil || *o.Reading.MainPID <= 0 {
			t.Fatal("exact effective runtime not ready", o, e)
		}
		return *o.Reading.MainPID
	}
	otherStopped := func(a engine.Backhaul, v protocol.Resource) {
		t.Helper()
		b, e := a.NativeBinding(v)
		must(e)
		raw, e := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", b.Unit, "-p", "ActiveState", "-p", "UnitFileState", "-p", "MainPID").Output()
		must(e)
		fields := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			k, val, ok := strings.Cut(line, "=")
			if ok {
				fields[k] = val
			}
		}
		if fields["ActiveState"] != "inactive" || fields["MainPID"] != "0" || fields["UnitFileState"] != "disabled" {
			t.Fatal("nonselected service not independently stopped/disabled", b.Unit, fields)
		}
	}
	var echo, echoSibling func(context.Context, string)
	if phase == "prepare" || phase == "roundtrip" {
		must(os.Mkdir(base.Credentials, 0700))
		create := func(label string) (backhaulMigrationPair, func(context.Context, string)) {
			t.Helper()
			s, c, release, echo := engine.BackhaulMigrationPairForTest(t, base.Credentials, label)
			for _, v := range []protocol.Resource{s, c} {
				o, e := base.Inspect(ctx, v)
				if e != nil || o.Present || !o.Exact {
					t.Fatal("fixture not independently absent", o, e)
				}
			}
			release()
			execute(command(label+"-server-create", "ensure", s))
			execute(command(label+"-client-create", "ensure", c))
			echo(ctx, label+" initial")
			return backhaulMigrationPair{s, c}, echo
		}
		var selected, sibling backhaulMigrationPair
		selected, echo = create("selected")
		sibling, echoSibling = create("sibling")
		must(os.Remove(filepath.Join(base.Credentials, "selected")))
		must(os.Remove(filepath.Join(base.Credentials, "sibling")))
		must(os.Remove(base.Credentials))
		siblingS, siblingC := verify(base, sibling.Server), verify(base, sibling.Client)
		state = backhaulMigrationPhase{BootID: bootID, Root: root, Old: selection(base, selected.Server), Target: selection(next, selected.Server), Selected: selected, Sibling: sibling}
		for _, step := range []struct {
			id          string
			v, peer     protocol.Resource
			peerAdapter engine.Backhaul
		}{
			{"client-upgrade", selected.Client, selected.Server, base},
			{"server-upgrade", selected.Server, selected.Client, next},
		} {
			peerPID := verify(step.peerAdapter, step.peer)
			c, r := migrate(step.id, base, next, step.v)
			state.Commands = append(state.Commands, c)
			state.Receipts = append(state.Receipts, r)
			pid := verify(next, step.v)
			otherStopped(base, step.v)
			j.Close()
			j = open()
			if !execute(c).Equal(r) {
				t.Fatal("receipt changed on reopen")
			}
			execute(command(step.id+"-inspect", "inspect", step.v))
			execute(command(step.id+"-ensure", "ensure", step.v))
			if verify(next, step.v) != pid || verify(step.peerAdapter, step.peer) != peerPID ||
				verify(base, sibling.Server) != siblingS || verify(base, sibling.Client) != siblingC {
				t.Fatal("replay or migration restarted an independent service")
			}
			echo(ctx, step.id)
			echoSibling(ctx, "sibling "+step.id)
			t.Log("BACKHAUL_INSTALLED_MIGRATION_PASS", step.id)
		}
		if phase == "prepare" {
			j.Close()
			raw, e := json.Marshal(state)
			must(e)
			f, e := os.OpenFile(manifest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			must(e)
			_, e = f.Write(raw)
			must(e)
			must(f.Sync())
			must(f.Close())
			parent, e := os.Open(dir)
			must(e)
			must(parent.Sync())
			must(parent.Close())
			t.Log("BACKHAUL_MIGRATION_PREPARED", bootID)
			return
		}
	}
	selected, sibling := state.Selected, state.Sibling
	if phase == "after-reboot" {
		echo = engine.BackhaulMigrationRebindForTest(t, selected.Server)
		echoSibling = engine.BackhaulMigrationRebindForTest(t, sibling.Server)
	}
	siblingS, siblingC := verify(base, sibling.Server), verify(base, sibling.Client)
	if phase == "after-reboot" {
		// Observe the selected boot-started services and payload BEFORE any
		// journal replay or ensure, so the latter cannot manufacture recovery.
		pids := []int{verify(next, selected.Client), verify(next, selected.Server)}
		otherStopped(base, selected.Client)
		otherStopped(base, selected.Server)
		echo(ctx, "selected after reboot")
		echoSibling(ctx, "sibling after reboot")
		for i, v := range []protocol.Resource{selected.Client, selected.Server} {
			c := state.Commands[i]
			want := command([]string{"client-upgrade", "server-upgrade"}[i], protocol.EngineMigrateAction, v)
			if c.EngineMigration == nil {
				t.Fatal("missing saved migration command")
			}
			want.EngineMigration = &protocol.EngineMigration{From: state.Old, To: state.Target, Revision: c.EngineMigration.Revision}
			if c.Fingerprint() != want.Fingerprint() || !state.Receipts[i].Match(c) || !execute(c).Equal(state.Receipts[i]) {
				t.Fatal("reboot changed exact migration receipt")
			}
			execute(command(v.Instance+"-post-boot-inspect", "inspect", v))
			execute(command(v.Instance+"-post-boot-ensure", "ensure", v))
			if verify(next, v) != pids[i] {
				t.Fatal("replay or ensure restarted boot-selected service")
			}
		}
		t.Log("BACKHAUL_INSTALLED_JOURNAL_REBOOT_PASS", state.BootID, bootID)
	} else {
		// Reopen the same durable journal before reversing the selected
		// version transition. No host or unrelated instance restart.
		j.Close()
		j = open()
		verify(next, selected.Server)
		verify(next, selected.Client)
		echo(ctx, "selected before roundtrip rollback")
		echoSibling(ctx, "sibling before roundtrip rollback")
		t.Log("BACKHAUL_INSTALLED_JOURNAL_ROUNDTRIP_PASS")
	}
	for _, step := range []struct {
		id          string
		v, peer     protocol.Resource
		peerAdapter engine.Backhaul
	}{
		{"server-rollback", selected.Server, selected.Client, next},
		{"client-rollback", selected.Client, selected.Server, base},
	} {
		peerPID := verify(step.peerAdapter, step.peer)
		c, r := migrate(step.id, next, base, step.v)
		pid := verify(base, step.v)
		otherStopped(next, step.v)
		j.Close()
		j = open()
		if !execute(c).Equal(r) {
			t.Fatal("rollback receipt changed")
		}
		if verify(base, step.v) != pid || verify(step.peerAdapter, step.peer) != peerPID ||
			verify(base, sibling.Server) != siblingS || verify(base, sibling.Client) != siblingC {
			t.Fatal("rollback or replay restarted independent service")
		}
		echo(ctx, step.id)
		echoSibling(ctx, "sibling "+step.id)
		t.Log("BACKHAUL_INSTALLED_MIGRATION_PASS", step.id)
	}
	for _, p := range []backhaulMigrationPair{selected, sibling} {
		for _, v := range []protocol.Resource{p.Client, p.Server} {
			execute(command(v.Instance+"-retire", "remove", v))
			o, e := base.Inspect(ctx, v)
			if e != nil || o.Present || !o.Exact {
				t.Fatal("retirement not verified", o, e)
			}
			otherStopped(next, v)
			s, e := j.Status(ctx, v.Key())
			must(e)
			if s["managed"] != false || s["pending"] != "" {
				t.Fatal("retirement left ownership", s)
			}
		}
	}
	entries, e := os.ReadDir(root)
	must(e)
	if len(entries) != 0 {
		t.Fatal("fixture root not empty after retirement")
	}
	t.Log("BACKHAUL_INSTALLED_JOURNAL_RETIRED_PASS")
}
