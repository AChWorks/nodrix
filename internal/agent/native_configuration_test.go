package agent

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

// Reuse the established durable synthetic native lifecycle. Only native
// effects are synthetic; admission, claims, SQLite and receipt history
// are the actual application path.
func (a certificateFixture) PrepareConfigurationApplication(ctx context.Context, from, to protocol.Resource, selected engine.InstanceObservation, activation, op string) (engine.NativeCertificatePlan, error) {
	var p engine.NativeCertificatePlan
	o, e := a.ObserveInstance(ctx, from)
	if e != nil || o != selected {
		return p, engine.ErrForeign
	}
	source, e := a.NativeBinding(from)
	if e != nil {
		return p, e
	}
	target, e := a.NativeBinding(to)
	if e != nil {
		return p, e
	}
	marker := func(b engine.NativeVersionBinding) map[string]any {
		return map[string]any{"Resource": b.Resource, "Spec": b.Spec, "Binary": b.Selection.Digest, "Unit": b.OwnerUnit, "Config": protocol.Digest([]byte("fixture config " + b.Spec))}
	}
	raw, e := json.Marshal(map[string]any{"Source": source, "Target": target, "Selected": selected, "Activation": activation, "Configuration": true,
		"Snapshot": map[string]any{"Before": map[string]any{"Dev": 1, "Ino": 2, "Marker": marker(source)}, "After": marker(target), "Operation": op}})
	if e != nil {
		return p, e
	}
	e = json.Unmarshal(raw, &p)
	return p, e
}

func configurationCommand(t *testing.T, j *Journal, id string, from, to protocol.Resource) protocol.Command {
	t.Helper()
	c := cmd(id+"-inspect", "inspect", from, 0)
	c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	c.Version = c.WireVersion()
	r := execute(t, j, c, "remote", "verified")
	out, err := protocol.ConfigurationActionFromInspection(c, r, id, to)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func configurationRecoveryCommand(old protocol.Command, id, direction string) protocol.Command {
	c := old
	c.ID, c.Action = id, "reconcile"
	c.ConfigurationRecovery = &protocol.NativeConfigurationRecovery{CertificateRecovery: protocol.CertificateRecovery{OperationID: old.ID, Source: "remote", Fingerprint: old.Fingerprint(), Direction: direction}, Target: old.ConfigurationApplication.Target}
	c.ConfigurationApplication = nil
	c.Version = c.WireVersion()
	return c
}

func TestNativeConfigurationJournalLifecycle(t *testing.T) {
	for _, mode := range []string{"active", "stopped", "resume", "rollback", "conflict", "no-effect", "finalize-lost"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			a := certificateFixture{newMigrationFixture(root)}
			j := openCertificateJournal(t, path, a)
			defer func() { j.Close() }()
			v := migrationResource("selected", "39771")
			next := migrationResource("selected", "39772")
			sibling := migrationResource("sibling", "39773")
			execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
			execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
			siblingBefore, e := a.read(sibling)
			if e != nil {
				t.Fatal(e)
			}
			activation := protocol.InstanceActive
			if mode == "stopped" {
				i := cmd("stop-read", "inspect", v, 0)
				i.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
				i.Version = i.WireVersion()
				r := execute(t, j, i, "remote", "verified")
				stop, e := protocol.InstanceActionFromInspection(i, r, "stop", "stop")
				if e != nil {
					t.Fatal(e)
				}
				execute(t, j, stop, "remote", "verified")
				activation = protocol.InstanceStopped
			}
			if mode == "conflict" {
				next.Backhaul.Tunnel = sibling.Backhaul.Tunnel
			}
			c := configurationCommand(t, j, "edit", v, next)
			stale := c
			stale.ID = "stale"
			p := *c.ConfigurationApplication
			p.Selection.Revision = protocol.Digest([]byte("stale"))
			stale.ConfigurationApplication = &p
			execute(t, j, stale, "remote", "rejected")
			denied := c
			denied.ID = "denied"
			if _, e = j.Execute(ctx, denied, "remote", func(protocol.Command) error { return errors.New("fixture denied") }); e == nil {
				t.Fatal("unauthorized configuration edit")
			}
			switch mode {
			case "resume", "rollback":
				a.control.mode = "target-stopped"
			case "finalize-lost", "no-effect":
				a.control.mode = mode
			}
			want := next
			wantState := "verified"
			if mode == "conflict" || mode == "no-effect" {
				want, wantState = v, "rejected"
			}
			pending := mode == "resume" || mode == "rollback" || mode == "finalize-lost"
			if pending {
				wantState = "uncertain"
			}
			r := execute(t, j, c, "remote", wantState)
			if e = r.ValidateFor(c, "remote"); e != nil {
				t.Fatal(e)
			}
			if pending {
				var n int
				if e = j.db.QueryRow("SELECT count(*) FROM claims WHERE resource=?", v.Key()).Scan(&n); e != nil || n != len(a.Claims(v))+len(a.Claims(next)) {
					t.Fatal("lost source/target claim", n, e)
				}
				j.Close()
				j = openCertificateJournal(t, path, a)
				a.control.mode = ""
				wrong := configurationRecoveryCommand(c, "wrong-recovery", "resume")
				wrong.ConfigurationRecovery.Target = migrationResource("selected", "39774")
				execute(t, j, wrong, "remote", "rejected")
				direction := "resume"
				if mode == "rollback" {
					direction = "rollback"
					want = v
				}
				recover := configurationRecoveryCommand(c, "recover", direction)
				execute(t, j, recover, "remote", "verified")
			}
			assertCertificateSpec(t, j, want, activation, len(a.Claims(want)))
			if current, e := a.read(sibling); e != nil || current != siblingBefore {
				t.Fatal("sibling changed", e)
			}
			if got, e := a.read(want); e != nil || got.Exact != (activation == protocol.InstanceActive) {
				t.Fatal("activation changed", e)
			}
			assertSQLiteVersion(t, j.db, journalSTLQuickPairing)
			j.Close()
			j = openCertificateJournal(t, path, a)
			assertCertificateSpec(t, j, want, activation, len(a.Claims(want)))
			if mode == "active" {
				before := a.control.applied
				replayed := execute(t, j, c, "remote", "verified")
				if !reflect.DeepEqual(r, replayed) || a.control.applied != before {
					t.Fatal("duplicate edit effect")
				}
			}
		})
	}
}

func TestConfigurationRoundTripInvalidatesOwnershipSelection(t *testing.T) {
	root := t.TempDir()
	a := certificateFixture{newMigrationFixture(root)}
	j := openCertificateJournal(t, filepath.Join(root, "journal.db"), a)
	defer j.Close()
	v := migrationResource("selected", "39771")
	next := migrationResource("selected", "39772")
	execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
	inspect := func(id string) protocol.Receipt {
		c := cmd(id, "inspect", v, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		return execute(t, j, c, "remote", "verified")
	}
	before := inspect("before")
	execute(t, j, configurationCommand(t, j, "edit", v, next), "remote", "verified")
	execute(t, j, configurationCommand(t, j, "revert", next, v), "remote", "verified")
	after := inspect("after")
	if before.LifecycleRevision == "" || after.LifecycleRevision == "" || before.LifecycleRevision == after.LifecycleRevision {
		t.Fatal("configuration round trip reused previous ownership revision")
	}
}
