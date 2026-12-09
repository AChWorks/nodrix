package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

// Actual SQLite/authority/receipt/selection transaction; deterministic
// durable native fixture. Real provider process acceptance is separate.
type certificateFixture struct {
	migrationFixture
}

func (a certificateFixture) SelectNative(_ protocol.Resource, s engine.NativeArtifactSelection) (engine.NativeVersionAdapter, error) {
	a.selected = s
	return a, nil
}
func certificateResource(name, port string) protocol.Resource {
	v := migrationResource(name, port)
	v.Backhaul.Transport = protocol.BackhaulWSS
	v.Backhaul.TLS = &protocol.BackhaulTLS{Certificate: "old-cert", Key: "old-key"}
	return v
}
func fixtureGeneration(s string) string { return "cert-" + protocol.Digest([]byte(s)) }
func (a certificateFixture) ObserveInstance(_ context.Context, v protocol.Resource) (engine.InstanceObservation, error) {
	s, e := a.read(v)
	if errors.Is(e, os.ErrNotExist) {
		return engine.InstanceObservation{State: protocol.InstanceAbsent}, nil
	}
	if e != nil {
		return engine.InstanceObservation{}, e
	}
	b, e := a.NativeBinding(v)
	if e != nil || b != s.Binding {
		return engine.InstanceObservation{}, engine.ErrForeign
	}
	state := protocol.InstanceStopped
	if s.Exact {
		state = protocol.InstanceActive
	}
	id := protocol.Digest([]byte(b.Spec + b.Selection.ID()))
	return engine.InstanceObservation{State: state, Owned: true, Identity: id, Revision: protocol.Digest([]byte(id + state))}, nil
}
func (a certificateFixture) ChangeInstance(ctx context.Context, v protocol.Resource, action string, selected engine.InstanceObservation) error {
	o, e := a.ObserveInstance(ctx, v)
	if e != nil || o != selected {
		return engine.NoEffect(engine.ErrForeign)
	}
	b, e := a.NativeBinding(v)
	if e != nil {
		return e
	}
	return a.write(v, migrationFixtureState{b, action != "stop"})
}
func (a certificateFixture) PrepareCertificateApplication(ctx context.Context, from, to protocol.Resource, selected engine.InstanceObservation, activation, op string) (engine.NativeCertificatePlan, error) {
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
	oldGeneration := protocol.CertificateGeneration(from)
	if oldGeneration == "" {
		oldGeneration = fixtureGeneration("old")
	}
	nextGeneration := protocol.CertificateGeneration(to)
	marker := func(b engine.NativeVersionBinding, g string) map[string]any {
		return map[string]any{"Resource": b.Resource, "Spec": b.Spec, "Binary": b.Selection.Digest, "Unit": b.OwnerUnit, "Config": protocol.Digest([]byte("retained-config")),
			"Materials": map[string]string{"tls.crt": g[5:], "tls.key": protocol.Digest([]byte("fixture-key:" + g))}}
	}
	raw, e := json.Marshal(map[string]any{"Source": source, "Target": target, "Selected": selected, "Activation": activation, "PreviousGeneration": oldGeneration,
		"Snapshot": map[string]any{"Before": map[string]any{"Dev": 1, "Ino": 2, "Marker": marker(source, oldGeneration)}, "After": marker(target, nextGeneration), "Operation": op}})
	if e != nil {
		return p, e
	}
	e = json.Unmarshal(raw, &p)
	return p, e
}
func (a certificateFixture) ApplyCertificateApplication(_ context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recovery bool) error {
	a.control.applied++
	binding := p.Source
	if target {
		binding = p.Target
	}
	switch a.control.mode {
	case "no-effect":
		return engine.NoEffect(errors.New("fixture missing target"))
	case "source-stopped":
		return errors.Join(a.write(from, migrationFixtureState{p.Source, false}), errors.New("interrupted stop"))
	case "target-stopped":
		return errors.Join(a.write(from, migrationFixtureState{p.Target, false}), errors.New("interrupted start"))
	case "crash-recovery":
		if !recovery {
			return errors.New("fixture expects selected recovery")
		}
		if e := a.write(from, migrationFixtureState{binding, p.Activation == protocol.InstanceActive}); e != nil {
			return e
		}
		os.Exit(73)
	case "opposite":
		return errors.New("selected direction not effected")
	}
	if e := a.write(from, migrationFixtureState{binding, p.Activation == protocol.InstanceActive}); e != nil {
		return e
	}
	if a.control.mode == "crash-apply" {
		os.Exit(73)
	}
	return nil
}
func (a certificateFixture) ObserveCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan) (bool, engine.InstanceObservation, error) {
	s, e := a.read(from)
	if e != nil {
		return false, engine.InstanceObservation{}, e
	}
	switch s.Binding {
	case p.Source:
		o, e := a.ObserveInstance(ctx, from)
		return false, o, e
	case p.Target:
		o, e := a.ObserveInstance(ctx, to)
		return true, o, e
	default:
		return false, engine.InstanceObservation{}, engine.ErrForeign
	}
}
func (a certificateFixture) FinalizeCertificateApplication(ctx context.Context, from, to protocol.Resource, p engine.NativeCertificatePlan, target, recoverActivation bool) (engine.InstanceObservation, error) {
	selected, o, e := a.ObserveCertificateApplication(ctx, from, to, p)
	if e != nil || selected != target {
		return engine.InstanceObservation{}, engine.ErrForeign
	}
	if a.control.mode == "finalize-lost" || a.control.mode == "finalize-drift" {
		if a.control.mode == "finalize-drift" {
			if e = a.write(from, migrationFixtureState{p.Target, false}); e != nil {
				return engine.InstanceObservation{}, e
			}
		}
		return engine.InstanceObservation{}, errors.New("interrupted retirement")
	}
	if recoverActivation && o.State != p.Activation {
		v := from
		if target {
			v = to
		}
		action := "start"
		if p.Activation == protocol.InstanceStopped {
			action = "stop"
		}
		if e = a.ChangeInstance(ctx, v, action, o); e != nil {
			return engine.InstanceObservation{}, e
		}
		o, e = a.ObserveInstance(ctx, v)
		if e != nil {
			return engine.InstanceObservation{}, e
		}
	}
	if o.State != p.Activation && (target || o != p.Selected) {
		return engine.InstanceObservation{}, errors.New("activation changed")
	}
	if a.control.mode == "crash-finalize" {
		os.Exit(73)
	}
	return o, nil
}

func certificateCommand(t *testing.T, j *Journal, id string, v protocol.Resource, generation, source string, fence int64) protocol.Command {
	t.Helper()
	c := cmd(id+"-inspect", "inspect", v, fence)
	c.Node, c.Epoch = j.node, j.epoch
	if source == "remote" {
		c.WriterGeneration = j.writerGeneration
	}
	c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	c.Version = c.WireVersion()
	r := execute(t, j, c, source, "verified")
	out, e := protocol.CertificateActionFromInspection(c, r, id, generation)
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func certificateRecoveryCommand(old protocol.Command, id, direction, source string) protocol.Command {
	c := old
	c.ID, c.Action = id, "reconcile"
	c.CertificateApplication = nil
	c.CertificateRecovery = &protocol.CertificateRecovery{OperationID: old.ID, Source: source, Fingerprint: old.Fingerprint(), Direction: direction}
	c.Version = c.WireVersion()
	return c
}
func openCertificateJournal(t *testing.T, path string, a certificateFixture) *Journal {
	t.Helper()
	j, e := Open(context.Background(), path, "node-a", "epoch-a", engine.Registry{"backhaul": a})
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func assertCertificateSpec(t *testing.T, j *Journal, v protocol.Resource, activation string, claimCount int) {
	t.Helper()
	status, e := j.Status(context.Background(), v.Key())
	if e != nil || !reflect.DeepEqual(status["spec"], v) || status["desired_lifecycle"] != activation || status["pending"] != "" {
		t.Fatal("retained certificate resource/activation differs", status, e)
	}
	var n int
	if e = j.db.QueryRow("SELECT count(*) FROM claims WHERE resource=?", v.Key()).Scan(&n); e != nil || n != claimCount {
		t.Fatal("certificate changed claims", n, e)
	}
}

func TestCertificateApplicationJournalSelectionAndPause(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	a := certificateFixture{newMigrationFixture(root)}
	j := openCertificateJournal(t, path, a)
	defer func() { j.Close() }()
	v, sibling := certificateResource("selected", "39711"), certificateResource("sibling", "39712")
	execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
	execute(t, j, cmd("sibling", "ensure", sibling, 0), "remote", "verified")
	m := migrationCommand(t, j, "migrate", v, a.choices[0], a.choices[1], 0)
	execute(t, j, m, "remote", "verified")
	oldSibling, e := a.read(sibling)
	if e != nil {
		t.Fatal(e)
	}
	count := len(a.Claims(v))
	c := certificateCommand(t, j, "rotate", v, fixtureGeneration("next"), "remote", 0)
	stale := c
	stale.ID = "stale"
	p := *stale.CertificateApplication
	p.Selection.Revision = protocol.Digest([]byte("stale"))
	stale.CertificateApplication = &p
	execute(t, j, stale, "remote", "rejected")
	denied := c
	denied.ID = "denied"
	if _, e = j.Execute(ctx, denied, "remote", func(protocol.Command) error { return errors.New("denied") }); e == nil {
		t.Fatal("denied certificate applied")
	}
	previous := a.control.applied
	r := execute(t, j, c, "remote", "verified")
	if e = r.ValidateFor(c, "remote"); e != nil {
		t.Fatal(e)
	}
	if again := execute(t, j, c, "remote", "verified"); !again.Equal(r) || a.control.applied != previous+1 {
		t.Fatal("duplicate certificate effect")
	}
	next, e := c.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	assertCertificateSpec(t, j, next, protocol.InstanceActive, count)
	verifyMigrationSelection(t, j, next, a.choices[1])
	assertSQLiteVersion(t, j.db, journalCertificateApplication)
	j.Close()
	j = openCertificateJournal(t, path, a)
	assertCertificateSpec(t, j, next, protocol.InstanceActive, count)
	verifyMigrationSelection(t, j, next, a.choices[1])
	execute(t, j, cmd("old-ensure", "ensure", v, 0), "remote", "rejected")
	inspect := cmd("inspect", "inspect", next, 0)
	inspect.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
	inspect.Version = inspect.WireVersion()
	seen := execute(t, j, inspect, "remote", "verified")
	stop, e := protocol.InstanceActionFromInspection(inspect, seen, "stop", "stop")
	if e != nil {
		t.Fatal(e)
	}
	execute(t, j, stop, "remote", "verified")
	paused := certificateCommand(t, j, "paused-rotation", next, fixtureGeneration("third"), "remote", 0)
	execute(t, j, paused, "remote", "verified")
	third, e := paused.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	assertCertificateSpec(t, j, third, protocol.InstanceStopped, count)
	verifyMigrationSelection(t, j, third, a.choices[1])
	if native, e := a.read(third); e != nil || native.Exact {
		t.Fatal("paused instance activated", native, e)
	}
	inverse := certificateCommand(t, j, "inverse", third, fixtureGeneration("next"), "remote", 0)
	execute(t, j, inverse, "remote", "verified")
	assertCertificateSpec(t, j, next, protocol.InstanceStopped, count)
	if current, e := a.read(sibling); e != nil || current != oldSibling {
		t.Fatal("sibling changed", e)
	}
	execute(t, j, cmd("remove", "remove", next, 0), "remote", "verified")
	var n int
	if e = j.db.QueryRow("SELECT count(*) FROM native_engine_selections WHERE resource=?", next.Key()).Scan(&n); e != nil || n != 0 {
		t.Fatal("retired selection remains", n, e)
	}
	j.Close()
	j = openCertificateJournal(t, path, a)
}

func TestCertificateApplicationJournalRecovery(t *testing.T) {
	for _, scenario := range []string{"source-stopped", "target-stopped", "finalize-lost", "finalize-drift", "crash-apply", "crash-finalize", "crash-recovery", "no-effect"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			path := filepath.Join(root, "journal.db")
			a := certificateFixture{newMigrationFixture(root)}
			j := openCertificateJournal(t, path, a)
			defer func() { j.Close() }()
			v := certificateResource("selected", "39715")
			execute(t, j, cmd("ensure", "ensure", v, 0), "remote", "verified")
			c := certificateCommand(t, j, "rotate", v, fixtureGeneration("new"), "remote", 0)
			a.control.mode = scenario
			if scenario == "no-effect" {
				execute(t, j, c, "remote", "rejected")
				assertCertificateSpec(t, j, v, protocol.InstanceActive, len(a.Claims(v)))
				return
			}
			runChild := func(c protocol.Command, mode string) {
				t.Helper()
				j.Close()
				raw, _ := json.Marshal(c)
				child := exec.Command(os.Args[0], "-test.run=^TestCertificateApplicationCrashHelper$")
				child.Env = append(os.Environ(), "NODRIX_CERT_FIXTURE_ROOT="+root, "NODRIX_CERT_FIXTURE_MODE="+mode, "NODRIX_CERT_FIXTURE_COMMAND="+string(raw))
				out, e := child.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(e, &exit) || exit.ExitCode() != 73 {
					t.Fatalf("expected actual crash: %v %s", e, out)
				}
			}
			switch scenario {
			case "crash-apply", "crash-finalize":
				runChild(c, scenario)
			case "crash-recovery":
				a.control.mode = "target-stopped"
				execute(t, j, c, "remote", "uncertain")
				runChild(certificateRecoveryCommand(c, "interrupted-resume", "resume", "remote"), scenario)
			default:
				execute(t, j, c, "remote", "uncertain")
				j.Close()
			}
			manifest, e := BackupOfflineState(ctx, path, "node-a", "epoch-a", filepath.Join(root, "backup"))
			if e != nil || manifest.Components[0].SchemaVersion != journalCertificateApplication {
				t.Fatal("pending capture", manifest, e)
			}
			if e = StageOfflineState(ctx, filepath.Join(root, "backup"), filepath.Join(root, "staged"), manifest); e != nil {
				t.Fatal(e)
			}
			a.control.mode = ""
			j = openCertificateJournal(t, path, a)
			execute(t, j, c, "remote", "uncertain")
			execute(t, j, cmd("pending-remove", "remove", v, 0), "remote", "rejected")
			execute(t, j, cmd("pending-take", "takeover", v, 0), "local", "rejected")
			final := c
			target, e := c.CertificateTarget()
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "source-stopped", "target-stopped":
				execute(t, j, cmd("readback-only", "reconcile", v, 0), "remote", "rejected")
				direction := "resume"
				if scenario == "target-stopped" {
					direction = "rollback"
					target = v
				}
				recover := certificateRecoveryCommand(c, "recover", direction, "remote")
				bad := recover
				bad.ID = "stale-recovery"
				r := *bad.CertificateRecovery
				r.Fingerprint = protocol.Digest([]byte("stale"))
				bad.CertificateRecovery = &r
				execute(t, j, bad, "remote", "rejected")
				a.control.mode = "opposite"
				execute(t, j, certificateRecoveryCommand(c, "failed-recovery", direction, "remote"), "remote", "uncertain")
				a.control.mode = ""
				before := a.control.applied
				execute(t, j, recover, "remote", "verified")
				execute(t, j, recover, "remote", "verified")
				if a.control.applied != before+1 {
					t.Fatal("recovery replayed native effect")
				}
			case "finalize-drift":
				execute(t, j, cmd("readback", "reconcile", v, 0), "remote", "rejected")
				execute(t, j, certificateRecoveryCommand(c, "wrong-retired-direction", "rollback", "remote"), "remote", "rejected")
				recover := certificateRecoveryCommand(c, "recover-retired", "resume", "remote")
				execute(t, j, recover, "remote", "verified")
				execute(t, j, recover, "remote", "verified")
			default:
				before := a.control.applied
				execute(t, j, cmd("readback", "reconcile", v, 0), "remote", "verified")
				if a.control.applied != before {
					t.Fatal("readback repeated native mutation")
				}
			}
			state := "verified"
			if scenario == "target-stopped" {
				state = "rejected"
			}
			execute(t, j, final, "remote", state)
			assertCertificateSpec(t, j, target, protocol.InstanceActive, len(a.Claims(v)))
			j.Close()
			j = openCertificateJournal(t, path, a)
			assertCertificateSpec(t, j, target, protocol.InstanceActive, len(a.Claims(v)))
			// Uncertain recovery attempts must remain restorable even after
			// the original operation has been exactly reconciled.
			j.Close()
			m2, e := BackupOfflineState(ctx, path, "node-a", "epoch-a", filepath.Join(root, "final-backup"))
			if e != nil || m2.Components[0].SchemaVersion != recovery.AgentJournalCertificateApplication {
				t.Fatal(m2, e)
			}
			j = openCertificateJournal(t, path, a)
		})
	}
}
func TestCertificateApplicationCrashHelper(t *testing.T) {
	root := os.Getenv("NODRIX_CERT_FIXTURE_ROOT")
	if root == "" {
		t.Skip("isolated executor subprocess")
	}
	a := certificateFixture{newMigrationFixture(root)}
	a.control.mode = os.Getenv("NODRIX_CERT_FIXTURE_MODE")
	j := openCertificateJournal(t, filepath.Join(root, "journal.db"), a)
	defer j.Close()
	var c protocol.Command
	if e := json.Unmarshal([]byte(os.Getenv("NODRIX_CERT_FIXTURE_COMMAND")), &c); e != nil {
		t.Fatal(e)
	}
	_, e := j.Execute(context.Background(), c, "remote", nil)
	t.Fatal("expected actual interrupted executor", e)
}

func TestCertificateApplicationWriterBinding(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	path := filepath.Join(root, "journal.db")
	a := certificateFixture{newMigrationFixture(root)}
	v := certificateResource("writer-selected", "39722")
	j := openCertificateJournal(t, path, a)
	execute(t, j, cmd("initial", "ensure", v, 0), "remote", "verified")
	j.Close()
	generation := protocol.Digest([]byte("certificate-writer"))
	if _, e := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", generation); e != nil {
		t.Fatal(e)
	}
	j = openCertificateJournal(t, path, a)
	c := certificateCommand(t, j, "bound-certificate", v, fixtureGeneration("renewed"), "remote", 0)
	execute(t, j, c, "remote", "verified")
	target, e := c.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	assertSQLiteVersion(t, j.db, journalCertificateApplicationBound)
	j.Close()
	next := protocol.Digest([]byte("certificate-writer-successor"))
	backup := filepath.Join(root, "bound-backup")
	b, m, e := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", backup, generation, next)
	if e != nil || b.Generation != next || m.Components[0].SchemaVersion != journalCertificateApplicationBound {
		t.Fatal(b, m, e)
	}
	h, e := StageWriterHandover(ctx, backup, filepath.Join(root, "handover"), m)
	if e != nil || h.Generation != next || h.PreviousGeneration != generation {
		t.Fatal("bound certificate history", e)
	}
	j = openCertificateJournal(t, path, a)
	defer j.Close()
	if j.writerGeneration != next {
		t.Fatal("lost successor writer")
	}
	before := a.control.applied
	if _, e := j.Execute(ctx, c, "remote", nil); e == nil {
		t.Fatal("retired writer accepted")
	}
	assertCertificateSpec(t, j, target, protocol.InstanceActive, len(a.Claims(v)))
	updated := certificateCommand(t, j, "successor-certificate", target, fixtureGeneration("next"), "remote", 0)
	execute(t, j, updated, "remote", "verified")
	if a.control.applied != before+1 {
		t.Fatal("historical effect replayed or successor effect missing")
	}
	t.Log("CERTIFICATE_APPLICATION_BOUND_WRITER_PASS")
}
