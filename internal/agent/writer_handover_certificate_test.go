package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func writerCertificateMode() bool {
	return os.Getenv("NODRIX_TEST_RECOVERY_WRITER_CERTIFICATE") == "1"
}

// Exercise a second native provider alongside the existing advanced
// Backhaul lifecycle fixture. The certificate protocol and journal
// history are shared; installed TLS provider effects are qualified
// separately, not inferred from this deterministic native adapter.
func writerCertificateSpec() protocol.Resource {
	return protocol.Resource{Engine: "frp", Instance: "writer-certificate", FRP: &protocol.FRP{
		Credential: "fixture", Server: &protocol.FRPServer{
			Control: "127.0.0.1:39775", ProxyBind: "127.0.0.2", ForceTLS: true,
			TLS:        protocol.FRPMaterial{Certificate: "old-cert", Key: "old-key", TrustedCA: "fixture-ca"},
			AllowPorts: []protocol.FRPPortRange{{Start: 39776, End: 39778}},
		},
	}}
}

func writerCertificateAdapter(t *testing.T, dir string, create bool) certificateFixture {
	t.Helper()
	root := filepath.Join(dir, "certificate-native")
	if create {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		t.Fatal("missing independent native fixture state", err)
	}
	return certificateFixture{newMigrationFixture(root)}
}

type writerCertificateEvidence struct {
	Command      protocol.Command
	Receipt      protocol.Receipt
	NativeSHA256 string
}

func captureWriterCertificateHistory(t *testing.T, j *Journal, dir string, a certificateFixture, submit func(protocol.Command) (protocol.Command, protocol.Receipt)) {
	t.Helper()
	v := writerCertificateSpec()
	inspect := func(id string) (protocol.Command, protocol.Receipt) {
		c := cmd(id, "inspect", v, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		return submit(c)
	}
	c, r := inspect("writer-cert-pause-read")
	stop, err := protocol.InstanceActionFromInspection(c, r, "writer-cert-pause", "stop")
	if err != nil {
		t.Fatal(err)
	}
	_, paused := submit(stop)
	if paused.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal("native fixture not paused", paused)
	}
	c, r = inspect("writer-cert-rotate-read")
	rotate, err := protocol.CertificateActionFromInspection(c, r, "writer-cert-rotate", fixtureGeneration("writer-renewed"))
	if err != nil {
		t.Fatal(err)
	}
	rotate, r = submit(rotate)
	target, err := rotate.CertificateTarget()
	if err != nil || r.PreviousCertificateGeneration != fixtureGeneration("old") ||
		r.DesiredLifecycle != protocol.InstanceStopped || a.control.applied != 1 {
		t.Fatal("source certificate history not verified", r, err)
	}
	assertCertificateSpec(t, j, target, protocol.InstanceStopped, len(a.Claims(v)))
	writeManagementFixture(t, dir, "writer-certificate.json", writerCertificateEvidence{
		Command: rotate, Receipt: r, NativeSHA256: fileDigest(t, a.path(v)),
	})
	t.Log("WRITER_CERTIFICATE_CAPTURE_PASS exact_generation=true paused=true")
}

func testRestoredWriterCertificate(t *testing.T, ctx context.Context, dir string, s *controller.Store, j *Journal, syncer *Syncer, a certificateFixture, compact bool) {
	t.Helper()
	var saved writerCertificateEvidence
	readManagementFixture(t, dir, "writer-certificate.json", &saved)
	target, err := saved.Command.CertificateTarget()
	if err != nil {
		t.Fatal(err)
	}
	historical := func() {
		t.Helper()
		got, err := s.Job(ctx, saved.Command.ID)
		if err != nil || got.State != "verified" || got.Receipt == nil ||
			!got.Receipt.Equal(saved.Receipt) || got.Command.Fingerprint() != saved.Command.Fingerprint() ||
			got.Receipt.ValidateFor(got.Command, "remote") != nil {
			t.Fatal("historical certificate operation not imported exactly", got, err)
		}
	}
	unchanged := func() {
		t.Helper()
		if a.control.applied != 0 || fileDigest(t, a.path(target)) != saved.NativeSHA256 {
			t.Fatal("restore, admission or readback changed native selection")
		}
		assertCertificateSpec(t, j, target, protocol.InstanceStopped, len(a.Claims(target)))
	}
	historical()
	unchanged()
	if _, err := j.Execute(ctx, saved.Command, "remote", nil); err == nil {
		t.Fatal("retired writer certificate effect accepted")
	}
	checkState := func(field string, want protocol.Resource, activation string) {
		t.Helper()
		out, err := s.Authority(ctx, "node-a", want.Key())
		if err != nil {
			t.Fatal(err)
		}
		d, ok := out[field].(map[string]any)
		if !ok || d["present"] != true || !reflect.DeepEqual(d["spec"], want) ||
			(activation != "" && d["desired_lifecycle"] != activation) {
			t.Fatal("unexpected restored certificate intent", field, out)
		}
	}
	cycle := func() {
		t.Helper()
		if err := syncer.cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	readNext := func(id string, fence int64) protocol.Command {
		t.Helper()
		c := cmd(id+"-read", "inspect", target, fence)
		c.WriterGeneration = j.writerGeneration
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		cycle()
		got, err := s.Job(ctx, c.ID)
		if err != nil || got.State != "verified" || got.Receipt == nil || got.Receipt.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal("exact current stopped certificate selection", got, err)
		}
		next, err := protocol.CertificateActionFromInspection(got.Command, *got.Receipt, id, fixtureGeneration("writer-successor"))
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	next := readNext("writer-cert-successor", 0)
	if compact {
		// The restored desired snapshot is genuinely older than the
		// selected Agent's acknowledged rotation. Importing its terminal
		// history must not silently rewrite central intent.
		checkState("central_desired", saved.Command.Resource, "")
		if err := s.Enqueue(ctx, next, next.Actor); !errors.Is(err, controller.ErrConflict) {
			t.Fatal("new rotation against stale central intent accepted", err)
		}
		unchanged()
		take := execute(t, j, cmd("restore-cert-take", "takeover", target, 0), "local", "verified")
		if take.CurrentFence != 1 || !take.LocalAuthority {
			t.Fatal("exact local certificate authority not acquired", take)
		}
		c := cmd("restore-cert-inspect", "inspect", target, 1)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c.Version = c.WireVersion()
		r := execute(t, j, c, "local", "verified")
		release, err := protocol.InstanceActionFromInspection(c, r, "restore-cert-release", "release")
		if err != nil {
			t.Fatal(err)
		}
		r = execute(t, j, release, "local", "verified")
		if r.CurrentFence != 2 || r.LocalAuthority || r.DesiredLifecycle != protocol.InstanceStopped {
			t.Fatal("certificate authority return changed activation", r)
		}
		cycle()
		checkState("returned_state", target, protocol.InstanceStopped)
		checkState("central_desired", saved.Command.Resource, "")
		unchanged()
		next = readNext("writer-cert-reconciled-successor", 2)
		t.Log("RESTORED_POST_SNAPSHOT_CERTIFICATE_INTENT_PASS exact_local_return=true stopped_preserved=true no_native_effect=true")
	} else {
		checkState("central_desired", target, protocol.InstanceStopped)
	}
	unchanged()
	if err := s.Enqueue(ctx, next, next.Actor); err != nil {
		t.Fatal(err)
	}
	cycle()
	got, err := s.Job(ctx, next.ID)
	if err != nil || got.State != "verified" || got.Receipt == nil ||
		got.Command.WriterGeneration != j.writerGeneration ||
		got.Receipt.PreviousCertificateGeneration != protocol.CertificateGeneration(target) ||
		got.Receipt.DesiredLifecycle != protocol.InstanceStopped {
		t.Fatal("new writer certificate receipt differs", got, err)
	}
	updated, err := next.CertificateTarget()
	if err != nil {
		t.Fatal(err)
	}
	assertCertificateSpec(t, j, updated, protocol.InstanceStopped, len(a.Claims(updated)))
	checkState("central_desired", updated, protocol.InstanceStopped)
	cycle()
	historical()
	if a.control.applied != 1 {
		t.Fatal("historical certificate replayed or current effect not exactly once", a.control.applied)
	}
	if state, err := a.read(updated); err != nil || state.Exact {
		t.Fatal("new writer activated deliberately stopped resource", err)
	}
	assertSQLiteVersion(t, j.db, journalCertificateApplicationBound)
	t.Log("CERTIFICATE_WRITER_HANDOVER_PASS exact_history=true old_writer_rejected=true new_effect_once=true stopped_preserved=true")
}
