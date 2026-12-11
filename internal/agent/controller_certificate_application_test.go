package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func testCertificateApplicationMTLS(t *testing.T, ctx context.Context, s *controller.Store, n *fixtureNode) {
	t.Helper()
	a := certificateFixture{newMigrationFixture(t.TempDir())}
	n.registry["backhaul"] = a
	n.reopen(t, ctx)
	v := certificateResource("certificate-selected", "39771")
	enqueue := func(c protocol.Command) protocol.Command {
		t.Helper()
		c.Node = n.id
		c.Version = c.WireVersion()
		if err := s.Enqueue(ctx, c, c.Actor); err != nil {
			t.Fatal(err)
		}
		j, e := s.Job(ctx, c.ID)
		if e != nil {
			t.Fatal(e)
		}
		return j.Command
	}
	cycle := func() {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	job := func(c protocol.Command, state string) protocol.Receipt {
		t.Helper()
		j, e := s.Job(ctx, c.ID)
		if e != nil || j.State != state || j.Receipt == nil || j.Command.Fingerprint() != c.Fingerprint() || j.Receipt.ValidateFor(c, "remote") != nil {
			t.Fatal("certificate management receipt differs", j, e)
		}
		return *j.Receipt
	}
	checkDesired := func(want protocol.Resource, activation string) {
		t.Helper()
		out, e := s.Authority(ctx, n.id, want.Key())
		if e != nil {
			t.Fatal(e)
		}
		d, ok := out["central_desired"].(map[string]any)
		if !ok || d["present"] != true || !reflect.DeepEqual(d["spec"], want) || (activation != "" && d["desired_lifecycle"] != activation) {
			t.Fatal("incorrect projected certificate intent", out)
		}
	}
	inspect := func(id string, v protocol.Resource) (protocol.Command, protocol.Receipt) {
		t.Helper()
		c := cmd(id, "inspect", v, 0)
		c.InstanceLifecycle = &protocol.InstanceLifecycleSelection{}
		c = enqueue(c)
		cycle()
		return c, job(c, "verified")
	}
	prepare := func(id string, v protocol.Resource, g string) protocol.Command {
		t.Helper()
		c, r := inspect(id+"-inspect", v)
		next, e := protocol.CertificateActionFromInspection(c, r, id, g)
		if e != nil {
			t.Fatal(e)
		}
		p, e := s.PreviewOperation(ctx, next, next.Actor)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	ensure := enqueue(cmd("cert-ensure", "ensure", v, 0))
	cycle()
	job(ensure, "verified")
	checkDesired(v, "")
	c := prepare("cert-rotate", v, fixtureGeneration("second"))
	c = enqueue(c)
	successor := enqueue(cmd("cert-successor-old", "inspect", v, 0))
	sibling := enqueue(n.command("cert-independent", "ensure", 0))
	features := slices.DeleteFunc(protocol.ResourceFeatures(), func(f string) bool { return f == protocol.ResourceFeatureCertificateApplication })
	report := protocol.PollRequest{Version: protocol.Version, Node: n.id, Epoch: n.j.epoch, WriterGeneration: n.j.writerGeneration, ConfiguredAdapters: n.j.adapterRegistry().Configured(), ResourceFeatures: features, TypedRouteAttachment: true}
	var poll protocol.PollResult
	if e := n.sync.request(ctx, "POST", "/v1/poll", report, &poll); e != nil {
		t.Fatal(e)
	}
	if len(poll.Commands) != 1 || poll.Commands[0].ID != sibling.ID {
		t.Fatal("old agent did not defer incompatible same-resource head", poll.Commands)
	}
	for _, queued := range []protocol.Command{c, successor} {
		j, e := s.Job(ctx, queued.ID)
		if e != nil || j.State != "queued" || j.Command.Fingerprint() != queued.Fingerprint() {
			t.Fatal("incompatible queued command changed", j, e)
		}
	}
	cycle()
	r := job(c, "verified")
	if r.PreviousCertificateGeneration != fixtureGeneration("old") {
		t.Fatal("missing prior generation", r)
	}
	next, e := c.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	checkDesired(next, protocol.InstanceActive)
	cycle()
	// A stale old specification must not be interpreted as a new
	// certificate consumer, even when its resource key still exists.
	j, e := s.Job(ctx, successor.ID)
	if e != nil || j.State != "rejected" {
		t.Fatal("old selection accepted after reconfiguration", j, e)
	}
	job(sibling, "verified")
	stale := c
	stale.ID = "cert-stale-intent"
	if e = s.Enqueue(ctx, stale, stale.Actor); !errors.Is(e, controller.ErrConflict) {
		t.Fatal("controller accepted stale source spec", e)
	}
	i, seen := inspect("cert-inspect-stop", next)
	stop, e := protocol.InstanceActionFromInspection(i, seen, "cert-stop", "stop")
	if e != nil {
		t.Fatal(e)
	}
	stop = enqueue(stop)
	cycle()
	job(stop, "verified")
	checkDesired(next, protocol.InstanceStopped)
	paused := enqueue(prepare("cert-paused", next, fixtureGeneration("third")))
	cycle()
	job(paused, "verified")
	third, e := paused.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	checkDesired(third, protocol.InstanceStopped)
	n.reopen(t, ctx)
	assertCertificateSpec(t, n.j, third, protocol.InstanceStopped, len(a.Claims(third)))
	// The same current writer and exact retained native intent can
	// explicitly recover a partially applied operation. A paused
	// instance must not be activated by certificate replacement.
	i, seen = inspect("cert-inspect-start", third)
	start, e := protocol.InstanceActionFromInspection(i, seen, "cert-start", "start")
	if e != nil {
		t.Fatal(e)
	}
	start = enqueue(start)
	cycle()
	job(start, "verified")
	pending := enqueue(prepare("cert-pending", third, fixtureGeneration("fourth")))
	a.control.mode = "target-stopped"
	cycle()
	job(pending, "uncertain")
	checkDesired(third, protocol.InstanceActive)
	a.control.mode = ""
	recovery := enqueue(certificateRecoveryCommand(pending, "cert-explicit-resume", "resume", "remote"))
	cycle()
	job(recovery, "verified")
	cycle()
	job(pending, "verified")
	fourth, e := pending.CertificateTarget()
	if e != nil {
		t.Fatal(e)
	}
	checkDesired(fourth, protocol.InstanceActive)
	conn, e := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close(ctx)
	var version int
	if e = conn.QueryRow(ctx, "SELECT schema_version FROM controller_identity WHERE singleton").Scan(&version); e != nil || version != 7 {
		t.Fatal("certificate controller schema", version, e)
	}
	// Independently reopen the actual database and project the same
	// verified receipt, source history and selected target.
	reopened, e := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), n.j.epoch)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	out, e := reopened.Authority(ctx, n.id, fourth.Key())
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(out["central_desired"])
	var selected struct {
		Spec             protocol.Resource
		DesiredLifecycle string `json:"desired_lifecycle"`
	}
	if json.Unmarshal(raw, &selected) != nil || !reflect.DeepEqual(selected.Spec, fourth) || selected.DesiredLifecycle != protocol.InstanceActive {
		t.Fatal("controller reopen changed target", string(raw))
	}
	t.Log("CERTIFICATE_APPLICATION_POSTGRES_MTLS_PASS")
}
