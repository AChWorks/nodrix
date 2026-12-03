package agent

import (
	"context"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testLinkDiagnosisMTLS(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	a := &diagnosisEngine{fakeEngine: &fakeEngine{state: map[string]bool{}}}
	b.registry["stl"] = a
	b.reopen(t, ctx)
	defer b.sync.stopMeasurements()
	v := link("11111111111111111111111111111111", "10.0.0.1/30", "10.0.0.2/30")
	enqueue := func(id, action string) protocol.Command {
		c := cmd(id, action, v, 0)
		c.Node = b.id
		if err := s.Enqueue(ctx, c, "fixture-owner"); err != nil {
			t.Fatal(err)
		}
		j, err := s.Job(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return j.Command
	}
	cycle := func() {
		t.Helper()
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	job := func(id, state string) controller.Job {
		t.Helper()
		j, err := s.Job(ctx, id)
		if err != nil || j.State != state {
			t.Fatal("job", id, state, j, err)
		}
		return j
	}
	setup := enqueue("native-diagnosis-setup", "ensure")
	cycle()
	job(setup.ID, "verified")
	measure := enqueue("native-diagnosis-run", "measure")
	inspect := enqueue("native-diagnosis-inspect", "inspect")
	old, err := s.Poll(ctx, b.id, protocol.PollRequest{Version: protocol.Version, Node: b.id, Epoch: measure.Epoch, WriterGeneration: measure.WriterGeneration, ConfiguredAdapters: []string{"stl"}})
	if err != nil || len(old.Commands) != 1 || old.Commands[0].ID != inspect.ID {
		t.Fatalf("legacy capability dispatch %+v %v", old, err)
	}
	job(measure.ID, "queued")
	// Deliver the ordinary command from the simulated old poll first.
	r, err := b.j.Execute(ctx, old.Commands[0], "remote", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.AcceptReceipt(ctx, b.id, r); err != nil {
		t.Fatal(err)
	}
	cycle()
	b.sync.measureWG.Wait()
	cycle()
	j := job(measure.ID, "verified")
	if j.Receipt == nil || j.Receipt.LinkDiagnosis == nil || j.Receipt.LinkDiagnosis.Outcome != "partial" {
		t.Fatal("typed receipt missing", j)
	}
	authority, err := s.Authority(ctx, b.id, v.Key())
	if err != nil || authority["central_desired"].(map[string]any)["operation_id"] != setup.ID {
		t.Fatal("diagnosis mutated desired", authority, err)
	}
	q := controller.DoctorQuery{Selection: controller.InspectSelection{Node: b.id, Resource: v.Key(), Source: "central", OperationID: setup.ID, Fence: 0, Epoch: measure.Epoch, WriterGeneration: measure.WriterGeneration}, DiagnosisOperationID: measure.ID}
	report, err := s.ReadDoctor(ctx, q)
	if err != nil || report.NativeDiagnosis == nil || report.NativeDiagnosis.State != "verified" || report.NativeDiagnosis.Attempt == nil || report.NativeDiagnosis.Source.State != "unknown" || report.NativeDiagnosis.Receipt == nil || report.NativeDiagnosis.Receipt.State != "recent" {
		t.Fatalf("doctor history %+v %v", report.NativeDiagnosis, err)
	}
	q.DiagnosisOperationID = inspect.ID
	report, err = s.ReadDoctor(ctx, q)
	if err != nil || report.NativeDiagnosis.State != "scope_unqualified" || report.NativeDiagnosis.Attempt != nil {
		t.Fatalf("unrelated job accepted %+v %v", report.NativeDiagnosis, err)
	}
	q.DiagnosisOperationID = "missing-diagnosis"
	report, err = s.ReadDoctor(ctx, q)
	if err != nil || report.NativeDiagnosis.State != "not_retained" {
		t.Fatalf("missing job %+v %v", report.NativeDiagnosis, err)
	}
	canceled := enqueue("native-diagnosis-canceled", "measure")
	if _, err = s.CancelMeasurement(ctx, canceled.ID); err != nil {
		t.Fatal(err)
	}
	cycle()
	b.sync.measureWG.Wait()
	cycle()
	if got := job(canceled.ID, "rejected"); got.Receipt == nil || got.Receipt.LinkDiagnosis != nil || a.calls != 1 {
		t.Fatal("cancellation generated traffic", got)
	}
	t.Log("NATIVE_LINK_DIAGNOSIS_MTLS_PASS typed historical diagnosis, legacy dispatch, scope, cancellation, unchanged desired")
}
