package agent

import (
	"context"
	"net"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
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
	// A real scheduled TCP observation is associated only with the
	// exact selected native dependency record. Matching endpoint alone
	// is insufficient; a successful unrelated observation stays out.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	first := probeResource("doctor-related-a", port).Probe.Clone()
	second := probeResource("doctor-related-b", port).Probe.Clone()
	unrelated := probeResource("doctor-unrelated", port).Probe.Clone()
	dep := evidence.DependencyFor(report.Expectation)
	first.Spec.Dependency = &dep
	second.Spec.Dependency = &dep
	acks := measureConfiguredProbeFixture(t, ctx, b, []ProbeSchedule{first, second, unrelated}, 3)
	q.DiagnosisOperationID = measure.ID
	for _, d := range []protocol.ProbeDefinition{first, second, unrelated} {
		q.ProbeHealthSelections = append(q.ProbeHealthSelections, controller.ProbeHealthSelection{Node: b.id, ID: d.Spec.ID, Origin: "local", Revision: d.Digest()})
	}
	report, err = s.ReadDoctor(ctx, q)
	if err != nil || report.ProbeReadMode != "selected_configured_health" || report.Consistency != "independent_reads" || report.CurrentProbeHealth == nil || len(report.Probes.Items) != 0 {
		t.Fatal("selected doctor", err, report.ProbeReadMode)
	}
	health := report.CurrentProbeHealth
	if health.Counts.ResponseObserved != 2 || health.Counts.Unknown != 1 || len(health.Groups) != 1 || health.Groups[0].SelectedNodes != 1 || health.Members[2].Reason != "selected_dependency_not_declared" || health.Members[2].Health.RetainedProbe != nil || report.NativeDiagnosis == nil || report.NativeDiagnosis.State != "verified" {
		t.Fatal("doctor probe coverage", health.Counts, health.Groups)
	}
	for i := 0; i < 2; i++ {
		m := health.Members[i]
		if m.Health.Composition.State != "exact_records" || m.Health.RetainedProbe.Reference.PayloadSHA256 != acks[m.Selection.ID].PayloadSHA256 {
			t.Fatal("doctor exact current association", m)
		}
	}
	var selectedResponses int
	for _, step := range report.RecoveryPlan.Steps {
		if step.Scope == "selected_probe" {
			if step.Code != "probe_observed_response" || step.Observation == nil || step.Observation.PayloadSHA256 != acks[step.ProbeID].PayloadSHA256 {
				t.Fatal("recovery plan lost qualified source or promoted unrelated probe", step)
			}
			selectedResponses++
		}
		if step.ExistingOperation != "" {
			t.Fatal("service response should not admit or suggest native effect without local fault", step)
		}
	}
	if selectedResponses != 2 || report.RecoveryPlan.Admission != "not_attempted" {
		t.Fatal("recovery plan coverage", report.RecoveryPlan)
	}
	t.Log("DOCTOR_RECOVERY_SELECTED_PROBES_MTLS_PASS exact qualified scope, independent responses, no effect")
	q.ProbeLimit = 1
	report, err = s.ReadDoctor(ctx, q)
	if err != nil || report.ProbeReadMode != "both" || report.CurrentProbeHealth == nil || len(report.Probes.Items) != 1 || report.Probes.NextCursor == "" {
		t.Fatal("doctor explicit history alongside selected health", report.ProbeReadMode, err)
	}
	t.Log("DOCTOR_CONFIGURED_PROBE_HEALTH_PASS exact shared native dependency, independent TCP observations, no unrelated evidence promotion, explicit historical pagination")
	t.Log("NATIVE_LINK_DIAGNOSIS_MTLS_PASS typed historical diagnosis, legacy dispatch, scope, cancellation, unchanged desired")
}
