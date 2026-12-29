package agent

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func testPathScheduleMTLS(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	// The parent removes its constraints before the restore fixtures.
	// Check scheduled admissions separately on this disposable database.
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	if _, err = db.Exec(ctx, "ALTER TABLE jobs ADD CONSTRAINT fixture_schedule_commit CHECK ("+fixtureCommitCondition(t, ctx, db)+") NOT VALID"); err != nil {
		t.Fatal(err)
	}
	defer db.Exec(ctx, "ALTER TABLE jobs DROP CONSTRAINT fixture_schedule_commit")
	defer a.sync.stopMeasurements()
	defer b.sync.stopMeasurements()
	rate, capBytes, total := uint64(1000000), uint64(125000), uint64(125000)
	block := uint32(1000)
	p := controller.PathSchedule{ID: "native-schedule-fixture", Interval: time.Hour, MaxOfferedBytesPerRun: &capBytes, TotalOfferedBytes: &total,
		Run: protocol.PathRun{PlanID: "native-schedule-plan", Revision: 1, WindowSeconds: 20, Directions: []protocol.PathDirection{{
			Direction: "a_to_b", Sender: protocol.PathEndpoint{Node: a.id, Address: "127.0.0.2", Interface: "lo"},
			Receiver: protocol.PathEndpoint{Node: b.id, Address: "127.0.0.1", Interface: "lo"},
			Port:     pathFixturePort(t, "127.0.0.1"), Protocol: "udp", DurationSeconds: 1, Streams: 1, Bitrate: &rate, PayloadBytes: &block,
		}}}}
	tick := func(p controller.PathSchedule, want string) controller.PathScheduleStatus {
		t.Helper()
		st, err := s.TickPathSchedule(ctx, p)
		if err != nil || st.State != want {
			t.Fatalf("schedule state want %s got %+v: %v", want, st, err)
		}
		return st
	}
	read := func(p controller.PathSchedule, want string) controller.PathScheduleStatus {
		t.Helper()
		st, err := s.ReadPathScheduleStatus(ctx, p)
		if err != nil || st.State != want {
			t.Fatalf("read-only status want %s got %+v: %v", want, st, err)
		}
		return st
	}
	cycle := func(n *fixtureNode) {
		t.Helper()
		if err := n.sync.cycle(ctx); err != nil {
			t.Fatal(err)
		}
	}
	get := func(id string) controller.PathRunView {
		t.Helper()
		v, e := s.PathRun(ctx, id)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	p.Paused = true
	tick(p, "paused")
	if read(p, "paused").LastRunID != "" {
		t.Fatal("paused schedule admitted")
	}
	p.Paused = false
	if read(p, "due").LastRunID != "" {
		t.Fatal("read-only status admitted")
	}
	low := uint64(124999)
	p.MaxOfferedBytesPerRun = &low
	tick(p, "run_budget_unavailable")
	p.MaxOfferedBytesPerRun = &capBytes
	// Concurrent ticks (e.g. restart/uncertain reply) serialize admission
	// through one schedule lock and the same immutable run transaction.
	type result struct {
		st  controller.PathScheduleStatus
		err error
	}
	results := make(chan result, 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); st, e := s.TickPathSchedule(ctx, p); results <- result{st, e} }()
	}
	wg.Wait()
	close(results)
	id := ""
	for r := range results {
		if r.err != nil {
			t.Fatal(r.err)
		}
		switch r.st.State {
		case "admitted":
			if id != "" {
				t.Fatal("duplicate schedule run")
			}
			id = r.st.AdmittedRunID
		case "awaiting_terminal":
		default:
			t.Fatal("unexpected concurrent admission state", r.st)
		}
	}
	if id == "" || len(get(id).Children) != 2 {
		t.Fatal("missing atomic child membership")
	}
	if st := read(p, "awaiting_terminal"); st.LastRunID != id || st.ReservedOfferedBytes != "125000" {
		t.Fatal("incorrect pending reservation", st)
	}
	// A real receiver and sender execute the scheduled immutable job.
	cycle(b)
	deadline := time.Now().Add(5 * time.Second)
	for len(b.sync.pathReadiness()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("scheduled receiver not prepared")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cycle(b)
	cycle(a)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	v := get(id)
	if v.State != "complete" || v.Directions[0].Receiver == nil || v.Directions[0].Receiver.Bytes == 0 {
		t.Fatal("scheduled native workload did not qualify", v.Directions)
	}
	t.Logf("SCHEDULE_NATIVE_RESULT run=%s bytes=%d goodput=%f digest=%s", id, v.Directions[0].Receiver.Bytes, v.Directions[0].Receiver.GoodputBPS, v.Directions[0].Receiver.ReportSHA256)
	// The recovery reader consumes the actual schedule-owned retained run,
	// without starting a second schedule or treating payload as health.
	selection := controller.RecoveryPolicy{ID: "scheduled-recovery", Revision: "1", Service: protocol.ProbeObjectRef{ID: "fixture-service", Revision: "1"}, ActiveID: "candidate", PrimaryID: "candidate", MaxAge: time.Minute, MinimumSamples: 1, Candidates: []controller.RecoveryPolicyCandidate{{Path: controller.RecoveryPathSelection{ID: "candidate", Expected: p.Run}, ScheduleID: p.ID, Health: []controller.RecoveryHealthBinding{{Direction: "a_to_b", Policy: controller.ProbeHealthPolicy{ID: "schedule-recovery-health", Revision: "1", Rule: controller.ProbeHealthRule{Selection: controller.ProbeHealthSelection{Node: a.id, ID: "missing-fixture-probe", Origin: "local", Revision: protocol.Digest([]byte("absent"))}, Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, MaxGap: time.Minute, Severity: "warning"}}}}}}}
	decision, e := s.EvaluateRecoveryPolicy(ctx, selection)
	if e != nil || decision.State != "unqualified" || len(decision.Candidates) != 1 || decision.Candidates[0].Payload.State != "payload_qualified" || decision.Candidates[0].Payload.Evidence.Samples[0].RunID != id {
		t.Fatal("schedule-owned recovery evidence", decision, e)
	}
	t.Log("RECOVERY_POLICY_SCHEDULE_EVIDENCE_PASS exact schedule-owned retained run without effect or borrowed health")

	if st := tick(p, "waiting"); st.NextDue == nil {
		t.Fatal("missing fixed-delay due")
	}
	p.Paused = true
	tick(p, "paused")
	if st := read(p, "paused"); st.LastRunID != id || st.ReservedOfferedBytes != "125000" {
		t.Fatal("pause erased history", st)
	}
	p.Paused = false
	p.Interval = time.Nanosecond
	if st := tick(p, "total_budget_exhausted"); st.ReservedOfferedBytes != "125000" {
		t.Fatal("budget did not survive restart/edit", st)
	}
	// Raise the operator's budget. Cancellation is not a refund of an
	// admitted reservation. A new manual run never consumes this budget.
	total2 := uint64(250000)
	p.TotalOfferedBytes = &total2
	second := tick(p, "admitted").AdmittedRunID
	if second == id {
		t.Fatal("repeated scheduled ID")
	}
	if _, e := s.CancelPathRun(ctx, second); e != nil {
		t.Fatal(e)
	}
	cycle(a)
	cycle(b)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	if st := tick(p, "total_budget_exhausted"); st.ReservedOfferedBytes != "250000" {
		t.Fatal("canceled run reservation lost", st)
	}
	manual := p.Run
	manual.ID = "schedule-independent-manual"
	if e := s.EnqueuePathRun(ctx, manual, "fixture-owner"); e != nil {
		t.Fatal("schedule budget restricted manual run", e)
	}
	if _, e := s.CancelPathRun(ctx, manual.ID); e != nil {
		t.Fatal(e)
	}
	cycle(a)
	cycle(b)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	if st := read(p, "total_budget_exhausted"); st.ReservedOfferedBytes != "250000" {
		t.Fatal("manual run consumed schedule budget", st)
	}
	// Unbudgeted schedules may select native defaults. Adding a total
	// budget later must not pretend the old unknown reservation was zero.
	q := p
	q.ID = "native-schedule-unknown"
	q.MaxOfferedBytesPerRun = nil
	q.TotalOfferedBytes = nil
	q.Run.Directions = append([]protocol.PathDirection(nil), p.Run.Directions...)
	q.Run.Directions[0].Bitrate = nil
	unknown := tick(q, "admitted").AdmittedRunID
	if _, e := s.CancelPathRun(ctx, unknown); e != nil {
		t.Fatal(e)
	}
	cycle(a)
	cycle(b)
	a.sync.measureWG.Wait()
	b.sync.measureWG.Wait()
	cycle(a)
	cycle(b)
	q.Run.Directions[0].Bitrate = &rate
	q.TotalOfferedBytes = &total2
	tick(q, "historical_budget_unknown")
	t.Log("PATH_SCHEDULE_MTLS_PASS actual native scheduled run, atomic concurrent admission, fixed-delay, pause/resume, durable exact reservations, cancellation, historical unknown and independent manual admission")
}
