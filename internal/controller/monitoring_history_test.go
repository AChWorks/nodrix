package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func testHourSample(at time.Time, seq int64, outcome string) hourSample {
	before, after := at.UnixNano()-1, at.UnixNano()
	id := evidence.TelemetryIdentity{StartedAt: at.Add(-time.Millisecond), ObservedAt: at, RuntimeOrder: protocol.RuntimeOrder{Series: "series", Sequence: uint64(seq)}}
	return hourSample{ref: evidence.ObservationRef{Stream: "s", Sequence: seq, ReceivedAt: at}, id: id, data: evidence.ProbeEvidence{TelemetryIdentity: id, Outcome: outcome, SpecSHA256: "spec", ElapsedNS: seq * 1000000}, before: &before, after: &after}
}

func TestMonitoringHistoryProbe(t *testing.T) {
	out := MonitoringHistory{MaxGap: time.Minute}
	var state hourlyState
	at := time.Date(2026, 1, 8, 10, 59, 10, 0, time.UTC)
	for i, o := range []string{"success", "success", "unexpected_response", "timeout", "success", "unavailable", "success", "no_reply"} {
		state.add(&out, testHourSample(at.Add(time.Duration(i)*15*time.Second), int64(i+1), o))
	}
	state.add(&out, testHourSample(at.Add(3*time.Hour), 9, "success"))
	a, b, c := out.Hours[0].Probe, out.Hours[1].Probe, out.Hours[2].Probe
	if len(out.Hours) != 3 || a.ComparablePairs != 3 || a.Success != 2 || a.Failed != 1 || a.Unanswered != 1 || a.Unknown != 0 || *a.SuccessFraction != 0.5 || a.Elapsed.Count != 2 || a.Elapsed.Mean != 1.5 || a.Variation.Count != 1 || a.Variation.Max != 1 || a.Interruptions != 1 {
		t.Fatal("attempt statistics", a)
	}
	if b.Unknown != 1 || b.Recoveries != 1 || b.Interruptions != 1 || *b.LastRecoveredSpan != 30*time.Second || b.Variation != nil || *b.SuccessFraction != 2.0/3 {
		t.Fatal("cross hour recovery", b)
	}
	if c.Recoveries != 0 || c.LastRecoveredSpan != nil || out.Hours[2].Gaps != 1 {
		t.Fatal("bridged gap")
	}
	for _, change := range []func(*hourSample){
		func(s *hourSample) { s.before = nil },
		func(s *hourSample) { s.after = nil },
		func(s *hourSample) { s.id.RuntimeOrder.Series = "restart" },
		func(s *hourSample) { s.ref.Stream = "new-stream" },
		func(s *hourSample) { s.id.RuntimeOrder.Sequence = 1 },
		func(s *hourSample) { s.id.StartedAt = at.Add(-time.Second) },
		func(s *hourSample) { s.id.ObservedAt = at.Add(2 * time.Minute) },
		func(s *hourSample) {
			v := s.data.(evidence.ProbeEvidence)
			v.ConfigurationRevision = "other"
			s.data = v
		},
	} {
		o := MonitoringHistory{MaxGap: time.Minute}
		var st hourlyState
		st.add(&o, testHourSample(at, 1, "success"))
		cur := testHourSample(at.Add(time.Second), 2, "timeout")
		change(&cur)
		st.add(&o, cur)
		h := o.Hours[0]
		if h.Probe.Interruptions != 0 || h.MixedRevisions && h.Probe.SuccessFraction != nil {
			t.Fatal("correlated incompatible evidence", h)
		}
	}
}

func TestMonitoringHistoryEngine(t *testing.T) {
	at := time.Date(2026, 1, 8, 10, 1, 10, 0, time.UTC)
	makeSample := func(i int64, inv string) hourSample {
		v := testHourSample(at.Add(time.Duration(i)*time.Second), i, "")
		v.data = evidence.ManagedBackhaulEvidence{Fence: fleetPtr(int64(2)), SpecSHA256: protocol.Digest([]byte("revision")), Reading: &engine.BackhaulRuntimeReading{ConfigurationState: "verified", UnitActiveState: "active", ProcessState: "verified", MainPID: fleetPtr(7), ServiceTraffic: &engine.ServiceTraffic{InvocationID: inv, MonotonicNS: i * int64(time.Second), IngressBytes: uint64(i) * 123, EgressBytes: 50}}}
		return v
	}
	const inv = "aabbccddeeff00112233445566778899"
	o := MonitoringHistory{MaxGap: time.Minute}
	var st hourlyState
	st.add(&o, makeSample(1, inv))
	st.add(&o, makeSample(2, inv))
	st.add(&o, makeSample(3, "11223344556677889900112233445566"))
	broken := makeSample(4, inv)
	broken.data.(evidence.ManagedBackhaulEvidence).Reading.ConfigurationState = "unknown"
	st.add(&o, broken)
	st.add(&o, makeSample(5, inv))
	h := o.Hours[0].Engine
	if o.Hours[0].Discontinuities != 1 || h.Verified != 4 || h.Unknown != 1 || h.Ingress.Count != 1 || h.Ingress.Mean != 123 || h.Egress.Count != 1 || h.Egress.Mean != 0 {
		t.Fatal(h)
	}
	inactive := makeSample(6, inv)
	r := inactive.data.(evidence.ManagedBackhaulEvidence).Reading
	r.UnitActiveState, r.ProcessState, r.MainPID = "inactive", "no_main_pid", fleetPtr(0)
	st.add(&o, inactive)
	st.add(&o, makeSample(7, inv))
	if h.Inactive != 1 || h.Interruptions != 1 || h.Recoveries != 1 || *h.LastRecoveredSpan != time.Second || h.Ingress.Count != 1 {
		t.Fatal("local process transition", h)
	}
	change := makeSample(8, inv)
	*change.data.(evidence.ManagedBackhaulEvidence).Fence = 3
	st.add(&o, change)
	if !o.Hours[0].MixedRevisions || h.Ingress != nil || h.Egress != nil {
		t.Fatal("combined different revisions")
	}
}

func TestMonitoringHistoryPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_MONITORING_HISTORY_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL monitoring fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_monitoring_history" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
		t.Fatal("select empty private socket database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	c, e := pgx.ConnectConfig(ctx, cfg)
	must(e)
	var n int
	must(c.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&n))
	c.Close(ctx)
	if n != 0 {
		t.Fatal("fixture not empty")
	}
	s, e := Open(ctx, dsn, "monitor-epoch")
	must(e)
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	const node = "test-monitor"
	cert, secret := protocol.Digest([]byte(node)), node+"-fixture-only-enrollment-secret"
	must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
	_, e = s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
	must(e)
	p := evidence.NativeProbeSpec{ID: "tcp", Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: 42}
	base := "/v1/nodes/" + node + "/telemetry/history?resource=" + p.Resource()
	query := base + "&rollup=hour&from=" + time.Now().UTC().Add(-time.Minute).Format(time.RFC3339) + "&until=" + time.Now().UTC().Add(time.Minute).Format(time.RFC3339) + "&max_gap=60s"
	get := func(path string, code int) []byte {
		t.Helper()
		r := httptest.NewRecorder()
		s.Local(5*time.Second).ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != code {
			t.Fatal("unexpected status", r.Code, r.Body.String())
		}
		return r.Body.Bytes()
	}
	get(base, 200)
	remote := httptest.NewRecorder()
	s.Remote(time.Second).ServeHTTP(remote, httptest.NewRequest(http.MethodGet, query, nil))
	if remote.Code != http.StatusNotFound {
		t.Fatalf("remote history route %d", remote.Code)
	}
	get(strings.Replace(query, node, "missing", 1), 404)
	for _, bad := range []string{query + "&stream=other", query + "&rollup=hour", query + "&cursor=x", strings.Replace(query, "60s", "0s", 1), strings.Replace(query, "hour", "day", 1), base + "&rollup=hour", strings.Replace(query, p.Resource(), "invalid", 1)} {
		get(bad, 400)
	}
	read := func() MonitoringHistory { var v MonitoringHistory; must(json.Unmarshal(get(query, 200), &v)); return v }
	if v := read(); len(v.Hours) != 0 || v.LastSourceFreshness != "unknown" {
		t.Fatal("expected empty", v)
	}
	publish := func(i int64, series string) evidence.ProbeEvidence {
		poll, e := s.Poll(ctx, node, protocol.PollRequest{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, ConfiguredAdapters: []string{"frp"}, ResourceFeatures: protocol.ResourceFeatures()})
		must(e)
		now := time.Now().UTC()
		v := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: node, Epoch: s.epoch, Resource: p.Resource(), StartedAt: now, ObservedAt: now, SourceAnchor: poll.SourceAnchor, RuntimeOrder: protocol.RuntimeOrder{Series: series, Sequence: uint64(i)}}, Spec: p, SpecSHA256: p.Revision(), Stage: "connect", Outcome: "success", Reason: "observed_response", Connected: true, LocalEndpoint: "127.0.0.1:2345"}
		if i == 32 || i == 109 {
			v.Outcome, v.Reason, v.Connected = "refused", "connection_refused", false
		}
		if i == 2 {
			v.Outcome, v.Reason, v.Connected = "timeout", "attempt_deadline", false
		}
		raw, e := json.Marshal(v)
		must(e)
		route, feature := protocol.ObservationCompatibility(raw)
		_, e = s.AcceptTelemetry(ctx, node, protocol.TelemetryPublication{TelemetryPosition: protocol.TelemetryPosition{Version: protocol.Version, Node: node, Epoch: s.epoch, Stream: "stream", Sequence: i, LastSequence: i, PayloadSHA256: protocol.Digest(raw)}, Observation: raw, TypedRouteAttachment: route, ResourceFeature: feature})
		must(e)
		return v
	}
	for i := int64(1); i <= 3; i++ {
		publish(i, "series")
	}
	check := func(v MonitoringHistory) {
		t.Helper()
		var samples, unanswered int64
		for _, h := range v.Hours {
			samples += h.Samples
			unanswered += h.Probe.Unanswered
		}
		if samples != 3 || unanswered != 1 || v.LastReceiptFreshness != "recent" {
			t.Fatal(v)
		}
	}
	v := read()
	check(v)
	if v.LastSourceFreshness != "recent" || v.Hours[len(v.Hours)-1].Probe.Recoveries != 1 {
		t.Fatal("missing bounded recovery", v)
	}
	s.Close()
	s, e = Open(ctx, dsn, "monitor-epoch")
	must(e)
	check(read())
	last := v.Hours[len(v.Hours)-1].Last
	window, err := s.ReadMonitoringHistory(ctx, node, p.Resource(), last, last.Add(time.Nanosecond), time.Nanosecond)
	must(err)
	if len(window.Hours) != 1 || window.Hours[0].Samples != 1 || window.LastReceiptFreshness != "stale" || window.Hours[0].Probe.Recoveries != 0 {
		t.Fatal("boundary or stale classification", window)
	}
	before, err := s.ReadMonitoringHistory(ctx, node, p.Resource(), v.From, last, time.Minute)
	must(err)
	var samples int64
	for _, h := range before.Hours {
		samples += h.Samples
	}
	if samples != 2 {
		t.Fatal("exclusive until", before)
	}
	s.sourceClock = newSourceClock()
	old := read()
	check(old)
	if old.LastSourceFreshness != "unknown" || old.Hours[len(old.Hours)-1].Probe.Recoveries != 0 {
		t.Fatal("trusted a different clock domain", old)
	}
	// Model a new boot at reopen. A read of the accepted frontier can
	// bound old publications, but cannot make any of them fresh.
	report, e := s.ReadProbe(ctx, node, p.ID, DefaultDiscoveryPolicy())
	must(e)
	if report.Qualified || report.Source == nil || report.Source.State != "unknown" {
		t.Fatal("old sample became current across a clock change", report)
	}
	publish(4, "restarted")
	report, e = s.ReadProbe(ctx, node, p.ID, DefaultDiscoveryPolicy())
	must(e)
	if !report.Qualified || report.Selection.RetainedCount != 4 || report.Reference.Sequence != 4 {
		t.Fatal("fresh post-reopen poll did not supersede retained observations", report.Selection)
	}
	// The disposable stream now ends in a receipt tie. Exercise the real
	// SQL boundary in each direction without relying on clock resolution.
	_, e = s.db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$1 WHERE node=$2", last, node)
	must(e)
	for _, order := range []string{"", "desc"} {
		raw := "limit=2"
		if order != "" {
			raw += "&order=" + order
		}
		for i := 0; i < 2; i++ {
			page, err := s.historyPage(ctx, node, raw)
			must(err)
			if len(page.Observations) != 2 || (page.NextCursor != "") != (i == 0) {
				t.Fatalf("bad page size or continuation, order=%q page=%d", order, i)
			}
			for j, row := range page.Observations {
				want := int64(2*i + j + 1)
				if order == "desc" {
					want = 5 - want
				}
				if row.Sequence != want {
					t.Fatalf("order=%q got %d want %d", order, row.Sequence, want)
				}
			}
			raw += "&cursor=" + page.NextCursor
		}
	}

	// A refreshed summary must advance beyond the first full page. Keep
	// the earlier receipt tie to exercise the page boundary as well.
	for seq := int64(5); seq <= 31; seq++ {
		publish(seq, "restarted")
		if seq < 30 {
			continue
		}
		page, err := s.historyPage(ctx, node, "limit=25&order=desc")
		must(err)
		if len(page.Observations) != 25 || page.Observations[0].Sequence != seq || page.Observations[24].Sequence != seq-24 || page.NextCursor == "" {
			t.Fatalf("recent page did not advance to %d", seq)
		}
	}
	// A retained failure and its first recovery must survive longer runs
	// of success. Newer observations from another series must not mask them.
	failed := publish(32, "restarted")
	recovered := publish(33, "restarted")
	var head evidence.ProbeEvidence
	for seq := int64(34); seq <= 107; seq++ {
		head = publish(seq, "restarted")
	}
	other := publish(108, "other")
	ongoing := publish(109, "other")
	tx, _, err := beginBrowse(ctx, s)
	must(err)
	defer tx.Rollback(ctx)
	rows := []ConnectionSummary{{Checks: []ConnectionCheck{{State: "delivery_reply"}, {State: "delivery_reply"}, {State: "delivery_issue"}}}}
	must(s.fillCheckHistory(ctx, tx, rows, []checkHistory{{head: &head}, {index: 1, head: &other}, {index: 2, head: &ongoing}}))
	checkTimes := rows[0].Checks[0]
	if checkTimes.LastFailureAt == nil || !checkTimes.LastFailureAt.Equal(failed.ObservedAt) || checkTimes.RecoveredAt == nil || !checkTimes.RecoveredAt.Equal(recovered.ObservedAt) {
		t.Fatalf("retained sequence 32/33 not projected: %v, %v", checkTimes.LastFailureAt, checkTimes.RecoveredAt)
	}
	if c := rows[0].Checks[1]; c.LastFailureAt != nil || c.RecoveredAt != nil {
		t.Fatal("history crossed the head or source series", c)
	}
	if c := rows[0].Checks[2]; c.LastFailureAt == nil || !c.LastFailureAt.Equal(ongoing.ObservedAt) || c.RecoveredAt != nil {
		t.Fatal("current issue misclassified", c)
	}
}

func TestMonitoringHistoryGaugeAndEcho(t *testing.T) {
	at := time.Date(2026, 1, 8, 10, 1, 10, 0, time.UTC)
	node, echo := MonitoringHistory{MaxGap: time.Minute}, MonitoringHistory{MaxGap: time.Minute}
	var ns, es hourlyState
	for i, o := range []string{"success", "no_reply", "unavailable", "timeout"} {
		v := testHourSample(at.Add(time.Duration(i)*time.Second), int64(i+1), o)
		x := v.data.(evidence.ProbeEvidence)
		x.Spec.Kind, x.Stage = "icmp", "echo"
		if o == "no_reply" {
			x.Reason = "icmp_no_reply"
		}
		v.data = x
		es.add(&echo, v)
		n := evidence.NodeResourceEvidence{Node: "node", Epoch: "epoch", Resource: protocol.TelemetryNodeResource, BootID: fleetReading("boot"), MountNamespace: fleetReading("mnt:[1]"), CounterSeries: "node", CounterSequence: uint64(i + 1)}
		if i < 2 {
			n.Memory = fleetReading(evidence.NodeMemoryReading{Source: "linux_proc_meminfo", Total: fleetPtr(uint64(100)), Available: fleetPtr(uint64(i * 50))})
		}
		if i >= 2 {
			n.CounterSequence++
		}
		v.data = n
		ns.add(&node, v)
	}
	if h := echo.Hours[0].Probe; h.EchoNoReply != 1 || *h.EchoNoReplyFraction != 0.5 || h.Unanswered != 2 || h.Unknown != 1 {
		t.Fatal("included indeterminate echo attempts", h)
	}
	if node.Hours[0].Discontinuities != 1 {
		t.Fatal("missed node counter sequence", node)
	}
	if n := node.Hours[0].Node; n.RAM.Count != 2 || n.RAM.Mean != 0.75 || n.Swap != nil || n.Root != nil {
		t.Fatal("used missing values as zero", n)
	}
}
