package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

func TestQualityStabilityComparability(t *testing.T) {
	source := ConnectionCheck{Node: "agent-a"}
	def := protocol.ProbeDefinition{Interval: "1m", Spec: protocol.NativeProbeSpec{Kind: "http", Layer: "application", ID: "check", Address: "192.0.2.1", Port: 8080, Dependencies: []protocol.ProbeDependency{{Node: "agent-a"}}}}
	c := protocol.ProbeConfiguration{State: "local", Effective: &def}
	v := newQualityCheck(source, &c, 0)
	if v.MaxGap != 3*time.Minute || len(v.deps) != 1 || len(def.Spec.Dependencies) != 1 {
		t.Fatal("definition lost")
	}
	def.Spec.ID = "check2"
	def.Interval = "60s"
	def.Spec.Dependencies[0].Node = "other"
	if newQualityCheck(source, &c, time.Minute).ComparisonSHA256 != v.ComparisonSHA256 {
		t.Fatal("equivalent settings")
	}
	def.Spec.Port++
	other := newQualityCheck(source, &c, time.Minute)
	if other.ComparisonSHA256 == v.ComparisonSHA256 || other.AlternateSHA256 != v.AlternateSHA256 || other.MaxGap != time.Minute {
		t.Fatal("alternate ingress")
	}
	for _, change := range []func(*protocol.ProbeDefinition){
		func(d *protocol.ProbeDefinition) { d.Spec.Address = "2001:db8::1" },
		func(d *protocol.ProbeDefinition) { d.Spec.ExpectedStatus = 204 },
		func(d *protocol.ProbeDefinition) { d.Spec.SourceLocation.Network = "different" },
		func(d *protocol.ProbeDefinition) {
			d.Spec.Service = &protocol.ProbeObjectRef{ID: "another", Revision: "2"}
		},
		func(d *protocol.ProbeDefinition) { d.Interval = "5s" },
	} {
		d := def.Clone()
		change(&d)
		c.Effective = &d
		if newQualityCheck(source, &c, 0).AlternateSHA256 == v.AlternateSHA256 {
			t.Fatal("unequal settings compared")
		}
	}
}

func TestQualityStabilitySeries(t *testing.T) {
	v := QualityCheck{}
	v.summarizeHours()
	if v.SuccessFraction != nil || v.First != nil {
		t.Fatal("empty coverage")
	}
	h := MonitoringHistory{MaxGap: time.Minute}
	var st hourlyState
	base := time.Date(2026, 1, 8, 10, 59, 59, 0, time.UTC)
	for i, o := range []string{"unavailable", "success", "unexpected_response", "timeout"} {
		st.add(&h, testHourSample(base.Add(time.Duration(i)*time.Second), int64(i+1), o))
	}
	st.add(&h, testHourSample(base.Add(2*time.Minute), 5, "success"))
	v.Hours = h.Hours
	v.summarizeHours()
	if len(v.Hours) != 2 || !v.First.Equal(base) || !v.Last.Equal(base.Add(2*time.Minute)) || v.Gaps != 1 || v.Unknown != 1 || v.Success != 2 || v.Failed != 1 || v.Unanswered != 1 || *v.SuccessFraction != 0.5 {
		t.Fatal(v)
	}
}

func TestQualityStabilityIncidentIntervals(t *testing.T) {
	at := func(v int) time.Time { return time.Unix(int64(v), 0).UTC() }
	var c QualityCheck
	add := func(start, end int, partial bool) {
		r := at(end)
		c.appendIncident(QualityIncident{OpenedAt: at(start), ResolvedAt: &r, Partial: partial}, at(20), at(100))
	}
	add(7, 20, false)
	add(100, 150, false)
	add(35, 43, false)
	add(10, 25, false)
	add(30, 40, false)
	add(32, 36, false)
	add(45, 50, false)
	add(55, 65, true)
	add(88, 112, false)
	c.appendIncident(QualityIncident{OpenedAt: at(98), State: "open"}, at(20), at(100))
	c.summarizeIncidents(at(20), at(100))
	if len(c.Incidents) != 8 || *c.DowntimeSeconds != 35 || *c.MeanRecoverySeconds != 9 || c.Incidents[5].Seconds != nil || c.Incidents[7].Seconds != nil {
		t.Fatal(c)
	}
}

// Standalone private fixture: retained data, not a live provider evaluation.
func TestQualityStabilityPostgres(t *testing.T) {
	dsn := os.Getenv("NODRIX_TEST_QUALITY_DSN")
	if dsn == "" {
		t.Skip("requires dedicated private PostgreSQL quality fixture")
	}
	cfg, e := pgx.ParseConfig(dsn)
	if e != nil || cfg.Database != "nodrix_stage_b_test_quality" || !filepath.IsAbs(cfg.Host) || cfg.Password != "" {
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
	db, e := pgx.ConnectConfig(ctx, cfg)
	must(e)
	var n int
	must(db.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname='public'").Scan(&n))
	db.Close(ctx)
	if n != 0 {
		t.Fatal("fixture not empty")
	}
	s, e := Open(ctx, dsn, "quality-test")
	must(e)
	defer s.Close()
	exec := func(sql string, args ...any) { t.Helper(); _, err := s.db.Exec(ctx, sql, args...); must(err) }
	const src = "node-a"
	path := PathIncidentScope{Kind: "group", ID: "connection-a", Revision: 1}
	doc := ConnectionDocument{Name: "Quality connection"}
	spec := protocol.NativeProbeSpec{Kind: "http", ID: "probe-a", Layer: "application", Address: "127.0.0.1", Port: 8080, PathRef: &protocol.ProbeObjectRef{ID: path.ID, Revision: "1"}}
	for _, node := range []string{src, "node-b"} {
		cert, secret := protocol.Digest([]byte(node)), node+"-fixture-only-enrollment-secret"
		must(s.Register(ctx, protocol.NodeRegistration{Node: node, CertificateSHA256: cert, JoinSHA256: protocol.Digest([]byte(secret)), ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}))
		_, err := s.Join(ctx, cert, protocol.Join{Version: protocol.Version, Node: node, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Secret: secret})
		must(err)
		doc.Members = append(doc.Members, InspectSelection{Node: node, Resource: "backhaul:quality", OperationID: "op", Epoch: s.epoch, WriterGeneration: s.writerGeneration, Source: "central", Fence: 1})
		spec.Dependencies = append(spec.Dependencies, protocol.ProbeDependency{Node: node, Epoch: s.epoch, Resource: "backhaul:quality", Fence: 1, SpecSHA256: protocol.Digest([]byte(node))})
	}
	digest, e := catalogDigest(ConnectionChange{ID: path.ID, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: doc}, "fixture")
	must(e)
	exec(`INSERT INTO connection_revisions(id,revision,writer_generation,document,change_sha256,actor) VALUES($1,1,$2,$3,$4,'fixture')`, path.ID, s.writerGeneration, doc, digest)
	def := protocol.ProbeDefinition{Spec: spec, Interval: "5s"}
	cat := protocol.ProbeCatalog{Version: protocol.Version, Node: src, Epoch: s.epoch, WriterGeneration: s.writerGeneration, Known: true, Sampling: true, Definitions: []protocol.ProbeConfiguration{{ID: spec.ID, State: "local", Effective: &def, Local: &def, ScheduledCollection: true}}}
	must(cat.Validate())
	exec("UPDATE nodes SET probe_catalog=$1,probe_catalog_at=clock_timestamp() WHERE id=$2", cat, src)
	exec("INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES ($1,$2,'stream',5,5)", src, s.epoch)
	base := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	rule := sampledFixtureRule()
	rule.Connection = &path
	rule.Selection.Revision = def.Digest()
	choices, e := s.AlertPaths(ctx, rule.Selection)
	must(e)
	if len(choices) != 1 || choices[0].Scope != path || choices[0].Name != doc.Name {
		t.Fatalf("path review: %+v", choices)
	}
	// A restored member cannot authorize a rule against the new writer.
	selectWriter := func(writer string) {
		for i := range doc.Members {
			doc.Members[i].WriterGeneration = writer
		}
		sum, e := catalogDigest(ConnectionChange{ID: path.ID, CatalogEdit: CatalogEdit{WriterGeneration: writer}, ConnectionDocument: doc}, "fixture")
		must(e)
		exec("UPDATE connection_revisions SET document=$1,change_sha256=$2,writer_generation=$3 WHERE id=$4", doc, sum, writer, path.ID)
	}
	selectWriter(protocol.Digest([]byte("prior-writer")))
	stale, err := s.AlertPaths(ctx, rule.Selection)
	must(err)
	if len(stale) != 0 {
		t.Fatalf("old writer offered: %+v", stale)
	}
	selectWriter(s.writerGeneration)
	policy := ProbeHealthPolicy{ID: "policy-a", Revision: "revision", Rule: rule}
	for j := 1; j <= 5; j++ {
		at := base.Add(time.Duration(j) * 5 * time.Second)
		o := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: src, Epoch: s.epoch, Resource: spec.Resource(), StartedAt: at, ObservedAt: at, RuntimeOrder: protocol.RuntimeOrder{Series: "quality", Sequence: uint64(j)}}, Spec: spec, SpecSHA256: spec.Revision(), ConfigurationRevision: def.Digest(), ConfigurationOrigin: "local", Stage: "http", Outcome: "success", Reason: "observed_response", Connected: true, LocalEndpoint: "127.0.0.1:2345", HTTPStatus: 200}
		if j == 2 || j == 3 {
			o.Outcome, o.Reason, o.HTTPStatus = "unexpected_response", "unexpected_status", 503
		}
		if j == 1 {
			o.ConfigurationRevision = protocol.Digest([]byte("older"))
		}
		raw, err := json.Marshal(o)
		must(err)
		exec(`INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256) VALUES($1,$2,'stream',$3,$4,$5,$5,$5,$6,$7)`, src, s.epoch, j, spec.Resource(), at, raw, protocol.Digest(raw))
		plan, err := s.prepareProbeHealth(ctx, policy)
		must(err)
		pos := runtimePosition{ref: CounterObservationRef{Stream: "stream", Sequence: int64(j), ReceivedAt: at, PayloadSHA256: protocol.Digest(raw)}, order: o.RuntimeOrder, before: at.UnixNano(), after: at.UnixNano()}
		state, reason := classifyProbeOutcome(o)
		member := ProbeHealthMember{State: state, Reason: reason, Health: ConfiguredProbeHealth{position: &pos, RetainedProbe: &ProbeReport{Observation: &o}}}
		_, err = s.finishProbeHealth(ctx, policy, plan, member, at, nil)
		must(err)
		if j <= 3 {
			independent := policy
			independent.ID = "check-only"
			independent.Rule.Connection = nil
			checkPlan, e := s.prepareProbeHealth(ctx, independent)
			must(e)
			_, e = s.finishProbeHealth(ctx, independent, checkPlan, member, at, nil)
			must(e)
		}
	}
	sel := QualityConnection{Kind: path.Kind, ID: path.ID}
	read := func(p *accessPrincipal, from, until time.Time) QualityStability {
		t.Helper()
		v, e := s.tunnelQuality(ctx, QualityQuery{From: from, Until: until, Connections: []QualityConnection{sel}}, p)
		must(e)
		return v.Connections[0]
	}
	end := base.Add(time.Minute)
	all := read(nil, base, end)
	if len(all.Checks) != 1 {
		t.Fatal("checks", all)
	}
	c := all.Checks[0]
	if len(c.CheckAlerts) != 1 || c.CheckAlerts[0].PolicyID != "check-only" || c.CheckAlerts[0].DomainKey == "" {
		t.Fatalf("check alert attribution: %+v", c.CheckAlerts)
	}
	if c.Success != 2 || c.Failed != 2 || c.PolicyCount != 1 || len(c.Incidents) != 1 || c.DowntimeSeconds == nil || *c.DowntimeSeconds != 10 || *c.MeanRecoverySeconds != 10 {
		t.Fatal(c)
	}
	clipped := read(nil, base.Add(18*time.Second), base.Add(25*time.Second)).Checks[0]
	if clipped.Success != 1 || clipped.Failed != 0 || *clipped.DowntimeSeconds != 7 || clipped.MeanRecoverySeconds != nil {
		t.Fatal(clipped)
	}
	var p accessPrincipal
	allow := func(op string) { p.Grants = append(p.Grants, AccessGrant{Operation: op, Node: "*", Resource: "*"}) }
	allow("tunnel_quality")
	if _, err := s.tunnelQuality(ctx, QualityQuery{From: base, Until: end, Connections: []QualityConnection{sel}}, &p); !errors.Is(err, ErrDenied) {
		t.Fatal("missing connection grant", err)
	}
	allow("connection_detail")
	if v := read(&p, base, end); len(v.Checks) != 0 {
		t.Fatal("probe disclosure")
	}
	allow("probe_health")
	if v := read(&p, base, end); len(v.Checks) != 1 || v.Checks[0].HistoryAvailable || v.Checks[0].SuccessFraction != nil {
		t.Fatal("history disclosure", v)
	}
	allow("history")
	allow("incidents")
	if v := read(&p, base, end); v.IncidentsAvailable || v.Checks[0].Success != 2 || len(v.Checks[0].CheckAlerts) != 0 || len(v.Checks[0].Incidents) != 0 {
		t.Fatal("timeline disclosure", v)
	}
	allow("incident_transitions")
	if v := read(&p, base, end); !v.IncidentsAvailable || len(v.Checks[0].Incidents) != 1 {
		t.Fatal("full grants", v)
	}
	// A second connection with the same member set and its own history.
	// Request in reverse order; grant history for only one of the checks.
	other := QualityConnection{Kind: connectionGroup, ID: "connection-b"}
	digest, e = catalogDigest(ConnectionChange{ID: other.ID, CatalogEdit: CatalogEdit{WriterGeneration: s.writerGeneration}, ConnectionDocument: doc}, "fixture")
	must(e)
	exec(`INSERT INTO connection_revisions(id,revision,writer_generation,document,change_sha256,actor) VALUES($1,1,$2,$3,$4,'fixture')`, other.ID, s.writerGeneration, doc, digest)
	alt := def.Clone()
	alt.Spec.ID = "probe-b"
	alt.Spec.PathRef = &protocol.ProbeObjectRef{ID: other.ID, Revision: "1"}
	both := cat
	both.Definitions = append(both.Definitions, protocol.ProbeConfiguration{ID: alt.Spec.ID, State: "local", Effective: &alt, Local: &alt, ScheduledCollection: true})
	must(both.Validate())
	exec("UPDATE nodes SET probe_catalog=$1 WHERE id=$2", both, src)
	exec("INSERT INTO telemetry_streams(node,epoch,stream,last_sequence,accepted_sequence) VALUES ($1,$2,'other-stream',1,1)", src, s.epoch)
	at := base.Add(15 * time.Second)
	sample := evidence.ProbeEvidence{TelemetryIdentity: evidence.TelemetryIdentity{Node: src, Epoch: s.epoch, Resource: alt.Spec.Resource(), StartedAt: at, ObservedAt: at, RuntimeOrder: protocol.RuntimeOrder{Series: "second", Sequence: 1}}, Spec: alt.Spec, SpecSHA256: alt.Spec.Revision(), ConfigurationOrigin: "local", ConfigurationRevision: alt.Digest(), Stage: "http", Outcome: "success", Reason: "observed_response", Connected: true, LocalEndpoint: "127.0.0.1:2345", HTTPStatus: 200}
	raw, e := json.Marshal(sample)
	must(e)
	exec(`INSERT INTO telemetry_observations(node,epoch,stream,sequence,resource,started_at,observed_at,received_at,payload,payload_sha256) VALUES($1,$2,'other-stream',1,$3,$4,$4,$4,$5,$6)`, src, s.epoch, alt.Spec.Resource(), at, raw, protocol.Digest(raw))
	query := QualityQuery{Connections: []QualityConnection{other, sel}, From: base, Until: end}
	must(s.WithQualitySnapshot(ctx, func(scoped context.Context) bool {
		page, e := s.ListConnections(scoped, BrowseQuery{Limit: 1})
		must(e)
		if len(page.Items) != 1 || page.Items[0].ID != sel.ID || page.NextCursor == "" || len(page.Items[0].Checks) > 0 {
			t.Fatal("expected only the first choice")
		}
		// The older definition ends only its own Overview strip.
		tiles := []OverviewConnectionTile{{Samples: []DeliverySamples{{Check: ConnectionCheck{Node: src, ID: spec.ID}}, {Check: ConnectionCheck{Node: src, ID: alt.Spec.ID}}}}}
		configs := [][]*protocol.ProbeConfiguration{{&both.Definitions[0], &both.Definitions[1]}}
		counted := &projectionCountingTx{Tx: s.qualitySnapshot(scoped).tx}
		must(s.readDeliverySamples(scoped, counted, end, tiles, configs))
		a, b := tiles[0].Samples[0], tiles[0].Samples[1]
		if counted.queries != 1 || len(a.Outcomes) != 4 || a.Successful != 2 || a.Outcomes[0] == "response_observed" || a.Outcomes[3] != "response_observed" || len(b.Outcomes) != 1 || b.Successful != 1 {
			t.Fatal("delivery batch mixed strips or crossed a revision", a, b)
		}
		// Simulate retention between list and report, from another transaction.
		exec("DELETE FROM telemetry_observations WHERE stream='other-stream'")
		report, e := s.TunnelQuality(scoped, query)
		must(e)
		if !report.AsOf.Equal(page.AsOf) || len(report.Connections) != 2 || len(report.Connections[0].Checks) != 1 || len(report.Connections[1].Checks) != 1 {
			t.Fatal("snapshot mismatch")
		}
		one, two := report.Connections[0].Checks[0], report.Connections[1].Checks[0]
		if len(one.CheckAlerts) != 0 || len(two.CheckAlerts) != 1 || one.Success != 1 || one.Failed != 0 || one.PolicyCount != 0 || two.Success != 2 || two.Failed != 2 || two.PolicyCount != 1 || len(two.Incidents) != 1 {
			t.Fatal("crossed history or policy evidence")
		}
		restricted := accessPrincipal{Grants: []AccessGrant{
			{Operation: "tunnel_quality", Node: "*", Resource: "*"},
			{Operation: "connection_detail", Node: "*", Resource: "*"},
			{Operation: "probe_health", Node: "*", Resource: "*"},
			{Operation: "history", Node: "*", Resource: "backhaul:quality"},
			{Operation: "history", Node: src, Resource: spec.Resource()},
		}}
		limited, e := s.tunnelQuality(scoped, query, &restricted)
		must(e)
		one, two = limited.Connections[0].Checks[0], limited.Connections[1].Checks[0]
		if one.HistoryAvailable || one.Success != 0 || len(one.Hours) > 0 || !two.HistoryAvailable || two.Success != 2 || two.PolicyCount != 0 {
			t.Fatal("history or incident grant leak")
		}
		restricted.Grants = restricted.Grants[:1]
		if _, e = s.tunnelQuality(scoped, query, &restricted); !errors.Is(e, ErrDenied) {
			t.Fatal("picker conferred detail", e)
		}
		return true
	}))
	fresh, e := s.TunnelQuality(ctx, query)
	must(e)
	if fresh.Connections[0].Checks[0].Success != 0 {
		t.Fatal("history survived into a later request")
	}
	exec("UPDATE nodes SET probe_catalog=$1 WHERE id=$2", cat, src)
	// Compare the local CLI transport and the operation shared by API, MCP and scoped panel reads.
	data, e := json.Marshal(QualityQuery{From: base, Until: end, Connections: []QualityConnection{sel}})
	must(e)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/v1/tunnel-quality", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	s.Local(time.Minute).ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var local QualityReport
	must(json.Unmarshal(rec.Body.Bytes(), &local))
	reg, e := s.accessOperations(nil)
	must(e)
	scoped, e := reg["tunnel_quality"].invoke(ctx, p, data)
	must(e)
	for _, report := range []QualityReport{local, scoped.(QualityReport)} {
		if len(report.Connections) != 1 || len(report.Connections[0].Checks) != 1 {
			t.Fatal("missing quality evidence")
		}
		check := report.Connections[0].Checks[0]
		if check.SuccessFraction == nil || *check.SuccessFraction != .5 || check.DowntimeSeconds == nil || *check.DowntimeSeconds != 10 {
			t.Fatal("operation parity")
		}
	}
	exec("UPDATE nodes SET probe_catalog_at=clock_timestamp()-interval '1 day' WHERE id=$1", src)
	expired := read(nil, base, end).Checks[0]
	if expired.SuccessFraction == nil || *expired.SuccessFraction != .5 || checkSignal(expired.Check) != "unknown" {
		t.Fatal("stale catalog must preserve just history", expired)
	}
	exec("UPDATE nodes SET probe_catalog_at=clock_timestamp() WHERE id=$1", src)
	// A temporary return to a previous local definition must break
	// continuity even if the receipt times would otherwise fit the gap.
	exec("UPDATE telemetry_observations SET received_at=$1 WHERE sequence=1", base.Add(17*time.Second))
	interrupted := read(nil, base, end).Checks[0]
	if interrupted.Discontinuities == 0 || interrupted.Success != 2 || interrupted.Failed != 2 {
		t.Fatal("missing interruption", interrupted)
	}
	// Retention of policy transitions is independent from raw attempts.
	exec("DELETE FROM telemetry_observations WHERE node=$1", src)
	pruned := read(nil, base, end).Checks[0]
	if pruned.SuccessFraction != nil || pruned.DowntimeSeconds == nil || *pruned.DowntimeSeconds != 10 {
		t.Fatal("fabricated coverage or lost confirmed transitions", pruned)
	}
	// A changed current probe must not inherit a previous revision's incident.
	def.Interval = "15s"
	exec("UPDATE nodes SET probe_catalog=$1,probe_catalog_at=clock_timestamp() WHERE id=$2", cat, src)
	changed := read(nil, base, end).Checks[0]
	if len(changed.CheckAlerts) != 0 || changed.Revision == c.Revision || changed.PolicyCount != 0 || len(changed.Incidents) != 0 || changed.DowntimeSeconds != nil {
		t.Fatal("cross-revision leak", changed)
	}

}

func TestQualityAttemptPreview(t *testing.T) {
	var q QualityCheck
	q.noteAttempt("dropped")
	q.noteAttempt("response_issue_observed")
	for range 10 {
		q.noteAttempt("response_observed")
	}
	q.noteAttempt("response_unconfirmed")
	if len(q.Recent) != 12 || q.Recent[0] != "response_issue_observed" || q.Recent[11] != "response_unconfirmed" {
		t.Fatal(q.Recent)
	}
	b, err := json.Marshal(q)
	if err != nil || bytes.Contains(b, []byte("response_unconfirmed")) {
		t.Fatal("preview must stay out of public reports", err)
	}
}
