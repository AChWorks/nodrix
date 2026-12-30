package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Two logical paths on authenticated Agents. The engine adapter is a
// fixture. HTTP receivers, measurements, ingestion and queue IO are real.
func testPathIncidents(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []*fixtureNode{a, b} {
		n.registry["stl"] = &fakeEngine{state: map[string]bool{}}
		n.reopen(t, ctx)
		must(n.sync.scheduledCycle(ctx))
	}
	var codes [2]atomic.Int64
	var defs []ProbeSchedule
	var policies []controller.ProbeHealthPolicy
	var groups []controller.ConnectionChange
	for i := 0; i < 2; i++ {
		id := fmt.Sprintf("receiver-%d", i)
		codes[i].Store(200)
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(int(codes[i].Load())) }))
		defer target.Close()
		group := controller.ConnectionChange{ID: id, CatalogEdit: controller.CatalogEdit{WriterGeneration: s.WriterGeneration()}, ConnectionDocument: controller.ConnectionDocument{Name: id}}
		spec := protocol.NativeProbeSpec{ID: id, Kind: "http", Layer: "application", Address: "127.0.0.1", Port: uint16(target.Listener.Addr().(*net.TCPAddr).Port), Path: "/private-receiver", ExpectedStatus: 200, PathRef: &protocol.ProbeObjectRef{ID: id, Revision: "1"}, Service: &protocol.ProbeObjectRef{ID: "common-service", Revision: "1"}}
		for j, n := range []*fixtureNode{a, b} {
			peer := []*fixtureNode{b, a}[j]
			addr := func(k int) string { return fmt.Sprintf("10.151.%d.%d/30", i, k+1) }
			resource := link(fmt.Sprintf("%032x", i+951), addr(j), addr(1-j))
			resource.Link.UnderlayLocal, resource.Link.UnderlayPeer = n.spec.Address.IP, peer.spec.Address.IP
			c := cmd(id+"-"+n.id, "ensure", resource, 0)
			c.Node = n.id
			must(s.Enqueue(ctx, c, c.Actor))
			must(n.sync.cycle(ctx))
			job, err := s.Job(ctx, c.ID)
			must(err)
			if job.Receipt == nil {
				t.Fatal("missing receipt", job.State)
			}
			raw, _ := json.Marshal(resource)
			group.Members = append(group.Members, controller.InspectSelection{Node: n.id, Epoch: c.Epoch, Resource: resource.Key(), OperationID: c.ID, Fence: c.Fence, Source: "central", WriterGeneration: s.WriterGeneration()})
			spec.Dependencies = append(spec.Dependencies, protocol.ProbeDependency{Node: n.id, Epoch: c.Epoch, Resource: resource.Key(), Fence: c.Fence, SpecSHA256: protocol.Digest(raw)})
		}
		_, err := s.SaveConnection(ctx, group, "local-uid:0")
		must(err)
		groups = append(groups, group)
		def := protocol.ProbeDefinition{Spec: spec, Interval: "250ms"}
		must(def.Validate())
		defs = append(defs, def)
		policies = append(policies, controller.ProbeHealthPolicy{ID: id, Revision: "v1", Rule: controller.ProbeHealthRule{
			Connection: &controller.PathIncidentScope{Kind: "group", ID: id, Revision: 1}, Selection: controller.ProbeHealthSelection{Node: a.id, ID: id, Origin: "local", Revision: def.Digest()}, Freshness: controller.DefaultDiscoveryPolicy(), OpenSamples: 2, RecoverySamples: 2, MaxGap: time.Minute, Severity: "warning"}})
	}
	a.j.ConfigureProbeControl(&ReachabilitySelection{Probes: defs}, true, true)
	sp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "receiver"), a.id, a.j.epoch, 1<<20)
	must(err)
	defer sp.Close()
	no := false
	collector, err := NewTelemetryCollector(a.j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	must(err)
	var after string
	var prev protocol.TelemetryPosition
	collect := func(first, second int) {
		t.Helper()
		codes[0].Store(int64(first))
		codes[1].Store(int64(second))
		publishFixtureProbeCatalog(t, ctx, a)
		budget, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		seen := map[string]bool{}
		for len(seen) < 2 {
			must(budget.Err())
			after, _, _, err = collector.step(budget, after)
			must(err)
			pub, e := sp.publication(budget)
			must(e)
			if pub.Sequence == 0 {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			var o evidence.ProbeEvidence
			must(json.Unmarshal(pub.Observation, &o))
			if o.HTTPStatus != map[string]int{"receiver-0": first, "receiver-1": second}[o.Spec.ID] {
				t.Fatal(o.Outcome, o.HTTPStatus)
			}
			prev, err = a.sync.publishTelemetry(budget, sp, prev)
			must(err)
			seen[o.Spec.ID] = true
		}
	}
	collect(200, 200)
	baseline := s.EvaluateProbeHealthPolicies(ctx, policies)
	for _, r := range baseline {
		must(r.Err)
		if r.Evaluation.Checkpoint.Probe.State != "awaiting_observation" {
			t.Fatal("baseline", r.Evaluation.Member.Reason, r.Evaluation.Member.Health.Composition)
		}
	}
	var calls atomic.Int64
	var limited atomic.Bool
	texts := make(chan string, 12)
	bot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Text string }
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			t.Error("body")
		}
		if limited.Swap(false) {
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"ok":false,"error_code":429,"parameters":{"retry_after":1}}`)
			return
		}
		texts <- req.Text
		fmt.Fprintf(w, `{"ok":true,"result":{"message_id":%d,"chat":{"id":-100}}}`, calls.Add(1))
	}))
	defer bot.Close()
	file := filepath.Join(t.TempDir(), "bot")
	must(os.WriteFile(file, []byte("721:fixture"), 0600))
	channel, err := controller.NewTelegramAlertChannel("path", controller.TelegramAlertConfig{BaseURL: bot.URL, BotID: 721, TokenFile: file, ChatID: "-100"}, bot.Client())
	must(err)
	route := controller.AlertRoute{Channel: "path", Match: controller.AlertMatch{Events: []string{"open", "resolved"}}}
	routing := controller.AlertRouting{Activation: "path-evaluation", Destinations: []controller.AlertDestination{channel.Destination()}, Routes: []controller.AlertRoute{route, route}}
	list := func() []controller.AlertDelivery {
		t.Helper()
		v, e := s.ListAlertDeliveries(ctx, controller.AlertBrowseQuery{Channel: "path", Limit: 20})
		must(e)
		return v.Items
	}
	tick := func(first, second int, expected int) {
		t.Helper()
		collect(first, second)
		stop, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.RunProbeHealthPoliciesWithAlertsUntil(ctx, stop, policies, 10*time.Millisecond, 2*time.Second, &routing)
		}()
		defer func() { cancel(); <-done }()
		deadline := time.Now().Add(3 * time.Second)
		for {
			time.Sleep(25 * time.Millisecond)
			domains, e := s.ListIncidentDomains(ctx, controller.IncidentBrowseQuery{Node: a.id, Limit: 10})
			must(e)
			count := 0
			for _, d := range domains.Items {
				if d.PolicyID == "receiver-0" || d.PolicyID == "receiver-1" {
					p := d.Checkpoint.Probe
					index := 0
					if d.PolicyID == "receiver-1" {
						index = 1
					}
					if p.Last != nil && p.Last.Order.Sequence > baseline[index].Evaluation.Checkpoint.Probe.Last.Order.Sequence {
						count++
					}
				}
			}
			if count == 2 && len(list()) == expected {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("expected queue", expected, len(list()))
			}
		}
		cancel()
		<-done
		if len(list()) != expected {
			t.Fatal("duplicate or premature alert")
		}
		baseline = s.EvaluateProbeHealthPolicies(ctx, policies)
		for _, r := range baseline {
			must(r.Err)
			if r.Evaluation.Advanced {
				t.Fatal("repeated evaluation advanced")
			}
		}
	}
	send := func(event string, both bool) {
		t.Helper()
		v, e := s.RunAlertDeliveryOnce(ctx, routing, channel, controller.AlertBackoff{Initial: time.Millisecond, Maximum: time.Second}, time.Second)
		must(e)
		if v.State != controller.DeliveryDelivered {
			t.Fatal(v.State, v.Reason)
		}
		msg := <-texts
		if !strings.Contains(msg, event) || !strings.Contains(msg, "receiver-0 @1") || !strings.Contains(msg, a.id) || strings.Contains(msg, "receiver-1 @1") != both || strings.Contains(msg, "private-receiver") || strings.Contains(msg, "127.0.0.1") {
			t.Fatal("path alert", msg)
		}
	}
	// Fixture rows stand in for already completed public checks. No provider
	// request is made. Read the same connection detail used by operators.
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	must(err)
	defer db.Close(ctx)
	public := func(request, iran, reason string) {
		t.Helper()
		result := evidence.ExternalMeasurement{State: "complete", Observations: []evidence.ExternalObservation{
			{ID: "ir1", Location: evidence.ProbeLocation{Country: "ir", ASN: 64512}, Outcome: iran, Reason: reason},
			{ID: "at1", Location: evidence.ProbeLocation{Country: "at", ASN: 64513}, Outcome: "observed", Reason: "tcp_connected"},
		}}
		_, e := db.Exec(ctx, `INSERT INTO external_checks
 (writer_generation,request_id,kind,connection_id,revision,actor,change_sha256,provider,method,address,port,started_at,completed_at,measurement)
 VALUES ($1,$2,'group',$3,1,'fixture',$4,'check_host','tcp','192.0.2.1',443,now(),now(),$5)`, s.WriterGeneration(), request, groups[0].ID, protocol.Digest([]byte(request)), result)
		must(e)
	}
	detail := func(i int) controller.ConnectionDetail {
		t.Helper()
		d, e := s.ReadConnectionDetail(ctx, controller.ConnectionSelection{Kind: "group", ID: groups[i].ID})
		must(e)
		return d
	}
	checkLayers := func(application, signal, iran string) {
		t.Helper()
		d := detail(0)
		if d.Health == nil || d.Health.Application != application || d.Health.Public != signal || d.External == nil || d.External.Iran != iran || d.External.Other != "observed" {
			t.Fatalf("first path: health=%+v public=%+v", d.Health, d.External)
		}
		other := detail(1)
		if other.Health == nil || other.Health.Application != "observed" || other.Health.Public != "unmeasured" || other.External != nil {
			t.Fatalf("sibling path: health=%+v public=%+v", other.Health, other.External)
		}
	}
	public("path-observed", "observed", "tcp_connected")
	tick(503, 200, 0)
	tick(503, 200, 1)
	tick(503, 200, 1)
	checkLayers("issue", "observed", "observed")
	send("open", false)
	tick(200, 200, 1)
	tick(200, 200, 2)
	send("resolved", false)
	if list()[0].Message.Incident != list()[1].Message.Incident {
		t.Fatal("lost incident correlation")
	}
	// Conflicting regional observations alone cannot reopen either path.
	public("path-regional", "unconfirmed", "tcp_timeout")
	tick(200, 200, 2)
	tick(200, 200, 2)
	checkLayers("observed", "mixed", "unconfirmed")
	d := detail(0)
	if len(d.Checks) != 1 || d.Checks[0].LastFailureAt == nil || d.Checks[0].RecoveredAt == nil || !d.Checks[0].RecoveredAt.After(*d.Checks[0].LastFailureAt) {
		t.Fatal("missing private failure and recovery", d.Checks)
	}
	tick(503, 503, 2)
	tick(503, 503, 4)
	limited.Store(true)
	rejected, e := s.RunAlertDeliveryOnce(ctx, routing, channel, controller.AlertBackoff{Initial: time.Millisecond, Maximum: time.Second}, time.Second)
	must(e)
	if rejected.State != controller.AlertRetryWait {
		t.Fatal("missing rate gate", rejected.State)
	}
	for _, d := range list() {
		if d.Message.Event == "open" && d.Message.Incident != baseline[0].Evaluation.Checkpoint.ActiveID && d.Message.Incident != baseline[1].Evaluation.Checkpoint.ActiveID {
			continue
		}
		if d.Message.Event == "open" && d.State != controller.AlertRetryWait {
			t.Fatal("lost group retry")
		}
	}
	tick(503, 503, 4)
	time.Sleep(time.Until(rejected.NextAt) + 10*time.Millisecond)
	send("open", true)
	tick(200, 200, 4)
	tick(200, 200, 6)
	send("resolved", true)
	for _, d := range list() {
		want := int64(1)
		if d.Message.Event == "open" && (d.Message.Policy == "receiver-1" || d.Message.Sequence == 3) {
			want = 2
		}
		if d.State != controller.DeliveryDelivered || d.Attempts != want {
			t.Fatal("unaccounted delivery", d.State)
		}
	}
	for i, p := range policies {
		history, e := s.ReadIncidentTimeline(ctx, controller.IncidentTimelineQuery{PolicyID: p.ID, Revision: p.Revision, DomainKey: baseline[i].Evaluation.DomainKey, Limit: 10})
		must(e)
		if len(history.Events) != 4-i*2 || history.Events[0].Event.Path.HTTPStatus != 503 || history.Events[1].Event.Path.HTTPStatus != 200 {
			t.Fatal("path history mismatch")
		}
	}
	routing.Silences = []controller.AlertSilence{{Channel: "path", Match: controller.AlertMatch{Policy: "receiver-1"}, Mode: "suppress", From: time.Now().Add(-time.Minute), Until: time.Now().Add(time.Minute)}}
	tick(503, 503, 6)
	tick(503, 503, 8)
	send("open", false)
	muted := false
	for _, d := range list() {
		if d.Message.Policy == "receiver-1" && d.Message.Sequence == 3 {
			muted = d.State == controller.AlertSuppressed && d.Attempts == 0
		}
	}
	if !muted {
		t.Fatal("silenced path escaped")
	}
	groups[0].ExpectedRevision = 1
	groups[0].Name = "edited"
	_, err = s.SaveConnection(ctx, groups[0], "local-uid:0")
	must(err)
	if d := detail(0); d.Revision != 2 || d.External != nil || len(d.Checks) != 0 {
		t.Fatal("edited path inherited evidence", d.Revision, d.External, d.Checks)
	}
	results := s.EvaluateProbeHealthPolicies(ctx, policies)
	for _, r := range results {
		must(r.Err)
	}
	if results[0].Evaluation.Member.State != "unknown" || results[0].Evaluation.Checkpoint.ActiveState != "unresolved" || results[1].Evaluation.Member.State != "response_issue_observed" {
		t.Fatal("revised path misattributed")
	}
	t.Log("separate and shared receiver failures, recovery, duplicate routes, 429 retry, silence, timeline, queue receipts and path revision qualification passed")
}
