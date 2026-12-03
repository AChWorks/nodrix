package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// Actual authenticated transport, PostgreSQL and SQLite with the existing
// process-local mTLS fixture. A is revoked; B remains enrolled. The node
// observation uses real Linux reads; the managed engine effects remain
// synthetic, not a claim of installed systemd or inter-VM qualification.
func testTypedTelemetryHistory(t *testing.T, ctx context.Context, s *controller.Store, a, b *fixtureNode) {
	t.Helper()
	if err := b.sync.scheduledCycle(ctx); err != nil {
		t.Fatal(err)
	}
	advertised := b.sync.telemetryCapabilities.Load()
	if advertised == nil || !slices.Equal(advertised.kinds, protocol.TelemetryKinds()) || !slices.Equal(advertised.features, protocol.TelemetryFeatures()) {
		t.Fatal("actual poll capability missing", advertised)
	}
	j, linkSpec, bh, _ := typedTelemetryJournal(t, b.id)
	// The independent synthetic managed fixture represents the same
	// authenticated node. Capture the actual poll anchor before all reads.
	anchor := b.j.sourceAnchor.Load()
	if anchor == nil || *anchor == "" {
		t.Fatal("missing poll anchor")
	}
	node, err := j.ObserveNodeResources(ctx, []string{t.TempDir()})
	if err != nil || node.CPU.Value == nil || node.Memory.Value == nil || node.Network.Value == nil ||
		len(node.Filesystems) != 1 || node.Filesystems[0].Reading.Value == nil {
		t.Fatal("native source unavailable", err)
	}
	runtime, err := j.observeManagedBackhaulKey(ctx, bh.Key())
	if err != nil || runtime.Reading == nil {
		t.Fatal("managed fixture unavailable", err)
	}
	legacy, err := j.ObserveManagedLink(ctx, linkSpec.Key())
	if err != nil || legacy.Reading == nil || legacy.CounterWindow == nil || legacy.BootID == "" || legacy.NetworkNamespace == "" {
		t.Fatal("legacy managed fixture unavailable", err)
	}
	node.SourceAnchor, runtime.SourceAnchor, legacy.SourceAnchor = *anchor, *anchor, *anchor
	// Synthetic positive local-state fixture; never a peer/service proof.
	up := true
	legacy.Reading.AdminUp, legacy.Reading.OperState = &up, "UP"
	samples := []evidence.TelemetrySample{node, runtime, legacy}
	path := filepath.Join(t.TempDir(), "spool")
	open := func() *TelemetrySpool {
		t.Helper()
		sp, err := OpenTelemetrySpool(ctx, path, b.id, "epoch-a", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return sp
	}
	sp := open()
	defer func() { sp.Close() }()
	for _, sample := range samples {
		if _, lost, err := sp.Append(ctx, sample); err != nil || lost {
			t.Fatal("typed FIFO append", err, lost)
		}
	}
	db, err := pgx.Connect(ctx, os.Getenv("NODRIX_TEST_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	var prev protocol.TelemetryPosition
	pubs := make([]protocol.TelemetryPublication, 0, len(samples))
	// Read the same owner-local history handler with a real database; the
	// existing separate socket fixture exercises its actual Unix peer gate.
	history := func(stream, resource string, limit int, cursor string) controller.TelemetryHistoryPage {
		t.Helper()
		q := url.Values{"stream": {stream}}
		if resource != "" {
			q.Set("resource", resource)
		}
		if limit == 1 {
			q.Set("limit", "1")
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		w := httptest.NewRecorder()
		s.Local(3*time.Second).ServeHTTP(w, httptest.NewRequestWithContext(ctx, "GET", "/v1/nodes/"+b.id+"/telemetry/history?"+q.Encode(), nil))
		var page controller.TelemetryHistoryPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatalf("history status=%d", w.Code)
		}
		return page
	}
	stored := func(p protocol.TelemetryPublication) controller.TelemetryHistoryRow {
		t.Helper()
		var id evidence.TelemetryIdentity
		if json.Unmarshal(p.Observation, &id) != nil {
			t.Fatal("invalid fixture identity")
		}
		page := history(p.Stream, id.Resource, 0, "")
		if len(page.Observations) != 1 {
			t.Fatal("typed history scope", id.Resource, len(page.Observations))
		}
		row := page.Observations[0]
		if row.Resource != id.Resource || row.Stream != p.Stream || row.Sequence != p.Sequence || row.PayloadSHA256 != p.PayloadSHA256 ||
			string(row.Payload) != string(p.Observation) || !row.StartedAt.Equal(id.StartedAt.Truncate(time.Microsecond)) ||
			!row.ObservedAt.Equal(id.ObservedAt.Truncate(time.Microsecond)) || row.ReceivedAt.IsZero() {
			t.Fatal("typed raw history/digest/timestamps changed", id.Resource)
		}
		return row
	}
	for i, sample := range samples {
		p, err := sp.publication(ctx)
		raw, _ := json.Marshal(sample)
		if err != nil || p.Sequence != int64(i+1) || p.LastSequence != int64(len(samples)) || string(p.Observation) != string(raw) {
			t.Fatal("unexpected typed FIFO identity", p.Sequence, err)
		}
		pubs = append(pubs, p)
		var first time.Time
		if i == 0 {
			b.fault.loseTelemetry = true
			if _, err = b.sync.publishTelemetry(ctx, sp, prev); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatal("lost node ACK not reproduced", err)
			}
			first = stored(p).ReceivedAt
			sp.Close()
			sp = open()
			retry, err := sp.publication(ctx)
			if err != nil || !reflect.DeepEqual(retry, p) {
				t.Fatal("typed lost ACK restart altered publication", err)
			}
		}
		ack, err := b.sync.publishTelemetry(ctx, sp, prev)
		if err != nil || ack != p.TelemetryPosition {
			t.Fatal("typed exact ACK", err, ack.Sequence)
		}
		prev = ack
		row := stored(p)
		if i == 0 && !row.ReceivedAt.Equal(first) {
			t.Fatal("node retry replaced first receipt time")
		}
	}
	if _, ok, err := sp.Peek(ctx); err != nil || ok {
		t.Fatal("mixed FIFO did not drain", err)
	}
	// Typed history pages retain one stream and exact resource identities
	// across types. The old counter consumer remains scoped to STL only.
	page := history(prev.Stream, "", 1, "")
	seen := []controller.TelemetryHistoryRow{}
	for {
		seen = append(seen, page.Observations...)
		if page.NextCursor == "" {
			break
		}
		if len(seen) >= len(pubs) {
			t.Fatal("mixed history cursor did not terminate")
		}
		page = history(prev.Stream, "", 1, page.NextCursor)
	}
	if len(seen) != len(pubs) {
		t.Fatal("mixed history lost rows", len(seen))
	}
	for i, row := range seen {
		if row.Sequence != pubs[i].Sequence || string(row.Payload) != string(pubs[i].Observation) {
			t.Fatal("mixed history reordered/rewrote raw evidence")
		}
	}
	q := controller.CounterHistoryQuery{Node: b.id, Resource: linkSpec.Key(), Range: evidence.CounterRange{BootID: legacy.BootID, NetworkNamespace: legacy.NetworkNamespace, FromNS: 0, UntilNS: legacy.CounterWindow.EndNS + 1}}
	counter, err := s.ReadCounterHistory(ctx, q)
	counterView := counter.View()
	if err != nil || len(counterView.Observations) != 1 || counterView.Observations[0].Resource != legacy.Resource ||
		counterView.References[0].PayloadSHA256 != pubs[2].PayloadSHA256 {
		t.Fatal("typed history contaminated native analytics", err)
	}
	if runtime.Fence == nil {
		t.Fatal("Backhaul managed intent missing")
	}
	expect := evidence.RuntimeExpectation{Node: b.id, Epoch: "epoch-a", Resource: bh.Key(), Fence: *runtime.Fence, SpecSHA256: runtime.SpecSHA256, BackhaulRole: bh.Backhaul.Role, RequireUDP: bh.Backhaul.UDP}
	health, err := s.ReadRuntimeHealthHistory(ctx, expect, time.Minute)
	if err != nil || len(health.Observations) != 1 {
		t.Fatal("retained Backhaul health", health, err)
	}
	row := health.Observations[0]
	// Fixture has no verified main PID. Do not certify its listeners
	// or treat a recent receipt as proof of source freshness.
	if row.Reference.PayloadSHA256 != pubs[1].PayloadSHA256 || row.Local.State != "unknown" ||
		row.Local.PeerState != "unmeasured" || row.Local.ServiceState != "unmeasured" || row.Receipt.State != "recent" {
		t.Fatal("Backhaul runtime scope/provenance", row)
	}
	linkExact := controller.SourceObservationQuery{Node: b.id, Epoch: "epoch-a", Resource: linkSpec.Key(), Stream: pubs[2].Stream, Sequence: pubs[2].Sequence, PayloadSHA256: pubs[2].PayloadSHA256}
	linkExpect := evidence.RuntimeExpectation{Node: b.id, Epoch: "epoch-a", Resource: linkSpec.Key(), Fence: *legacy.Fence, SpecSHA256: legacy.SpecSHA256}
	linkFresh, err := s.ReadRuntimeObservationHealth(ctx, linkExpect, linkExact, time.Hour, time.Hour)
	if err != nil || linkFresh.RecentLocalState != "local_ready" || linkFresh.Local.PeerState != "unmeasured" || linkFresh.Local.ServiceState != "unmeasured" {
		t.Fatal("recent exact local state", linkFresh, err)
	}
	linkStale, err := s.ReadRuntimeObservationHealth(ctx, linkExpect, linkExact, time.Nanosecond, time.Hour)
	if err != nil || linkStale.Source.State != "stale" || linkStale.RecentLocalState != "unknown" || linkStale.Local.State != "local_ready" {
		t.Fatal("historical local state promoted despite stale source", linkStale, err)
	}
	exact := controller.SourceObservationQuery{Node: b.id, Epoch: "epoch-a", Resource: bh.Key(), Stream: pubs[1].Stream, Sequence: pubs[1].Sequence, PayloadSHA256: pubs[1].PayloadSHA256}
	recent, err := s.ReadRuntimeObservationHealth(ctx, expect, exact, time.Hour, time.Hour)
	if err != nil || recent.Source.State != "recent" || recent.RecentLocalState != "unknown" ||
		recent.Local.PeerState != "unmeasured" || recent.Local.ServiceState != "unmeasured" {
		t.Fatal("recent partial local evidence was promoted", recent, err)
	}
	expect.Fence++
	recent, err = s.ReadRuntimeObservationHealth(ctx, expect, exact, time.Hour, time.Hour)
	if err != nil || recent.RecentLocalState != "unknown" || recent.RecentLocalReason != "managed_intent_mismatch_or_unavailable" {
		t.Fatal("recent but foreign revision qualified", recent, err)
	}
	health, err = s.ReadRuntimeHealthHistory(ctx, expect, time.Minute)
	if err != nil || len(health.Observations) != 1 || health.Observations[0].Local.Reason != "managed_intent_mismatch_or_unavailable" {
		t.Fatal("stale runtime intent qualified", health, err)
	}
	q.Resource = node.Resource
	if _, err = s.ReadCounterHistory(ctx, q); err == nil {
		t.Fatal("node evidence admitted as managed STL rate history")
	}
	// Valid typed raw samples cannot be attributed to another node. Wrong
	// type shapes and invalid local scope must not change frontiers.
	request := func(p protocol.TelemetryPublication, want httpStatus) {
		t.Helper()
		var ack protocol.TelemetryPosition
		err := b.sync.request(ctx, "POST", "/v1/telemetry", p, &ack)
		if want == 200 {
			if err != nil || ack != p.TelemetryPosition {
				t.Fatal("exact retained retry", err)
			}
		} else if !errors.Is(err, want) {
			t.Fatalf("typed intake got %v want HTTP %d", err, want)
		}
	}
	withRaw := func(p protocol.TelemetryPublication, v any) protocol.TelemetryPublication {
		t.Helper()
		var err error
		p.Observation, err = json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p.PayloadSHA256 = protocol.Digest(p.Observation)
		return p
	}
	request(pubs[0], 200)
	wrong := node
	wrong.Node = a.id
	future := pubs[0]
	future.Sequence, future.LastSequence = 4, 4
	request(withRaw(future, wrong), 403)
	wrongType := legacy
	wrongType.Resource = node.Resource
	request(withRaw(future, wrongType), 422)
	badRuntime := runtime
	badRuntime.PeerState = "healthy"
	request(withRaw(future, badRuntime), 422)
	altered := node
	altered.CPU.Reason = "different evidence"
	request(withRaw(pubs[0], altered), 409)
	var accepted, allocated, count int64
	if err = db.QueryRow(ctx, `SELECT accepted_sequence,last_sequence,
 (SELECT count(*) FROM telemetry_observations WHERE node=$1 AND epoch=$2 AND stream=$3)
 FROM telemetry_streams WHERE node=$1 AND epoch=$2 AND stream=$3`, b.id, "epoch-a", prev.Stream).Scan(&accepted, &allocated, &count); err != nil ||
		accepted != 3 || allocated != 3 || count != 3 {
		t.Fatal("rejected typed input changed progress", accepted, allocated, count, err)
	}
	// Reopening the Controller's actual existing schema must preserve
	// mixed history. No new PostgreSQL column/schema version is required.
	reopened, err := controller.Open(ctx, os.Getenv("NODRIX_TEST_PG_DSN"), "epoch-a")
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	for _, p := range pubs {
		stored(p)
	}
	// Isolate only this fixture stream's retention by a cutoff older than
	// every other retained fixture. Preserve the accepted frontier.
	cutoff := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	if err = db.QueryRow(ctx, "SELECT count(*) FROM telemetry_observations WHERE received_at<$1", cutoff).Scan(&count); err != nil || count != 0 {
		t.Fatal("retention fixture overlaps unrelated history", count, err)
	}
	if _, err = db.Exec(ctx, "UPDATE telemetry_observations SET received_at=$1 WHERE node=$2 AND epoch=$3 AND stream=$4", cutoff.Add(-time.Hour), b.id, "epoch-a", prev.Stream); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneTelemetryBatch(ctx, cutoff, 10); err != nil || n != 3 {
		t.Fatal("mixed retention", n, err)
	}
	if len(history(prev.Stream, "", 0, "").Observations) != 0 {
		t.Fatal("mixed rows survived expiry")
	}
	request(pubs[0], 409)
	health, err = s.ReadRuntimeHealthHistory(ctx, expect, time.Minute)
	if err != nil || len(health.Observations) != 0 {
		t.Fatal("retained runtime history survived pruning", health, err)
	}
	var pruned int64
	if err = db.QueryRow(ctx, "SELECT accepted_sequence,pruned_count FROM telemetry_streams WHERE node=$1 AND epoch=$2 AND stream=$3", b.id, "epoch-a", prev.Stream).Scan(&accepted, &pruned); err != nil ||
		accepted != 3 || pruned != 3 {
		t.Fatal("mixed frontier lost", accepted, pruned, err)
	}
	if err = b.sync.cycle(ctx); err != nil {
		t.Fatal("typed delivery/retention blocked management", err)
	}
	t.Run("runtime_selection", func(t *testing.T) { testRuntimeSelection(t, ctx, s, b, legacy, runtime) })

	t.Run("capability_discovery", func(t *testing.T) {
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		capSp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "cap-spool"), b.id, "epoch-a", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer capSp.Close()
		no := false
		collector, err := NewTelemetryCollector(b.j, capSp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, EngineCapabilities: &EngineCapabilitySelection{Interval: "1h"}})
		if err != nil {
			t.Fatal(err)
		}
		pos, _, _, err := collector.step(ctx, "")
		if err != nil || pos != protocol.TelemetryCapabilityResource {
			t.Fatal(pos, err)
		}
		for collector.capabilityPending != nil {
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(time.Millisecond)
			_, _, _, err = collector.step(ctx, pos)
			if err != nil {
				t.Fatal(err)
			}
		}
		pub, err := capSp.publication(ctx)
		if err != nil || pub.Sequence != 1 {
			t.Fatal("no discovery publication", err)
		}
		b.fault.loseTelemetry = true
		var prev protocol.TelemetryPosition
		if _, err = b.sync.publishTelemetry(ctx, capSp, prev); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("expected lost discovery ACK", err)
		}
		row := stored(pub)
		got, err := s.ReadNodeDiscovery(ctx, b.id, controller.DefaultDiscoveryPolicy())
		if err != nil || got.Report == nil || got.Selection.State != "unique_retained" || got.Source.State != "recent" || got.Receipt.State != "recent" || got.Reference.PayloadSHA256 != pub.PayloadSHA256 {
			t.Fatalf("discovery %+v %v", got, err)
		}
		ack, err := b.sync.publishTelemetry(ctx, capSp, prev)
		if err != nil || ack != pub.TelemetryPosition || !stored(pub).ReceivedAt.Equal(row.ReceivedAt) {
			t.Fatal("retry changed committed observation", err)
		}
		// A new observation in the same serial lineage is selectable
		// even if its wall timestamp regresses. An incomparable series
		// without proof cannot be elevated to current by arrival order.
		second := *got.Report
		second.RuntimeOrder.Sequence++
		second.ObservedAt = second.ObservedAt.Add(-time.Hour)
		if _, _, err = capSp.Append(ctx, second); err != nil {
			t.Fatal(err)
		}
		ack, err = b.sync.publishTelemetry(ctx, capSp, ack)
		if err != nil {
			t.Fatal(err)
		}
		got, err = s.ReadNodeDiscovery(ctx, b.id, controller.DefaultDiscoveryPolicy())
		if err != nil || got.Report == nil || got.Report.RuntimeOrder.Sequence != second.RuntimeOrder.Sequence || got.Selection.State != "unique_retained" {
			t.Fatal("serial selection", got, err)
		}
		third := second
		third.RuntimeOrder = protocol.RuntimeOrder{Series: "incomparable", Sequence: 1}
		third.SourceAnchor = ""
		if _, _, err = capSp.Append(ctx, third); err != nil {
			t.Fatal(err)
		}
		if _, err = b.sync.publishTelemetry(ctx, capSp, ack); err != nil {
			t.Fatal(err)
		}
		got, err = s.ReadNodeDiscovery(ctx, b.id, controller.DefaultDiscoveryPolicy())
		if err != nil || got.Report != nil || got.Selection.State != "ambiguous_retained" {
			t.Fatal("incomparable report promoted", got, err)
		}
		t.Log("CAPABILITY_MTLS_PASS shared collector/spool, authenticated publication, lost ACK exact retry, serial and incomparable retained selection")
	})
	t.Run("directional_probes", func(t *testing.T) {
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		spec := probeSpec("tcp", listener.Addr())
		spec.ID = "fixture-direction"
		spec.BindAddress = "127.0.0.1"
		spec.SourceLocation = evidence.ProbeLocation{Group: "fixture-a", Network: "fixture-isp-a", ASN: 64512}
		spec.TargetLocation = evidence.ProbeLocation{Group: "fixture-b"}
		dep := evidence.DependencyFor(linkExpect)
		spec.Dependency = &dep
		probeSp, err := OpenTelemetrySpool(ctx, filepath.Join(t.TempDir(), "probe-spool"), b.id, "epoch-a", 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer probeSp.Close()
		no := false
		c, err := NewTelemetryCollector(b.j, probeSp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no, Reachability: &ReachabilitySelection{Probes: []ProbeSchedule{{Spec: spec, Interval: "1h"}}}})
		if err != nil {
			t.Fatal(err)
		}
		pos, _, _, err := c.step(ctx, "")
		if err != nil || pos != spec.Resource() {
			t.Fatal(pos, err)
		}
		for len(c.probes.active) > 0 {
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			time.Sleep(time.Millisecond)
			_, _, _, err = c.step(ctx, pos)
			if err != nil {
				t.Fatal(err)
			}
		}
		pub, err := probeSp.publication(ctx)
		if err != nil || pub.Sequence != 1 {
			t.Fatal(pub.Sequence, err)
		}
		b.fault.loseTelemetry = true
		var prev protocol.TelemetryPosition
		if _, err = b.sync.publishTelemetry(ctx, probeSp, prev); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("lost probe ACK", err)
		}
		first := stored(pub)
		ack, err := b.sync.publishTelemetry(ctx, probeSp, prev)
		if err != nil || ack != pub.TelemetryPosition || !stored(pub).ReceivedAt.Equal(first.ReceivedAt) {
			t.Fatal("exact probe retry", err)
		}
		policy := controller.DefaultDiscoveryPolicy()
		got, err := s.ReadProbe(ctx, b.id, spec.ID, policy)
		if err != nil || !got.Qualified || got.Observation == nil || got.Observation.Outcome != "success" || got.Reference.PayloadSHA256 != pub.PayloadSHA256 {
			t.Fatal("native selected probe", got, err)
		}
		// A matching authenticated producer and digest do not make
		// contradictory source evidence admissible. Check both the
		// native SQLite boundary and actual mTLS intake independently.
		for _, endpoint := range []string{"127.0.0.2:4567", "[::1]:4567"} {
			bad := *got.Observation
			bad.LocalEndpoint = endpoint
			before, e := probeSp.Stats(ctx)
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = probeSp.Append(ctx, bad); e == nil {
				t.Fatal("contradictory source queued")
			}
			after, e := probeSp.Stats(ctx)
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("invalid sample changed spool", e)
			}
			rejected := pub
			rejected.Sequence, rejected.LastSequence = 2, 2
			rejected.Observation, e = json.Marshal(bad)
			if e != nil {
				t.Fatal(e)
			}
			rejected.PayloadSHA256 = protocol.Digest(rejected.Observation)
			var ignored protocol.TelemetryPosition
			if e = b.sync.request(ctx, "POST", "/v1/telemetry", rejected, &ignored); !errors.Is(e, httpStatus(422)) {
				t.Fatal("contradictory source admitted", e)
			}
			still, e := s.ReadProbe(ctx, b.id, spec.ID, policy)
			if e != nil || !still.Qualified || still.Reference.PayloadSHA256 != pub.PayloadSHA256 || still.Selection.RetainedCount != 1 {
				t.Fatal("invalid report altered selected evidence", still, e)
			}
		}
		q := controller.ProbeQuery{Node: b.id, Filters: evidence.ProbeFilters{SourceGroup: "fixture-a", SourceNetwork: "fixture-isp-a", Kind: "tcp"}, Policy: policy}
		page, err := s.ListProbes(ctx, q)
		if err != nil || len(page.Items) != 1 || page.Items[0].FilterMatch != "selected_match" {
			t.Fatal("probe filter", page, err)
		}
		second := *got.Observation
		second.Spec = second.Spec.Clone()
		second.Spec.SourceLocation.Group = "fixture-new"
		second.Spec.Dependency.Fence++
		second.SpecSHA256 = second.Spec.Revision()
		second.RuntimeOrder.Sequence++
		if _, _, err = probeSp.Append(ctx, second); err != nil {
			t.Fatal(err)
		}
		ack, err = b.sync.publishTelemetry(ctx, probeSp, ack)
		if err != nil {
			t.Fatal(err)
		}
		page, err = s.ListProbes(ctx, q)
		if err != nil || len(page.Items) != 1 || page.Items[0].FilterMatch != "historical_only" || page.Items[0].Observation.SpecSHA256 != second.SpecSHA256 {
			t.Fatal("historical label promoted", page, err)
		}
		policy.ReceiptMaxAge = time.Nanosecond
		got, err = s.ReadProbe(ctx, b.id, spec.ID, policy)
		if err != nil || got.Qualified || got.Observation == nil || got.Observation.Outcome != "success" {
			t.Fatal("stale probe promoted", got, err)
		}
		third := second
		third.RuntimeOrder = protocol.RuntimeOrder{Series: "incomparable", Sequence: 1}
		third.SourceAnchor = ""
		if _, _, err = probeSp.Append(ctx, third); err != nil {
			t.Fatal(err)
		}
		if _, err = b.sync.publishTelemetry(ctx, probeSp, ack); err != nil {
			t.Fatal(err)
		}
		got, err = s.ReadProbe(ctx, b.id, spec.ID, controller.DefaultDiscoveryPolicy())
		if err != nil || got.Qualified || got.Observation != nil || got.Selection.State != "ambiguous_retained" {
			t.Fatal("incomparable probe promoted", got, err)
		}
		t.Log("DIRECTIONAL_PROBE_MTLS_PASS native TCP, spool, authenticated publication, exact ACK retry, historical projection, freshness and incomparable ordering")
	})
	t.Run("managed_probe_configuration", func(t *testing.T) {
		testManagedProbeConfigurationMTLS(t, ctx, s, b)
	})
	t.Run("explicit_probe_measurement", func(t *testing.T) {
		testExplicitMeasurementMTLS(t, ctx, s, b)
	})
	t.Run("probe_definition_catalog", func(t *testing.T) { testProbeCatalogMTLS(t, ctx, s, b) })
	t.Log("mixed STL/Backhaul/native node telemetry: actual mTLS capability, exact FIFO ACK/restart, raw history filters/paging, scope and conflict rejection, unchanged native counter analytics, populated schema reopen, retention/frontier and management PASS")
}
