package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/AChWorks/nodrix/internal/controller"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func testProbeCatalogMTLS(t *testing.T, ctx context.Context, s *controller.Store, b *fixtureNode) {
	t.Helper()
	defer b.reopen(t, ctx)
	b.sync.catalogProof.Store(nil)
	def := probeResource("catalog-local-only", 443).Probe.Clone()
	def.Paused = true
	b.j.ConfigureProbeControl(&ReachabilitySelection{Probes: []ProbeSchedule{def}, DeclaredIDs: []string{"catalog-local-only", "catalog-invalid"}}, true, false)
	cycle := func() probeCatalogTicket {
		t.Helper()
		if err := b.sync.scheduledCycle(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case v := <-b.sync.catalogReady:
			return v
		default:
			t.Fatal("missing optional catalog opportunity")
		}
		return probeCatalogTicket{}
	}
	first := cycle()
	if first.sequence <= 0 {
		t.Fatal("missing catalog sequence")
	}
	if err := b.sync.publishProbeCatalog(ctx, first); err != nil {
		t.Fatal(err)
	}
	row, err := s.ReadProbeDefinition(ctx, b.id, def.Spec.ID)
	if err != nil || row.Actual == nil || row.Actual.State != "local" || row.Actual.ScheduledCollection || row.Desired != nil || row.SelectedRevision() != def.Digest() || row.ReportAt == nil {
		t.Fatal("local-only catalog", row, err)
	}
	invalid, err := s.ReadProbeDefinition(ctx, b.id, "catalog-invalid")
	if err != nil || invalid.Actual == nil || invalid.Actual.State != "conflict" || invalid.Actual.Effective != nil {
		t.Fatal("invalid declaration disappeared", invalid, err)
	}
	q := controller.BrowseQuery{Node: b.id, Search: "catalog-", Limit: 1}
	page, err := s.ListProbeDefinitions(ctx, q)
	if err != nil || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatal("catalog page", page, err)
	}
	q.Cursor = page.NextCursor
	page, err = s.ListProbeDefinitions(ctx, q)
	if err != nil || len(page.Items) != 1 || page.NextCursor != "" {
		t.Fatal("catalog next page", page, err)
	}
	defs, err := b.j.listProbeConfigurations(ctx, b.j.probeControl.Load())
	if err != nil {
		t.Fatal(err)
	}
	old := protocol.ProbeCatalog{Version: protocol.Version, Node: b.id, Epoch: b.j.epoch, WriterGeneration: b.j.writerGeneration, Known: true, Definitions: defs}
	// A newer unchanged-digest confirmation is itself an accepted
	// snapshot. An in-flight, unconfirmed older ticket must not overwrite it.
	pending, err := s.Poll(ctx, b.id, protocol.PollRequest{Version: protocol.Version, Node: b.id, Epoch: b.j.epoch, WriterGeneration: b.j.writerGeneration, ConfiguredAdapters: []string{}, ProbeCatalog: true})
	if err != nil || pending.ProbeCatalogDigest != "" {
		t.Fatal("unconfirmed ticket", pending, err)
	}
	same := cycle()
	if same.digest != old.Digest() {
		t.Fatal("digest not confirmed", same)
	}
	if err = b.sync.publishProbeCatalog(ctx, same); err != nil {
		t.Fatal(err)
	}
	var lateAck any
	late := old
	late.Definitions = []protocol.ProbeConfiguration{}
	if err = b.sync.request(ctx, "POST", "/v1/probe-catalog", protocol.ProbeCatalogPublication{PollSequence: pending.ProbeCatalogSequence, Catalog: late}, &lateAck); !errors.Is(err, httpStatus(409)) {
		t.Fatal("older changed snapshot overwrote newer confirmation", err)
	}
	row, err = s.ReadProbeDefinition(ctx, b.id, def.Spec.ID)
	if err != nil || row.ReportAt == nil {
		t.Fatal("unchanged catalog confirmation", row, err)
	}
	// Reconfigure locally; previous report must not override this snapshot.
	b.j.ConfigureProbeControl(nil, true, false)
	changed := cycle()
	if err = b.sync.publishProbeCatalog(ctx, changed); err != nil {
		t.Fatal(err)
	}
	row, err = s.ReadProbeDefinition(ctx, b.id, def.Spec.ID)
	if err != nil || row.Actual != nil || row.ReportState() != "not_reported" || row.SelectedDefinition() != nil {
		t.Fatal("removed local-only declaration remained effective", row, err)
	}
	var ack any
	if err = b.sync.request(ctx, "POST", "/v1/probe-catalog", protocol.ProbeCatalogPublication{PollSequence: first.sequence, Catalog: old}, &ack); !errors.Is(err, httpStatus(409)) {
		t.Fatal("delayed snapshot replaced newer report", err)
	}
	old.Node = "another-node"
	if err = b.sync.request(ctx, "POST", "/v1/probe-catalog", protocol.ProbeCatalogPublication{PollSequence: changed.sequence, Catalog: old}, &ack); !errors.Is(err, httpStatus(403)) {
		t.Fatal("cross-node catalog admitted", err)
	}
	b.j.ConfigureProbeControl(nil, false, false)
	if err = b.sync.publishProbeCatalog(ctx, cycle()); err != nil {
		t.Fatal(err)
	}
	row, err = s.ReadProbeDefinition(ctx, b.id, def.Spec.ID)
	if err != nil || row.ReportState() != "unavailable" {
		t.Fatal("unreadable configuration promoted to absence", row, err)
	}
	t.Log("PROBE_CATALOG_MTLS_PASS actual authenticated optional publication, local-only/invalid/removed/unknown definitions, keyset paging, unchanged digest confirmation, late and cross-node rejection")
}
