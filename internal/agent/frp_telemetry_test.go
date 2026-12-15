package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPOnlyCollectorUsesExistingSpool(t *testing.T) {
	ctx := context.Background()
	a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal"), "node-a", "epoch-a", engine.Registry{"frp": a})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	first := frpServerResource("one", "127.0.0.1:7000", "127.0.0.1")
	second := frpServerResource("two", "127.0.0.1:7001", "127.0.0.1")
	for _, v := range []protocol.Resource{first, second} {
		execute(t, j, cmd("ensure-"+v.Instance, "ensure", v, 0), "remote", "verified")
	}
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	off := false
	collector, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &off, FRPRuntime: true})
	if err != nil {
		t.Fatal(err)
	}
	anchor := protocol.SourceAnchor("frp-poll-anchor")
	j.sourceAnchor.Store(&anchor)
	after := ""
	for i, v := range []protocol.Resource{first, second, first} {
		next, _, lost, err := collector.step(ctx, after)
		if err != nil || lost || next != v.Key() {
			t.Fatal("FRP traversal", next, err)
		}
		pub, err := sp.publication(ctx)
		if err != nil || pub.ResourceFeature != protocol.ResourceFeatureFRP || !pub.RequiresExtendedStorage() || pub.Validate() != nil {
			t.Fatal("FRP feature marker", err)
		}
		var got evidence.ManagedFRPEvidence
		if json.Unmarshal(pub.Observation, &got) != nil || got.Resource != v.Key() || got.Reading == nil || got.Reading.ProcessState != "verified" ||
			got.PeerState != "unmeasured" || got.ServiceState != "unmeasured" || got.SourceAnchor != anchor || got.RuntimeOrder.Sequence != uint64(i+1) {
			t.Fatal("FRP observation", got)
		}
		raw, _ := json.Marshal(v)
		if got.SpecSHA256 != protocol.Digest(raw) {
			t.Fatal("FRP spec identity")
		}
		if err = sp.Ack(ctx, pub.Stream, pub.Sequence); err != nil {
			t.Fatal(err)
		}
		after = next
	}
	afterOut, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, afterOut) || a.count != 2 {
		t.Fatal("FRP collection changed effects", err)
	}
	assertSQLiteVersion(t, sp.db, telemetryCurrent)
}
