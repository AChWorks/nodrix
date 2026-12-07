package agent

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestFRPRegistrationDurableCompatibility(t *testing.T) {
	ctx := context.Background()
	a := &frpFixtureAdapter{routeFixtureEngine{state: map[string]bool{}}}
	reg := engine.Registry{"frp": a}
	path := filepath.Join(t.TempDir(), "journal")
	j, err := Open(ctx, path, "node-a", "epoch-a", reg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { j.Close() }()
	v := frpServerResource("registered", "127.0.0.1:7000", "127.0.0.2")
	v.FRP.Server.Registration = &protocol.FRPRegistrationConfig{Bind: "127.0.0.1:7500", Credential: "observer"}
	c := cmd("registration-ensure", "ensure", v, 0)
	c.Version = c.WireVersion()
	execute(t, j, c, "remote", "verified")
	assertSQLiteVersion(t, j.db, journalVersionedCommands)
	before, err := j.Outbox(ctx)
	if err != nil {
		t.Fatal(err)
	}
	j.Close()
	j, err = Open(ctx, path, "node-a", "epoch-a", reg)
	if err != nil {
		t.Fatal(err)
	}
	after, err := j.Outbox(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("exact operation changed", err)
	}
	s, err := j.ObserveManagedFRP(ctx, v)
	if err != nil || s.Reading == nil {
		t.Fatal("missing runtime", err)
	}
	s.Reading.Registration = &engine.FRPRegistrationReading{Source: engine.FRPRegistrationSource, State: "observed", Listener: engine.ListenerEvidence{State: "verified", OwnedMatch: true}, Clients: []engine.FRPRegisteredClient{}, Proxies: []engine.FRPRegisteredProxy{}}
	spPath := filepath.Join(t.TempDir(), "spool")
	sp, err := OpenTelemetrySpool(ctx, spPath, "node-a", "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { sp.Close() }()
	if _, lost, e := sp.Append(ctx, s); e != nil || lost {
		t.Fatal("append", lost, e)
	}
	p, e := sp.publication(ctx)
	if e != nil || p.Validate() != nil || p.ResourceFeature != protocol.ResourceFeatureFRPRegistration {
		t.Fatal("wrong publication", e, p.ResourceFeature)
	}
	assertSQLiteVersion(t, sp.db, telemetryRegistration)
	sp.Close()
	sp, err = OpenTelemetrySpool(ctx, spPath, "node-a", "epoch-a", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	q, e := sp.publication(ctx)
	if e != nil || !reflect.DeepEqual(p, q) {
		t.Fatal("publication changed after reopen", e)
	}
	p.ResourceFeature = protocol.ResourceFeatureFRP
	if p.Validate() == nil {
		t.Fatal("downgraded marker accepted")
	}
}
