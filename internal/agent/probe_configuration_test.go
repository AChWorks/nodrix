package agent

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/evidence"
	"github.com/AChWorks/nodrix/internal/protocol"
)

func probeResource(id string, port uint16) protocol.Resource {
	return protocol.Resource{Engine: "probe", Instance: id, Probe: &protocol.ProbeDefinition{
		Spec:     protocol.NativeProbeSpec{ID: id, Kind: "tcp", Layer: "endpoint", Address: "127.0.0.1", Port: port},
		Interval: "1h",
	}}
}

func probeCommand(id, action string, v protocol.Resource, fence int64, previous string) protocol.Command {
	c := cmd(id, action, v, fence)
	c.PreviousProbeRevision = previous
	return c
}

func probeReceipt(t *testing.T, j *Journal, c protocol.Command, source, state string) protocol.Receipt {
	t.Helper()
	r := execute(t, j, c, source, state)
	if err := r.ValidateFor(c, source); err != nil {
		t.Fatal("invalid receipt", r, err)
	}
	return r
}

func requireConfiguration(t *testing.T, j *Journal, id, state, revision string, scheduled bool) ProbeConfiguration {
	t.Helper()
	v, err := j.readProbeConfiguration(context.Background(), id)
	if err != nil || v.State != state || v.Revision != revision || v.ScheduledCollection != scheduled {
		t.Fatalf("configuration %s: %+v err=%v; want %s %s scheduled=%v", id, v, err, state, revision, scheduled)
	}
	return v
}

func TestManagedProbeConfigurationLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if j != nil {
			j.Close()
		}
	}()
	local := probeResource("local-file", port)
	cfg := &ReachabilitySelection{Parallelism: 2, Probes: []ProbeSchedule{local.Probe.Clone()}, DeclaredIDs: []string{"ambiguous"}}
	j.ConfigureProbeControl(cfg, true, true)
	requireConfiguration(t, j, "local-file", "local", "", true)
	requireConfiguration(t, j, "ambiguous", "conflict", "", false)

	central := probeResource("central", port)
	create := probeCommand("probe-create", "ensure", central, 0, "")
	first := probeReceipt(t, j, create, "remote", "verified")
	if first.ProbeRevision != create.Fingerprint() {
		t.Fatal(first)
	}
	requireConfiguration(t, j, "central", "managed", first.ProbeRevision, true)
	if again := probeReceipt(t, j, create, "remote", "verified"); again != first {
		t.Fatal("exact retry changed receipt")
	}
	bad := probeCommand("probe-stale", "ensure", central, 0, "")
	if r := probeReceipt(t, j, bad, "remote", "rejected"); r.ProbeRevision != first.ProbeRevision || !strings.Contains(r.Detail, "revision changed") {
		t.Fatal(r)
	}
	paused := central
	paused.Probe = &protocol.ProbeDefinition{Spec: central.Probe.Spec.Clone(), Interval: "2h", Paused: true}
	pause := probeCommand("probe-pause", "ensure", paused, 0, first.ProbeRevision)
	p := probeReceipt(t, j, pause, "remote", "verified")
	requireConfiguration(t, j, "central", "managed", p.ProbeRevision, false)
	// Invalid revision never replaces the last committed definition.
	badDef := central
	badDef.Probe = &protocol.ProbeDefinition{Spec: central.Probe.Spec.Clone(), Interval: "invalid"}
	if _, err := j.Execute(ctx, probeCommand("probe-invalid", "ensure", badDef, 0, p.ProbeRevision), "remote", nil); err == nil {
		t.Fatal("invalid definition admitted")
	}
	requireConfiguration(t, j, "central", "managed", p.ProbeRevision, false)
	// Offline local authority uses the same fence and operation receipts.
	take := probeReceipt(t, j, probeCommand("probe-take", "takeover", paused, 0, ""), "local", "verified")
	if take.CurrentFence != 1 || !take.LocalAuthority {
		t.Fatal(take)
	}
	probeReceipt(t, j, probeCommand("probe-old-remote", "ensure", central, 0, p.ProbeRevision), "remote", "rejected")
	probeReceipt(t, j, probeCommand("probe-current-remote", "ensure", central, 1, p.ProbeRevision), "remote", "rejected")
	edit := probeReceipt(t, j, probeCommand("probe-local-edit", "ensure", central, 1, p.ProbeRevision), "local", "verified")
	if !edit.LocalAuthority {
		t.Fatal(edit)
	}
	release := probeReceipt(t, j, probeCommand("probe-release", "release", central, 1, ""), "local", "verified")
	if release.LocalAuthority || release.CurrentFence != 2 || release.ProbeRevision != edit.ProbeRevision {
		t.Fatal(release)
	}
	// A-B-A content equality must not revive the initial revision.
	probeReceipt(t, j, probeCommand("probe-aba", "ensure", paused, 2, first.ProbeRevision), "remote", "rejected")
	retire := probeReceipt(t, j, probeCommand("probe-remove", "remove", central, 2, edit.ProbeRevision), "remote", "verified")
	requireConfiguration(t, j, "central", "retired", retire.ProbeRevision, false)
	probeReceipt(t, j, probeCommand("probe-stale-create", "ensure", central, 2, ""), "remote", "rejected")
	recreate := probeReceipt(t, j, probeCommand("probe-recreate", "ensure", central, 2, retire.ProbeRevision), "remote", "verified")
	requireConfiguration(t, j, "central", "managed", recreate.ProbeRevision, true)

	// A local declaration (including an independently invalid declaration
	// with a known ID) cannot be silently replaced by the Controller.
	probeReceipt(t, j, probeCommand("probe-file-overwrite", "ensure", local, 0, ""), "remote", "rejected")
	probeReceipt(t, j, probeCommand("probe-ambiguous-overwrite", "ensure", probeResource("ambiguous", port), 0, ""), "remote", "rejected")
	wrong := local
	wrong.Probe = &protocol.ProbeDefinition{Spec: local.Probe.Spec.Clone(), Interval: "7h"}
	probeReceipt(t, j, probeCommand("probe-wrong-adopt", "adopt", wrong, 0, ""), "remote", "rejected")
	adopt := probeReceipt(t, j, probeCommand("probe-adopt", "adopt", local, 0, ""), "remote", "verified")
	requireConfiguration(t, j, "local-file", "managed", adopt.ProbeRevision, true)
	remove := probeReceipt(t, j, probeCommand("probe-adopted-remove", "remove", local, 0, adopt.ProbeRevision), "remote", "verified")
	requireConfiguration(t, j, "local-file", "retired", remove.ProbeRevision, false)

	// Restart retains actual revisions, tombstones and adoption. No central
	// contact or reconstructed observation is needed to run the schedule.
	j.Close()
	j = nil
	j, err = Open(ctx, path, "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	j.ConfigureProbeControl(cfg, true, true)
	requireConfiguration(t, j, "local-file", "retired", remove.ProbeRevision, false)
	requireConfiguration(t, j, "central", "managed", recreate.ProbeRevision, true)
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	no := false
	collector, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	if err != nil {
		t.Fatal(err)
	}
	pos, _, _, err := collector.step(ctx, "")
	if err != nil || pos != central.Key() {
		t.Fatal(pos, err)
	}
	for len(collector.probes.active) > 0 {
		time.Sleep(time.Millisecond)
		if _, _, _, err = collector.step(ctx, pos); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
	}
	var v evidence.ProbeEvidence
	if err = json.Unmarshal(readTypedSpool(t, ctx, sp, central.Key()), &v); err != nil {
		t.Fatal(err)
	}
	if v.Outcome != "success" || v.ConfigurationRevision != recreate.ProbeRevision || v.ConfigurationOrigin != "managed" {
		t.Fatal(v)
	}
	// A changed local file definition becomes an explicit conflict and
	// does not silently re-use the earlier adoption.
	cfg.Probes[0] = wrong.Probe.Clone()
	j.ConfigureProbeControl(cfg, true, true)
	conflict := requireConfiguration(t, j, "local-file", "conflict", remove.ProbeRevision, true)
	if conflict.Effective == nil || conflict.Effective.Interval != "7h" {
		t.Fatal(conflict)
	}
	probeReceipt(t, j, probeCommand("probe-conflict-edit", "ensure", local, 0, remove.ProbeRevision), "remote", "rejected")
	newAdopt := probeReceipt(t, j, probeCommand("probe-readopt", "adopt", wrong, 0, remove.ProbeRevision), "remote", "verified")
	requireConfiguration(t, j, "local-file", "managed", newAdopt.ProbeRevision, true)

	// Disabling scheduled collection is not retirement or loss of state.
	j.ConfigureProbeControl(cfg, true, false)
	disabled := requireConfiguration(t, j, "central", "managed", recreate.ProbeRevision, false)
	if disabled.Effective == nil {
		t.Fatal("explicit definition lost", disabled)
	}
	j.ConfigureProbeControl(nil, false, false)
	requireConfiguration(t, j, "central", "unavailable", recreate.ProbeRevision, false)
	t.Log("MANAGED_PROBE_LIFECYCLE_PASS exact revisions, ABA/replay, local authority, adoption/retirement, restart/offline native acquisition and changed file conflict")
}

func TestManagedProbeSchedulerRevisionReplacement(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	j, err := Open(ctx, filepath.Join(t.TempDir(), "journal.db"), "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	j.ConfigureProbeControl(&ReachabilitySelection{Parallelism: 1}, true, true)
	a := probeResource("a", 80)
	b := probeResource("b", 80)
	ra := probeReceipt(t, j, probeCommand("create-a", "ensure", a, 0, ""), "remote", "verified")
	probeReceipt(t, j, probeCommand("create-b", "ensure", b, 0, ""), "remote", "verified")
	sp := openSpool(t, filepath.Join(t.TempDir(), "spool"), 1<<20)
	defer sp.Close()
	no := false
	c, err := NewTelemetryCollector(j, sp, time.Millisecond, time.Second, TelemetrySources{STLLinks: &no})
	if err != nil {
		t.Fatal(err)
	}
	c.refreshProbes(ctx)
	entered := make(chan context.Context, 1)
	release := make(chan struct{})
	c.probes.observe = func(read context.Context, node, epoch string, p evidence.NativeProbeSpec, ping string) evidence.ProbeEvidence {
		entered <- read
		<-release
		return captureProbe(read, node, epoch, p, ping)
	}
	_, _, _, err = c.step(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	active := <-entered
	// Make unrelated idle b not due; replacing a must preserve b's due time.
	due := time.Now().Add(time.Hour)
	c.probes.idle[0].next = due
	newA := a
	newA.Probe = &protocol.ProbeDefinition{Spec: a.Probe.Spec.Clone(), Interval: "3h", Paused: true}
	rp := probeReceipt(t, j, probeCommand("pause-a", "ensure", newA, 0, ra.ProbeRevision), "remote", "verified")
	c.refreshProbes(ctx)
	select {
	case <-active.Done():
	case <-ctx.Done():
		t.Fatal("old acquisition not canceled")
	}
	if len(c.probes.active) != 1 || c.probes.idle[0].next != due {
		t.Fatal("lost active slot or unrelated cadence")
	}
	resumed := probeReceipt(t, j, probeCommand("resume-a", "ensure", a, 0, rp.ProbeRevision), "remote", "verified")
	c.refreshProbes(ctx)
	if len(c.probes.active) != 1 || len(c.probes.idle) != 1 {
		t.Fatal("overlapping replacement")
	}
	close(release)
	for len(c.probes.active) > 0 {
		time.Sleep(time.Millisecond)
		if _, _, _, err = c.step(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
	}
	var old evidence.ProbeEvidence
	if err = json.Unmarshal(readTypedSpool(t, ctx, sp, a.Key()), &old); err != nil {
		t.Fatal(err)
	}
	if old.ConfigurationRevision != ra.ProbeRevision || c.probes.due("", time.Now()) != a.Key() || c.probes.desired[a.Key()].identity.revision != resumed.ProbeRevision {
		t.Fatal("old result or replacement revision lost", old)
	}
	t.Log("MANAGED_PROBE_SCHEDULER_REPLACEMENT_PASS canceled old revision retains slot and provenance, unaffected cadence preserved")
}
