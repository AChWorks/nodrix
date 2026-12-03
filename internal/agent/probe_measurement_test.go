package agent

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/engine"
	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestExplicitMeasurementExactRevisionAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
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
	j.ConfigureProbeControl(nil, true, false)
	v := probeResource("explicit", uint16(l.Addr().(*net.TCPAddr).Port))
	v.Probe.Paused = true
	first := probeReceipt(t, j, probeCommand("explicit-setup", "ensure", v, 0, ""), "remote", "verified")
	c := probeCommand("explicit-run", "measure", v, 0, first.ProbeRevision)
	r := probeReceipt(t, j, c, "remote", "verified")
	if r.ProbeResult == nil || r.ProbeResult.Outcome != "success" || r.ProbeResult.ConfigurationRevision != first.ProbeRevision || r.Observed != "" {
		t.Fatal("actual measurement", r)
	}
	again := probeReceipt(t, j, c, "remote", "verified")
	if !again.Equal(r) {
		t.Fatal("replay changed receipt", again, r)
	}
	wrong := r
	vresult := *r.ProbeResult
	wrong.ProbeResult = &vresult
	wrong.ProbeResult.ConfigurationRevision = protocol.Digest([]byte("wrong"))
	if wrong.ValidateFor(c, "remote") == nil {
		t.Fatal("wrong revision accepted")
	}
	wrong = r
	wrong.ProbeResult = nil
	if wrong.ValidateFor(c, "remote") == nil {
		t.Fatal("missing result accepted")
	}
	canceled := probeCommand("explicit-cancel-before", "measure", v, 0, first.ProbeRevision)
	before, err := j.executeMeasurement(ctx, canceled, "remote", nil, true)
	if err != nil || before.State != "rejected" || before.ProbeResult != nil {
		t.Fatal("pre-admission cancellation", before, err)
	}
	// Native UDP fixture with no reply. A local configuration change
	// cannot block on the read-only attempt. Explicit cancel returns actual
	// canceled acquisition with the initially admitted revision.
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	old := v
	old.Probe = &protocol.ProbeDefinition{Spec: v.Probe.Spec.Clone(), Interval: "1h", Paused: true}
	old.Probe.Spec.Kind = "udp_echo"
	old.Probe.Spec.Port = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	updated := probeReceipt(t, j, probeCommand("explicit-udp", "ensure", old, 0, first.ProbeRevision), "remote", "verified")
	run := probeCommand("explicit-active", "measure", old, 0, updated.ProbeRevision)
	readCtx, stop := context.WithCancel(ctx)
	defer stop()
	type result struct {
		r   protocol.Receipt
		err error
	}
	done := make(chan result, 1)
	go func() { r, e := j.Execute(readCtx, run, "remote", nil); done <- result{r, e} }()
	udp.SetReadDeadline(time.Now().Add(3 * time.Second))
	packet := make([]byte, 64)
	if _, _, err = udp.ReadFrom(packet); err != nil {
		t.Fatal("native attempt not started", err)
	}
	latest := probeReceipt(t, j, probeCommand("explicit-edit-during", "ensure", v, 0, updated.ProbeRevision), "remote", "verified")
	stop()
	select {
	case got := <-done:
		if got.err != nil || got.r.State != "verified" || got.r.ProbeResult == nil || got.r.ProbeResult.Outcome != "canceled" || got.r.ProbeRevision != updated.ProbeRevision {
			t.Fatal(got)
		}
	case <-ctx.Done():
		t.Fatal("cancellation stalled", ctx.Err())
	}
	probeReceipt(t, j, probeCommand("explicit-stale", "measure", old, 0, updated.ProbeRevision), "remote", "rejected")
	interrupted := probeCommand("explicit-interrupted", "measure", v, 0, latest.ProbeRevision)
	if _, target, err := j.admitMeasurement(ctx, interrupted, "remote", nil, false); err != nil || target == nil {
		t.Fatal("fixture admission", err)
	}
	j.Close()
	j = nil
	// Offline backup verifies that independent pending reads do not
	// masquerade as unresolved native mutations.
	dest := filepath.Join(t.TempDir(), "backup")
	manifest, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", dest)
	if err != nil {
		t.Fatal("backup pending measurement", err)
	}
	staged := filepath.Join(t.TempDir(), "restored")
	if err = StageOfflineState(ctx, dest, staged, manifest); err != nil {
		t.Fatal("stage monitoring backup", err)
	}
	j, err = Open(ctx, filepath.Join(staged, recovery.AgentJournalMember), "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	j.ConfigureProbeControl(nil, true, false)
	restored := probeReceipt(t, j, c, "remote", "verified")
	if !restored.Equal(r) {
		t.Fatal("restored completed typed receipt changed", restored, r)
	}
	requireConfiguration(t, j, v.Instance, "managed", latest.ProbeRevision, false)
	lost := probeReceipt(t, j, interrupted, "remote", "uncertain")
	if lost.ProbeResult != nil {
		t.Fatal("interrupted result invented", lost)
	}
	probeReceipt(t, j, probeCommand("explicit-after-restart", "measure", v, 0, latest.ProbeRevision), "remote", "verified")
	t.Log("EXPLICIT_MEASUREMENT_PASS exact completed/canceled/rejected/uncertain results, paused and offline execution, concurrent config mutation, replay, backup, independent staged restore and reopen")
}

func TestPreMonitoringJournalBackup(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = j.db.ExecContext(ctx, "DROP TABLE probe_config_state"); err != nil {
		j.Close()
		t.Fatal(err)
	}
	j.Close()
	if _, err = BackupOfflineState(ctx, path, "node-a", "epoch-a", filepath.Join(t.TempDir(), "backup")); err != nil {
		t.Fatal("historical native backup must stay readable", err)
	}
	j, err = Open(ctx, path, "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	j.ConfigureProbeControl(nil, true, true)
	v := probeResource("new-probe", 80)
	probeReceipt(t, j, probeCommand("new-managed", "ensure", v, 0, ""), "remote", "verified")
	t.Log("PRE_MONITORING_BACKUP_PASS prior journal without additive metadata, native backup and startup migration")
}

func TestMonitoringBackupRejectsInconsistentMetadata(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "journal.db")
	j, err := Open(ctx, path, "node-a", "epoch-a", engine.Registry{})
	if err != nil {
		t.Fatal(err)
	}
	j.ConfigureProbeControl(nil, true, true)
	v := probeResource("corrupt-metadata", 80)
	probeReceipt(t, j, probeCommand("create", "ensure", v, 0, ""), "remote", "verified")
	if _, err = j.db.ExecContext(ctx, "DELETE FROM probe_config_state WHERE resource=?", v.Key()); err != nil {
		j.Close()
		t.Fatal(err)
	}
	j.Close()
	if _, err = BackupOfflineState(ctx, path, "node-a", "epoch-a", filepath.Join(t.TempDir(), "invalid")); err == nil {
		t.Fatal("missing exact monitoring metadata accepted as a verified backup")
	}
}
