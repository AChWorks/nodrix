package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
	"github.com/AChWorks/nodrix/internal/recovery"
)

func TestOfflineUpdateResolutionPreservesAdmission(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "journal.db")
	req := protocol.AgentUpdateRequest{AgentUpdateSelection: updateSelection("update-a", "node-a"), Version: protocol.Version, Epoch: "epoch-a", Actor: "fixture"}
	if _, err := ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, req, ""); err == nil {
		t.Fatal("missing journal accepted")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("missing journal created", err)
	}
	j, err := Open(ctx, path, req.Node, req.Epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "store")
	plan := protocol.Digest([]byte("plan"))
	if first, e := j.AdmitUpdate(ctx, req, store, plan); e != nil || !first {
		t.Fatal(first, e)
	}
	if _, err = ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, req, "fixture"); err == nil {
		t.Fatal("active journal resolution accepted")
	}
	j.Close()
	wrong := req
	wrong.Source = "other"
	if _, err = ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, wrong, "fixture"); err == nil {
		t.Fatal("changed request accepted")
	}
	wrong = req
	wrong.WriterGeneration = protocol.Digest([]byte("foreign"))
	if _, err = ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, wrong, "fixture"); err == nil {
		t.Fatal("foreign writer accepted")
	}
	resolution, err := ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, req, "native outcome reconciled")
	if err != nil || resolution.ValidateFor(req) != nil {
		t.Fatal(resolution, err)
	}
	replay, err := ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, req, "native outcome reconciled")
	if err != nil || !replay.Equal(resolution) {
		t.Fatal(replay, err)
	}
	if _, err = ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, req, "changed"); err == nil {
		t.Fatal("changed closure overwrote prior decision")
	}
	missing := req
	missing.ID = "lost-dispatch"
	if _, err = ResolveOfflineUpdate(ctx, path, req.Node, req.Epoch, missing, "no local effect admitted"); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "snapshot")
	manifest, err := BackupOfflineState(ctx, path, req.Node, req.Epoch, archive)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "restored")
	if err = StageOfflineState(ctx, archive, dest, manifest); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, filepath.Join(dest, recovery.AgentJournalMember)} {
		j, err = Open(ctx, p, req.Node, req.Epoch, nil)
		if err != nil {
			t.Fatal(err)
		}
		a, found, e := j.UpdateAdmission(ctx, req)
		if e != nil || !found || a.Store != store || a.PlanSHA256 != plan || a.Failure != "" {
			t.Fatal(a, found, e)
		}
		got, found, e := j.UpdateResolution(ctx, req)
		if e != nil || !found || !got.Equal(resolution) {
			t.Fatal(got, found, e)
		}
		if first, e := j.AdmitUpdate(ctx, req, store, plan); e != nil || first {
			t.Fatal(first, e)
		}
		a, found, e = j.UpdateAdmission(ctx, missing)
		if e != nil || !found || a.Failure != "local_resolution" {
			t.Fatal(a, found, e)
		}
		if first, e := j.AdmitUpdate(ctx, missing, store, plan); e == nil || first {
			t.Fatal("local closure tombstone became executable", first, e)
		}
		j.Close()
	}
}
