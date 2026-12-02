package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func TestWriterBindingPreservesJournalAndSpool(t *testing.T) {
	ctx := context.Background()
	for _, version := range []int{1, 2} {
		t.Run(map[int]string{1: "legacy", 2: "qualified"}[version], func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "journal.db")
			a := &fakeEngine{state: map[string]bool{}}
			j := open(t, path, a)
			v, pending := recoveryResources()
			old := cmd("old", "ensure", v, 0)
			execute(t, j, old, "remote", "verified")
			ev, err := j.Outbox(ctx)
			if err != nil || len(ev) != 1 || j.MarkSent(ctx, ev[0]) != nil {
				t.Fatal("old receipt fixture", err)
			}
			execute(t, j, cmd("take", "takeover", v, 0), "local", "verified")
			a.fail = true
			execute(t, j, cmd("uncertain", "ensure", pending, 0), "remote", "uncertain")
			if version == 1 {
				if _, err := j.db.ExecContext(ctx, "UPDATE operations SET id=substr(id,instr(id,':')+1); UPDATE resources SET pending='uncertain' WHERE pending IS NOT NULL; PRAGMA user_version=1"); err != nil {
					j.Close()
					t.Fatal(err)
				}
			}
			next := protocol.Digest([]byte("new-controller-fixture"))
			successor := protocol.Digest([]byte("successor-fixture"))
			if _, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", next); err == nil {
				j.Close()
				t.Fatal("bound an active journal")
			}
			j.Close()
			sp := openSpool(t, path, 1<<20)
			if _, _, err := sp.Append(ctx, fixtureObservation()); err != nil {
				sp.Close()
				t.Fatal(err)
			}
			sp.Close()
			spoolDigest := fileDigest(t, path+".telemetry")
			beforePath := filepath.Join(dir, "before")
			m, err := BackupOfflineState(ctx, path, "node-a", "epoch-a", beforePath)
			if err != nil {
				t.Fatal(err)
			}
			before, err := StageOfflineManagement(ctx, beforePath, filepath.Join(dir, "before-stage"), m)
			if err != nil || before.Evidence == nil {
				t.Fatal("before", err)
			}
			occupied := filepath.Join(dir, "occupied")
			if err := os.Mkdir(occupied, 0700); err != nil {
				t.Fatal(err)
			}
			if _, _, err := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", occupied, "", next); err == nil {
				t.Fatal("occupied capture destination accepted")
			}
			if _, err := BindWriterGeneration(ctx, path, "wrong-node", "epoch-a", "", next); err == nil {
				t.Fatal("wrong node selected")
			}
			boundPath := filepath.Join(dir, "bound")
			binding, manifest, err := BindAndBackupWriterGeneration(ctx, path, "node-a", "epoch-a", boundPath, "", next)
			if err != nil || binding.Generation != next || manifest.Components[0].SchemaVersion != 3 {
				t.Fatal("bind/capture", binding, err)
			}
			h, err := StageWriterHandover(ctx, boundPath, filepath.Join(dir, "handover"), manifest)
			if err != nil || h.Generation != next || h.PreviousGeneration != "" || len(h.Operations) != 3 || !reflect.DeepEqual(h.Resources, before.Evidence.Resources) {
				t.Fatal("handover lost source state", err)
			}
			if fileDigest(t, path+".telemetry") != spoolDigest || manifest.Components[1].SHA256 != m.Components[1].SHA256 {
				t.Fatal("binding changed telemetry spool")
			}
			after, err := StageOfflineManagement(ctx, boundPath, filepath.Join(dir, "after-stage"), manifest)
			if err != nil || after.Evidence == nil || after.Evidence.WriterGeneration != next ||
				!reflect.DeepEqual(after.Evidence.Operations, before.Evidence.Operations) ||
				!reflect.DeepEqual(after.Evidence.Resources, before.Evidence.Resources) {
				t.Fatal("historical evidence altered", err)
			}
			b, err := json.Marshal(h)
			if err != nil {
				t.Fatal(err)
			}
			var public map[string]json.RawMessage
			if err := json.Unmarshal(b, &public); err != nil || public["Operations"] != nil || public["operations"] != nil {
				t.Fatal("raw handover operations escaped")
			}
			if binding, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", "", next); err != nil || binding.Generation != next {
				t.Fatal("cannot observe identical committed binding", err)
			}
			a.fail = false
			j = open(t, path, a)
			if j.writerGeneration != next {
				j.Close()
				t.Fatal("startup lost binding")
			}
			count := a.count
			if _, err := j.Execute(ctx, old, "remote", nil); err == nil {
				j.Close()
				t.Fatal("retired writer replay accepted")
			}
			fresh := cmd("new-inspect", "inspect", v, 1)
			fresh.WriterGeneration = next
			execute(t, j, fresh, "remote", "verified")
			execute(t, j, cmd("readback", "reconcile", pending, 0), "local", "verified")
			if a.count != count {
				j.Close()
				t.Fatal("readback replayed effect")
			}
			j.Close()
			if _, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", next, successor); err != nil {
				t.Fatal(err)
			}
			if _, err := BindWriterGeneration(ctx, path, "node-a", "epoch-a", successor, next); err == nil {
				t.Fatal("retired key reused")
			}
			j = open(t, path, a)
			defer j.Close()
			if _, err := j.Execute(ctx, fresh, "remote", nil); err == nil || j.writerGeneration != successor {
				t.Fatal("successor lost durable fencing", err)
			}
			fresh.ID = "successor-inspect"
			fresh.WriterGeneration = successor
			execute(t, j, fresh, "remote", "verified")
		})
	}
}
