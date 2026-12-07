package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func selectedSnapshotIdentity(i nativeInstanceIdentity) nativeInstanceIdentity {
	i.Binary = protocol.Digest([]byte("next selected version"))
	i.Unit = "independent@fixture.service"
	return i
}

func TestNativeSnapshotRebindRetainsFiles(t *testing.T) {
	for _, engine := range []string{"frp", "backhaul"} {
		t.Run(engine, func(t *testing.T) {
			uid, gid := os.Geteuid(), os.Getegid()
			f := makeFRPFileFixture(t)
			if engine == "backhaul" {
				f.dir = filepath.Join(t.TempDir(), "instance")
				f.identity.Resource = "backhaul:fixture"
				f.identity.Unit = ""
				f.layout = backhaulFileLayout
				f.config = []byte("[client]\ntoken = \"synthetic retained material\"\n")
				f.marker = f.identity.marker(f.config, nil)
				raw, err := json.Marshal(f.marker)
				if err != nil {
					t.Fatal(err)
				}
				if err := publishNativeInstance(f.dir, uid, gid, gid, map[string][]byte{
					f.layout.Config: f.config, "owner.json": raw,
				}); err != nil {
					t.Fatal(err)
				}
			}
			// No later operation can read the original provisioner inputs.
			for _, ref := range f.refs {
				if err := os.Remove(filepath.Join(f.credentials, ref)); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Remove(f.credentials); err != nil {
				t.Fatal(err)
			}
			dirBefore, err := os.Stat(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			type originalFile struct {
				info os.FileInfo
				raw  []byte
			}
			files := map[string]originalFile{}
			for _, name := range f.layout.names() {
				if name == "owner.json" {
					continue
				}
				path := filepath.Join(f.dir, name)
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				files[name] = originalFile{info, raw}
			}
			old := f.identity
			next := selectedSnapshotIdentity(old)
			p, err := prepareNativeSnapshotRebind(old, next, f.dir, f.uid, f.layout)
			if err != nil {
				t.Fatal(err)
			}
			// The first fsync can fail after the rename. The same prepared
			// transfer must verify the new marker and finish durability.
			fault := errors.New("fixture fsync interruption")
			if err := p.commit(f.dir, f.uid, f.layout, func(string) error { return fault }); !errors.Is(err, fault) {
				t.Fatal("expected uncertain durability outcome", err)
			}
			if _, err := readNativeInstance(old, f.dir, f.uid, f.layout); !errors.Is(err, ErrForeign) {
				t.Fatal("old identity silently accepted target state", err)
			}
			if done, err := p.current(f.dir, f.uid, f.layout); !done || err != nil {
				t.Fatal("exact target not recoverable after fsync failure", err)
			}
			for i := 0; i < 2; i++ {
				if err := p.commit(f.dir, f.uid, f.layout, syncDir); err != nil {
					t.Fatal("exact migration replay failed", err)
				}
			}
			m, err := readNativeInstance(next, f.dir, f.uid, f.layout)
			if err != nil || m == nil || m.Config != f.marker.Config || !reflect.DeepEqual(m.Materials, f.marker.Materials) {
				t.Fatal("migration did not preserve snapshot", err)
			}
			rollback, err := prepareNativeSnapshotRebind(next, old, f.dir, f.uid, f.layout)
			if err != nil {
				t.Fatal(err)
			}
			if err := rollback.commit(f.dir, f.uid, f.layout, syncDir); err != nil {
				t.Fatal(err)
			}
			m, err = readNativeInstance(old, f.dir, f.uid, f.layout)
			if err != nil || m == nil || !reflect.DeepEqual(*m, f.marker) {
				t.Fatal("rollback did not restore original binding", err)
			}
			dirAfter, err := os.Stat(f.dir)
			if err != nil || !os.SameFile(dirBefore, dirAfter) {
				t.Fatal("snapshot directory was replaced", err)
			}
			for name, want := range files {
				path := filepath.Join(f.dir, name)
				info, err := os.Stat(path)
				if err != nil || !os.SameFile(info, want.info) || info.Mode() != want.info.Mode() {
					t.Fatal("snapshot file identity or permissions changed", name, err)
				}
				raw, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(raw, want.raw) {
					t.Fatal("snapshot bytes changed", name, err)
				}
			}
		})
	}
}

func TestNativeSnapshotRebindRejectsDrift(t *testing.T) {
	for _, change := range []string{"spec", "resource", "removal", "tamper", "directory", "third-selection", "foreign-entry"} {
		t.Run(change, func(t *testing.T) {
			f := makeFRPFileFixture(t)
			next := selectedSnapshotIdentity(f.identity)
			p, err := prepareNativeSnapshotRebind(f.identity, next, f.dir, f.uid, f.layout)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "spec":
				next.Spec = protocol.Digest([]byte("different intent"))
				if _, err = prepareNativeSnapshotRebind(f.identity, next, f.dir, f.uid, f.layout); err == nil {
					t.Fatal("accepted changed spec")
				}
				return
			case "resource":
				next.Resource = "frp:foreign"
				if _, err = prepareNativeSnapshotRebind(f.identity, next, f.dir, f.uid, f.layout); err == nil {
					t.Fatal("accepted changed resource")
				}
				return
			case "removal":
				err = beginFRPRemoval(f.marker, f.dir, f.uid, f.layout)
			case "tamper":
				err = os.WriteFile(filepath.Join(f.dir, "token"), []byte("different fixture material"), 0640)
			case "directory":
				// Even an independently published identical snapshot is a
				// different directory incarnation, not the prepared state.
				err = os.Rename(f.dir, f.dir+".original")
				if err == nil {
					err = publishFRPFiles(f.identity, f.config, f.refs, f.credentials, f.dir, os.Geteuid(), os.Getegid(), os.Getegid(), "")
				}
			case "third-selection":
				third := next
				third.Binary = protocol.Digest([]byte("another selected version"))
				other, e := prepareNativeSnapshotRebind(f.identity, third, f.dir, f.uid, f.layout)
				if e != nil {
					t.Fatal(e)
				}
				err = other.commit(f.dir, f.uid, f.layout, syncDir)
			case "foreign-entry":
				err = os.WriteFile(filepath.Join(f.dir, "unrelated"), []byte("untouched"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(f.dir, "owner.json"))
			if err != nil {
				t.Fatal(err)
			}
			syncs := 0
			if err := p.commit(f.dir, f.uid, f.layout, func(string) error { syncs++; return nil }); err == nil || syncs != 0 {
				t.Fatal("drift admitted", change, syncs, err)
			}
			after, err := os.ReadFile(filepath.Join(f.dir, "owner.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("failed migration modified owner marker", err)
			}
		})
	}
}
