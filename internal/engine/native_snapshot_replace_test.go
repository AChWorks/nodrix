package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/AChWorks/nodrix/internal/certificates"
	"github.com/AChWorks/nodrix/internal/protocol"
)

type replacementFixture struct {
	dir           string
	layout        nativeFileLayout
	before, after nativeInstanceIdentity
	plan          nativeSnapshotReplacement
	old, next     map[string][]byte
	uid, gid      int
}

func makeReplacementFixture(t *testing.T, engine string) replacementFixture {
	t.Helper()
	f := replacementFixture{dir: filepath.Join(t.TempDir(), "owned"), uid: os.Geteuid(), gid: os.Getegid()}
	group := uint32(f.gid)
	f.layout = nativeFileLayout{Config: "config.json", Materials: []string{"token", "tls.crt", "tls.key", "ca.crt"}, Group: &group}
	if engine == "backhaul" {
		f.layout.Config = "config.toml"
		f.layout.Materials = []string{"tls.crt", "tls.key"}
		f.layout.Mutable = []string{backhaulUsageName}
	}
	f.before = nativeInstanceIdentity{Resource: engine + ":fixture", Spec: protocol.Digest([]byte("previous exact spec")), Binary: protocol.Digest([]byte("fixture binary"))}
	f.after = f.before
	f.after.Spec = protocol.Digest([]byte("next exact spec"))
	cert, key, err := certificates.SelfSigned([]string{"localhost"}, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert2, key2, err := certificates.SelfSigned([]string{"localhost"}, 2*time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.old = map[string][]byte{f.layout.Config: []byte("exact retained native configuration"), "tls.crt": cert, "tls.key": key}
	if engine == "frp" {
		f.old["token"] = []byte("original fixture token")
		f.old["ca.crt"] = []byte("original CA")
	} else {
		f.old[backhaulUsageName] = []byte("[{\"traffic\":42}]")
	}
	f.next = map[string][]byte{"tls.crt": cert2, "tls.key": key2}
	material := map[string][]byte{}
	for _, name := range f.layout.Materials {
		material[name] = f.old[name]
	}
	f.old["owner.json"], err = json.Marshal(f.before.marker(f.old[f.layout.Config], material))
	if err != nil {
		t.Fatal(err)
	}
	if err = publishNativeInstance(f.dir, f.uid, f.gid, f.gid, f.old, f.layout.Mutable...); err != nil {
		t.Fatal(err)
	}
	f.plan, err = prepareNativeSnapshotReplacement(f.before, f.after, f.dir, uint32(f.uid), f.layout, protocol.Digest([]byte("fixture operation")), f.next)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(key); clear(key2) })
	return f
}

func (f replacementFixture) exchange(target bool, sync func(string) error) error {
	return f.plan.exchange(f.dir, f.uid, f.gid, f.gid, f.layout, f.next, target, sync)
}

func (f replacementFixture) assertMaterial(t *testing.T, target bool) {
	t.Helper()
	want := f.old
	id := f.before
	if target {
		id = f.after
	}
	m, err := readNativeInstance(id, f.dir, uint32(f.uid), f.layout)
	if err != nil || m == nil {
		t.Fatal("exact snapshot unavailable", err)
	}
	for _, name := range append([]string{f.layout.Config}, f.layout.Materials...) {
		raw, err := os.ReadFile(filepath.Join(f.dir, name))
		value := want[name]
		if target && f.next[name] != nil {
			value = f.next[name]
		}
		if err != nil || !bytes.Equal(raw, value) {
			t.Fatal("changed unintended snapshot member", name, err)
		}
	}
	cert, _ := os.ReadFile(filepath.Join(f.dir, "tls.crt"))
	key, _ := os.ReadFile(filepath.Join(f.dir, "tls.key"))
	defer clear(key)
	if _, err := certificates.ParsePair(cert, key); err != nil {
		t.Fatal(err)
	}
}

func TestNativeSnapshotReplacementExactReplayAndRollback(t *testing.T) {
	for _, name := range []string{"frp", "backhaul"} {
		t.Run(name, func(t *testing.T) {
			f := makeReplacementFixture(t, name)
			f.assertMaterial(t, false)
			raw, err := json.Marshal(f.plan)
			if err != nil {
				t.Fatal(err)
			}
			// Persist/reopen private proof, not any private key or token bytes.
			for _, secret := range []string{"PRIVATE KEY", "original fixture token", "exact retained native configuration"} {
				if bytes.Contains(raw, []byte(secret)) {
					t.Fatal("private bytes in durable proof")
				}
			}
			var reopened nativeSnapshotReplacement
			if err = json.Unmarshal(raw, &reopened); err != nil || !reflect.DeepEqual(f.plan, reopened) {
				t.Fatal("proof round trip", err)
			}
			f.plan = reopened
			fault := errors.New("fixture interruption after atomic exchange")
			if err = f.exchange(true, func(string) error { return fault }); !errors.Is(err, fault) {
				t.Fatal("expected durability interruption", err)
			}
			if done, err := f.plan.current(f.dir, uint32(f.uid), f.layout); err != nil || !done {
				t.Fatal("exact target after interruption", err)
			}
			f.assertMaterial(t, true)
			if err = f.exchange(true, syncDir); err != nil {
				t.Fatal("resume", err)
			}
			if err = f.exchange(true, syncDir); err != nil {
				t.Fatal("idempotent replay", err)
			}
			if name == "backhaul" {
				raw, err := os.ReadFile(filepath.Join(f.dir, backhaulUsageName))
				if err != nil || !bytes.Equal(raw, f.old[backhaulUsageName]) {
					t.Fatal("usage lost", err)
				}
				if err = os.WriteFile(filepath.Join(f.dir, backhaulUsageName), []byte("[{\"traffic\":123}]"), 0660); err != nil {
					t.Fatal(err)
				}
			}
			if err = f.exchange(false, func(string) error { return fault }); !errors.Is(err, fault) {
				t.Fatal("expected rollback durability interruption", err)
			}
			if err = f.exchange(false, syncDir); err != nil {
				t.Fatal("rollback resume", err)
			}
			f.assertMaterial(t, false)
			if name == "backhaul" {
				raw, err := os.ReadFile(filepath.Join(f.dir, backhaulUsageName))
				if err != nil || string(raw) != "[{\"traffic\":123}]" {
					t.Fatal("newer usage lost on rollback", err)
				}
			}
			if done, err := f.plan.current(f.dir, uint32(f.uid), f.layout); err != nil || done {
				t.Fatal("original exact incarnation not restored", err)
			}
		})
	}
}

// Exercise the shared native exchange with configuration-only changes.
// This is private filesystem qualification, not a new operator action:
// rendering, service lifecycle and claim admission remain caller-owned.
func TestNativeSnapshotConfigurationReplacement(t *testing.T) {
	for _, engine := range []string{"frp", "backhaul"} {
		t.Run(engine, func(t *testing.T) {
			f := makeReplacementFixture(t, engine)
			f.next = map[string][]byte{f.layout.Config: []byte("selected new private configuration")}
			plan, err := prepareNativeSnapshotReplacement(f.before, f.after, f.dir, uint32(f.uid), f.layout, protocol.Digest([]byte("configuration edit")), f.next)
			if err != nil {
				t.Fatal(err)
			}
			f.plan = plan
			if plan.After.Config != protocol.Digest(f.next[f.layout.Config]) || plan.Before.Marker.Config == plan.After.Config ||
				!reflect.DeepEqual(plan.Before.Marker.Materials, plan.After.Materials) {
				t.Fatal("configuration-only preparation changed other immutable material")
			}
			f.assertMaterial(t, false)
			proof, err := json.Marshal(plan)
			if err != nil || bytes.Contains(proof, f.next[f.layout.Config]) {
				t.Fatal("private configuration copied into preparation", err)
			}
			// The prepared target must not be changed by subsequent input.
			correct := f.next[f.layout.Config]
			f.next[f.layout.Config] = []byte("different native configuration")
			if err = f.exchange(true, syncDir); err == nil {
				t.Fatal("changed configuration admitted")
			}
			f.assertMaterial(t, false)
			f.next[f.layout.Config] = correct
			for _, name := range []string{"owner.json", "../config", "unexpected", backhaulUsageName} {
				if name == f.layout.Config {
					continue
				}
				if _, err = prepareNativeSnapshotReplacement(f.before, f.after, f.dir, uint32(f.uid), f.layout,
					protocol.Digest([]byte("foreign edit")), map[string][]byte{name: []byte("not selected")}); err == nil {
					t.Fatal("unexpected snapshot member accepted", name)
				}
			}
			// An interruption after exchange is resolved by the exact target
			// proof, without needing the material source or re-rendering.
			interrupted := errors.New("interrupted directory sync")
			if err = f.exchange(true, func(string) error { return interrupted }); !errors.Is(err, interrupted) {
				t.Fatal("missing interrupted exchange", err)
			}
			f.assertMaterial(t, true)
			if err = f.plan.exchange(f.dir, f.uid, f.gid, f.gid, f.layout, nil, true, syncDir); err != nil {
				t.Fatal("exact configuration recovery", err)
			}
			if engine == "backhaul" {
				if err = os.WriteFile(filepath.Join(f.dir, backhaulUsageName), []byte("current usage"), 0660); err != nil {
					t.Fatal(err)
				}
			}
			if err = f.exchange(false, syncDir); err != nil {
				t.Fatal("configuration rollback", err)
			}
			f.assertMaterial(t, false)
			if engine == "backhaul" {
				raw, err := os.ReadFile(filepath.Join(f.dir, backhaulUsageName))
				if err != nil || string(raw) != "current usage" {
					t.Fatal("configuration rollback lost current usage", err)
				}
			}
		})
	}
}

func TestNativeSnapshotReplacementRejectsForeignOrChangedInputs(t *testing.T) {
	for _, change := range []string{"source material", "foreign target", "foreign mutable", "source incarnation", "removal", "new material"} {
		t.Run(change, func(t *testing.T) {
			f := makeReplacementFixture(t, "backhaul")
			var err error
			switch change {
			case "source material":
				err = os.WriteFile(filepath.Join(f.dir, "tls.crt"), []byte("altered"), 0640)
			case "foreign target":
				err = os.Mkdir(f.plan.slot(f.dir), 0750)
			case "foreign mutable":
				err = os.Remove(filepath.Join(f.dir, backhaulUsageName))
				if err == nil {
					err = os.Symlink(filepath.Join(f.dir, "tls.key"), filepath.Join(f.dir, backhaulUsageName))
				}
			case "source incarnation":
				err = os.Rename(f.dir, f.dir+".outside")
				if err == nil {
					err = publishNativeInstance(f.dir, f.uid, f.gid, f.gid, f.old, f.layout.Mutable...)
				}
			case "removal":
				err = beginNativeRemoval(f.dir, f.old["owner.json"], uint32(f.uid), f.layout)
			case "new material":
				f.next["tls.key"] = []byte("not the prepared material")
			}
			if err != nil {
				t.Fatal(err)
			}
			ownerBefore, err := os.ReadFile(filepath.Join(f.dir, "owner.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err = f.exchange(true, syncDir); err == nil {
				t.Fatal("accepted changed or foreign snapshot")
			}
			ownerAfter, err := os.ReadFile(filepath.Join(f.dir, "owner.json"))
			if err != nil || !bytes.Equal(ownerBefore, ownerAfter) {
				t.Fatal("foreign owner overwritten", err)
			}
		})
	}
}

func TestNativeSnapshotReplacementResumesStagedPair(t *testing.T) {
	f := makeReplacementFixture(t, "backhaul")
	if err := f.plan.stage(f.dir, f.uid, f.gid, f.gid, f.layout, f.next); err != nil {
		t.Fatal(err)
	}
	// Simulate data written after preparation but before the selected
	// service is stopped. Copy the last bytes, not a stale staged sample.
	if err := os.WriteFile(filepath.Join(f.dir, backhaulUsageName), []byte("retained final sample"), 0660); err != nil {
		t.Fatal(err)
	}
	if err := f.exchange(true, syncDir); err != nil {
		t.Fatal(err)
	}
	f.assertMaterial(t, true)
	raw, err := os.ReadFile(filepath.Join(f.dir, backhaulUsageName))
	if err != nil || string(raw) != "retained final sample" {
		t.Fatal("did not preserve stopped writer's last bytes", err)
	}
	// The prior immutable generation is still an independently qualified
	// pair. Neither certificate publication nor consumption changes it.
	store := filepath.Join(filepath.Dir(f.dir), "certificates")
	if _, err = certificates.Publish(context.Background(), store, f.old["tls.crt"], f.old["tls.key"], nil); err != nil {
		t.Fatal(err)
	}
}
