package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
)

func removalFixture(t *testing.T) (protocol.Resource, string, string, uint32) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "instance")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	v := protocol.Resource{Engine: "backhaul", Instance: "fixture", Backhaul: &protocol.Backhaul{Role: "server", Transport: "tcp", Tunnel: "127.0.0.1:9000", Entry: "127.0.0.1:9001", Backend: "127.0.0.1:9002", Credential: "fixture"}}
	binary := protocol.Digest([]byte("fixture binary"))
	spec, _ := json.Marshal(v)
	config := []byte("synthetic fixture configuration")
	marker, _ := json.Marshal(backhaulMarker{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: binary, Config: protocol.Digest(config)})
	for name, data := range map[string][]byte{"config.toml": config, "owner.json": marker} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	uid := uint32(os.Geteuid())
	if err := beginBackhaulRemoval(dir, marker, uid); err != nil {
		t.Fatal(err)
	}
	return v, dir, binary, uid
}

func TestBackhaulInterruptedRemovalBoundaries(t *testing.T) {
	for _, boundary := range []string{"config.toml", "owner.json", "instance", "instance.removing"} {
		for _, after := range []bool{false, true} {
			label := boundary + "/before"
			if after {
				label = boundary + "/after"
			}
			t.Run(label, func(t *testing.T) {
				v, dir, binary, uid := removalFixture(t)
				sibling := filepath.Join(filepath.Dir(dir), "sibling")
				if err := os.WriteFile(sibling, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
				interrupted := errors.New("injected interruption")
				err := finishBackhaulRemoval(v, dir, binary, uid, func(path string) error {
					if filepath.Base(path) != boundary {
						return os.Remove(path)
					}
					if after {
						if err := os.Remove(path); err != nil {
							return err
						}
					}
					return interrupted
				}, syncDir)
				if !errors.Is(err, interrupted) {
					t.Fatalf("expected injected boundary: %v", err)
				}
				// Re-read the on-disk record without carrying any in-memory state.
				r, err := readBackhaulRemoval(v, dir, binary, uid)
				if err != nil {
					t.Fatal(err)
				}
				if boundary == "instance.removing" && after {
					if r != nil {
						t.Fatal("proof unlink not visible")
					}
					// No successful final fsync occurred: visible absence must
					// not be accepted until independent durability confirmation.
					if err := confirmBackhaulAbsence(dir, uid, func(string) error { return interrupted }); !errors.Is(err, interrupted) {
						t.Fatalf("unconfirmed absence accepted: %v", err)
					}
				} else {
					if r == nil {
						t.Fatal("incomplete deletion lost ownership proof")
					}
					if err = finishBackhaulRemoval(v, dir, binary, uid, os.Remove, syncDir); err != nil {
						t.Fatal(err)
					}
				}
				if err := confirmBackhaulAbsence(dir, uid, syncDir); err != nil {
					t.Fatal(err)
				}
				for _, path := range []string{dir, removalPath(dir)} {
					if _, err = os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("not absent: %s %v", path, err)
					}
				}
				if data, err := os.ReadFile(sibling); err != nil || string(data) != "untouched" {
					t.Fatal("sibling affected", err)
				}
			})
		}
	}
}

func TestBackhaulRemovalPreservesForeignArtifacts(t *testing.T) {
	for _, change := range []string{"extra", "changed-config", "replaced-directory", "symlink"} {
		t.Run(change, func(t *testing.T) {
			v, dir, binary, uid := removalFixture(t)
			var foreign string
			switch change {
			case "extra":
				foreign = filepath.Join(dir, "foreign")
				if err := os.WriteFile(foreign, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			case "changed-config":
				foreign = filepath.Join(dir, "config.toml")
				if err := os.WriteFile(foreign, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			case "replaced-directory":
				if err := os.Rename(dir, dir+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				foreign = dir
			case "symlink":
				foreign = filepath.Join(dir, "config.toml")
				if err := os.Remove(foreign); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("owner.json", foreign); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			if err := finishBackhaulRemoval(v, dir, binary, uid, func(path string) error {
				calls++
				return os.Remove(path)
			}, syncDir); err == nil || calls != 0 {
				t.Fatalf("foreign state admitted: %v calls=%d", err, calls)
			}
			if _, err := os.Lstat(foreign); err != nil {
				t.Fatal("foreign artifact lost", err)
			}
			if _, err := os.Lstat(removalPath(dir)); err != nil {
				t.Fatal("durable proof lost", err)
			}
		})
	}
}

// Exported only in the test build so the external engine_test package can
// exercise the real native adapter through the production SQLite Journal.
// Runtime callers cannot supply filesystem fault functions.
type removalFaultFixture struct {
	Backhaul
	removeFile, syncDirectory func(string) error
}

func (b removalFaultFixture) Remove(ctx context.Context, v protocol.Resource) error {
	return b.Backhaul.remove(ctx, v, b.removeFile, b.syncDirectory)
}
func (b removalFaultFixture) Inspect(ctx context.Context, v protocol.Resource) (Observation, error) {
	return b.Backhaul.inspect(ctx, v, b.syncDirectory)
}
func BackhaulRemovalFaultFixtureForTest(b Backhaul, remove, syncDirectory func(string) error) Adapter {
	if syncDirectory == nil {
		syncDirectory = syncDir
	}
	return removalFaultFixture{b, remove, syncDirectory}
}

// An unlink can be visible before it is durable. Test both an interruption
// and a failed final fsync against real directory entries.
func TestBackhaulRemovalAbsenceDurability(t *testing.T) {
	v, dir, binary, uid := removalFixture(t)
	root := filepath.Dir(dir)
	fault := errors.New("injected directory sync failure")
	calls := 0
	err := finishBackhaulRemoval(v, dir, binary, uid, os.Remove, func(p string) error {
		if p == root {
			calls++
			if calls == 3 {
				return fault
			}
		}
		return syncDir(p)
	})
	if !errors.Is(err, fault) || calls != 3 {
		t.Fatalf("final durability failure not propagated: %v (parent calls %d)", err, calls)
	}
	for _, p := range []string{dir, removalPath(dir)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected visible absence: %s %v", p, err)
		}
	}
	if err := confirmBackhaulAbsence(dir, uid, func(p string) error {
		if p != root {
			t.Fatalf("wrong sync scope: %s", p)
		}
		return fault
	}); !errors.Is(err, fault) {
		t.Fatalf("accepted unconfirmed absence: %v", err)
	}
	if err := confirmBackhaulAbsence(dir, uid, syncDir); err != nil {
		t.Fatalf("could not recover durability confirmation: %v", err)
	}
	// An independently reappearing proof is not absence, even when its
	// parent sync succeeds. Never remove an unexpected artifact.
	if err := os.WriteFile(removalPath(dir), []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := confirmBackhaulAbsence(dir, uid, syncDir); !errors.Is(err, ErrForeign) {
		t.Fatalf("foreign artifact accepted as absence: %v", err)
	}
	if data, err := os.ReadFile(removalPath(dir)); err != nil || string(data) != "foreign" {
		t.Fatal("foreign artifact affected", err)
	}
}

func beginBackhaulRemoval(dir string, marker []byte, uid uint32) error {
	return beginNativeRemoval(dir, marker, uid, backhaulFileLayout)
}
func readBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32) (*backhaulRemoval, error) {
	return readNativeRemoval(backhaulIdentity(v, binary), dir, uid, backhaulFileLayout)
}
func finishBackhaulRemoval(v protocol.Resource, dir, binary string, uid uint32, remove, syncDirectory func(string) error) error {
	return finishNativeRemoval(backhaulIdentity(v, binary), dir, uid, backhaulFileLayout, remove, syncDirectory)
}
