package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/AChWorks/nodrix/internal/protocol"
	"golang.org/x/sys/unix"
)

type frpFileFixture struct {
	identity         nativeInstanceIdentity
	layout           nativeFileLayout
	dir, credentials string
	config           []byte
	refs             map[string]string
	uid              uint32
	marker           nativeInstanceMarker
}

func makeFRPFileFixture(t *testing.T) frpFileFixture {
	t.Helper()
	root := t.TempDir()
	credentials := filepath.Join(root, "credentials")
	if err := os.Mkdir(credentials, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"token-ref", "certificate-ref", "key-ref", "ca-ref"} {
		if err := os.WriteFile(filepath.Join(credentials, name), []byte("synthetic-material-"+name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	d := frpNativeDefinition{
		Server:    &frpServerConfig{BindAddr: "127.0.0.1", BindPort: 9000, ProxyBindAddr: "127.0.0.2", Transport: frpServerTransport{TLS: frpServerTLS{Force: true}}},
		Materials: frpMaterialRefs{Token: "token-ref", Certificate: "certificate-ref", Key: "key-ref", TrustedCA: "ca-ref"},
	}
	dir := filepath.Join(root, "instance")
	raw, refs, err := d.render(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := nativeInstanceIdentity{Resource: "frp:fixture", Spec: protocol.Digest([]byte("exact fixture spec")), Binary: protocol.Digest([]byte("fixture binary"))}
	layout := frpLayout(refs, uint32(os.Getegid()))
	if err = publishFRPFiles(id, raw, refs, credentials, dir, os.Geteuid(), os.Getegid(), os.Getegid(), ""); err != nil {
		t.Fatal(err)
	}
	marker, err := inspectFRPFiles(id, raw, dir, uint32(os.Geteuid()), layout)
	if err != nil || marker == nil {
		t.Fatal("exact native file set not verified", err)
	}
	return frpFileFixture{identity: id, layout: layout, dir: dir, credentials: credentials, config: raw, refs: refs, uid: uint32(os.Geteuid()), marker: *marker}
}
func TestFRPProtectedInstanceSnapshot(t *testing.T) {
	f := makeFRPFileFixture(t)
	if bytes.Contains(f.config, []byte("synthetic-material-")) {
		t.Fatal("secret value embedded in config")
	}
	for _, name := range f.layout.names() {
		st, err := os.Stat(filepath.Join(f.dir, name))
		want := os.FileMode(0640)
		if name == "owner.json" {
			want = 0600
		}
		if err != nil || st.Mode().Perm() != want {
			t.Fatal("protected publication mode", name, err)
		}
	}
	for _, ref := range f.refs {
		if err := os.Remove(filepath.Join(f.credentials, ref)); err != nil {
			t.Fatal(err)
		}
	}
	if m, err := inspectFRPFiles(f.identity, f.config, f.dir, f.uid, f.layout); err != nil || m == nil {
		t.Fatal("snapshot depends on removed credential source", err)
	}
	changed := append(append([]byte(nil), f.config...), ' ')
	if _, err := inspectFRPFiles(f.identity, changed, f.dir, f.uid, f.layout); !errors.Is(err, ErrForeign) {
		t.Fatal("different rendered intent accepted", err)
	}
	// A competing publication must not overwrite the original instance.
	if err := publishNativeInstance(f.dir, os.Geteuid(), os.Getegid(), os.Getegid(), map[string][]byte{"owner.json": []byte("foreign"), "config.json": []byte("foreign")}); err == nil {
		t.Fatal("overwrote existing instance")
	}
	if m, err := inspectFRPFiles(f.identity, f.config, f.dir, f.uid, f.layout); err != nil || m == nil {
		t.Fatal("original instance changed", err)
	}
	if err := beginFRPRemoval(f.marker, f.dir, f.uid, f.layout); err != nil {
		t.Fatal(err)
	}
	if err := finishFRPRemoval(f.identity, f.dir, f.uid, f.layout); err != nil {
		t.Fatal(err)
	}
	if err := confirmNativeAbsence(f.dir, f.uid, syncDir); err != nil {
		t.Fatal(err)
	}
}
func TestFRPProtectedRemovalInterruption(t *testing.T) {
	for _, boundary := range []string{"config.json", "ca.crt", "tls.crt", "tls.key", "token", "owner.json", "instance", "instance.removing"} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/after=%t", boundary, after), func(t *testing.T) {
				f := makeFRPFileFixture(t)
				sibling := filepath.Join(filepath.Dir(f.dir), "sibling")
				if err := os.WriteFile(sibling, []byte("unrelated"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := beginFRPRemoval(f.marker, f.dir, f.uid, f.layout); err != nil {
					t.Fatal(err)
				}
				fault := errors.New("fixture interruption")
				err := finishNativeRemoval(f.identity, f.dir, f.uid, f.layout, func(path string) error {
					if filepath.Base(path) != boundary {
						return os.Remove(path)
					}
					if after {
						if err := os.Remove(path); err != nil {
							return err
						}
					}
					return fault
				}, syncDir)
				if !errors.Is(err, fault) {
					t.Fatal("fault did not reach boundary", err)
				}
				proof, err := readNativeRemoval(f.identity, f.dir, f.uid, f.layout)
				if err != nil {
					t.Fatal("cannot reopen durable ownership proof", err)
				}
				if boundary == "instance.removing" && after {
					if proof != nil {
						t.Fatal("removed proof unexpectedly present")
					}
					if err := confirmNativeAbsence(f.dir, f.uid, func(string) error { return fault }); !errors.Is(err, fault) {
						t.Fatal("visible but unconfirmed absence accepted", err)
					}
				} else {
					if proof == nil {
						t.Fatal("lost removal proof")
					}
					if err := finishFRPRemoval(f.identity, f.dir, f.uid, f.layout); err != nil {
						t.Fatal(err)
					}
				}
				if err := confirmNativeAbsence(f.dir, f.uid, syncDir); err != nil {
					t.Fatal(err)
				}
				if raw, err := os.ReadFile(sibling); err != nil || string(raw) != "unrelated" {
					t.Fatal("sibling affected", err)
				}
			})
		}
	}
}
func TestFRPProtectedFileTampering(t *testing.T) {
	for _, change := range []string{"token-content", "token-mode", "symlink", "fifo", "extra", "marker-extra", "replaced-directory"} {
		t.Run(change, func(t *testing.T) {
			f := makeFRPFileFixture(t)
			if err := beginFRPRemoval(f.marker, f.dir, f.uid, f.layout); err != nil {
				t.Fatal(err)
			}
			token := filepath.Join(f.dir, "token")
			var err error
			switch change {
			case "token-content":
				err = os.WriteFile(token, []byte("changed"), 0640)
			case "token-mode":
				err = os.Chmod(token, 0644)
			case "symlink":
				if err = os.Remove(token); err == nil {
					err = os.Symlink("owner.json", token)
				}
			case "fifo":
				if err = os.Remove(token); err == nil {
					err = unix.Mkfifo(token, 0640)
				}
			case "extra":
				err = os.WriteFile(filepath.Join(f.dir, "unrelated"), []byte("foreign"), 0600)
			case "marker-extra":
				proof, readErr := readNativeRemoval(f.identity, f.dir, f.uid, f.layout)
				if readErr != nil {
					t.Fatal(readErr)
				}
				proof.Marker.Materials["../foreign"] = protocol.Digest([]byte("unrelated"))
				raw, _ := json.Marshal(proof)
				err = os.WriteFile(removalPath(f.dir), raw, 0600)
			case "replaced-directory":
				if err = os.Rename(f.dir, f.dir+".original"); err == nil {
					err = os.Mkdir(f.dir, 0750)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			err = finishNativeRemoval(f.identity, f.dir, f.uid, f.layout, func(string) error { calls++; return nil }, syncDir)
			if err == nil || calls != 0 {
				t.Fatal("unverified removal admitted", change, calls, err)
			}
			if _, err = os.Lstat(removalPath(f.dir)); err != nil {
				t.Fatal("lost proof", err)
			}
		})
	}
}
func TestFRPNativeDefinitionMaterialPaths(t *testing.T) {
	d := frpNativeDefinition{Client: &frpClientConfig{ServerAddr: "127.0.0.1", ServerPort: 9000}, Materials: frpMaterialRefs{Token: "fixture"}}
	for _, change := range []string{"path", "token-source", "tls-path", "key-without-cert", "role"} {
		x := d
		c := *d.Client
		x.Client = &c
		switch change {
		case "path":
			x.Materials.Token = "../credential"
		case "token-source":
			c.Auth = frpFileAuth("/arbitrary/path")
		case "tls-path":
			c.Transport.TLS.KeyFile = "/arbitrary/path"
		case "key-without-cert":
			x.Materials.Key = "key"
		case "role":
			x.Server = &frpServerConfig{}
		}
		if _, _, err := x.render(t.TempDir()); err == nil {
			t.Fatal("invalid typed material intent accepted", change)
		}
	}
}
func TestNativeBackhaulLegacyMarkerEncoding(t *testing.T) {
	m := backhaulMarker{Resource: "backhaul:fixture", Spec: "spec", Binary: "binary", Config: "config"}
	raw, err := json.Marshal(m)
	if err != nil || string(raw) != `{"Resource":"backhaul:fixture","Spec":"spec","Binary":"binary","Config":"config"}` {
		t.Fatal("legacy marker changed", string(raw), err)
	}
	proof, err := json.Marshal(backhaulRemoval{Marker: m, Dev: 1, Ino: 2})
	if err != nil || string(proof) != `{"Marker":{"Resource":"backhaul:fixture","Spec":"spec","Binary":"binary","Config":"config"},"Dev":1,"Ino":2}` {
		t.Fatal("legacy removal proof changed", string(proof), err)
	}
}
func TestFRPControlReady(t *testing.T) {
	control := "tcp:127.0.0.1:7000"
	own := "tcp LISTEN 0 4096 127.0.0.1:7000 0.0.0.0:* users:((\"frps\",pid=123,fd=7))"
	foreign := "tcp LISTEN 0 4096 127.0.0.1:7000 0.0.0.0:* users:((\"foreign\",pid=999,fd=7))"
	proxy := "udp UNCONN 0 0 127.0.0.2:9000 0.0.0.0:* users:((\"frps\",pid=123,fd=8))"
	for _, tc := range []struct {
		raw   string
		ready bool
	}{
		{own, true}, {own + "\n" + proxy, true}, {proxy, false}, {own + "\n" + foreign, false}, {strings.Split(own, " users:")[0], false}, {own + "\nmalformed", false},
	} {
		ready, detail := frpControlReady(tc.raw, control, 123)
		if ready != tc.ready || ready && !strings.Contains(detail, "not measured") {
			t.Fatal("incorrect local-only readiness", tc.ready, ready, detail)
		}
	}
}

func TestNativeInstanceAndRemovalRejectChangedUnit(t *testing.T) {
	f := makeFRPFileFixture(t)
	changed := f.identity
	changed.Unit = "independent@fixture.service"
	if _, err := readNativeInstance(changed, f.dir, f.uid, f.layout); !errors.Is(err, ErrForeign) {
		t.Fatal("changed unit adopted an existing instance", err)
	}
	if err := beginFRPRemoval(f.marker, f.dir, f.uid, f.layout); err != nil {
		t.Fatal(err)
	}
	if _, err := readNativeRemoval(changed, f.dir, f.uid, f.layout); !errors.Is(err, ErrForeign) {
		t.Fatal("changed unit adopted removal proof", err)
	}
	if err := finishFRPRemoval(f.identity, f.dir, f.uid, f.layout); err != nil {
		t.Fatal(err)
	}
}

// An omitted Resource used to render explicit retry. Keep the exact owned
// historical snapshot without touching bytes, marker, material or spec.
// A new omitted Resource uses the native default; explicit choices are
// distinct and do not accept a different config as a historical default.
func TestFRPLoginFailureNativeDefaultAndRetainedRendering(t *testing.T) {
	for _, tc := range []struct {
		name     string
		value    *bool
		retained bool
	}{
		{"new-omitted", nil, false},
		{"retained-omitted", nil, true},
		{"explicit-retry", new(bool), false},
		{"explicit-exit", func() *bool { v := true; return &v }(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			uid, gid := os.Geteuid(), os.Getegid()
			credentials, dir := filepath.Join(root, "credentials"), filepath.Join(root, "instance")
			if err := os.Mkdir(credentials, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(credentials, "token"), []byte("synthetic-token"), 0600); err != nil {
				t.Fatal(err)
			}
			v := protocol.Resource{Engine: "frp", Instance: "fixture", FRP: &protocol.FRP{Credential: "token", Client: &protocol.FRPClient{
				Server: "127.0.0.1:7000", LoginFailExit: tc.value, Proxies: []protocol.FRPProxy{{Name: "literal-{{fixture}}", Protocol: "tcp", Backend: "localhost:8080", RemotePort: 8081}},
			}}}
			spec, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			d, err := frpDefinition(v)
			if err != nil {
				t.Fatal(err)
			}
			expected, refs, err := d.render(dir)
			if err != nil {
				t.Fatal(err)
			}
			var projection frpClientConfig
			if err = json.Unmarshal(expected, &projection); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(projection.LoginFailExit, tc.value) || bytes.Contains(expected, []byte("loginFailExit")) != (tc.value != nil) {
				t.Fatal("native omission/explicit value lost")
			}
			original := expected
			if tc.retained {
				projection.LoginFailExit = new(bool)
				original, err = renderFRPClient(projection)
				if err != nil {
					t.Fatal(err)
				}
			}
			id := nativeInstanceIdentity{Resource: v.Key(), Spec: protocol.Digest(spec), Binary: protocol.Digest([]byte("original binary"))}
			layout := frpLayout(refs, uint32(gid))
			if err = publishFRPFiles(id, original, refs, credentials, dir, uid, gid, gid, ""); err != nil {
				t.Fatal(err)
			}
			marker, err := inspectFRPFiles(id, expected, dir, uint32(uid), layout)
			if err != nil || marker == nil || marker.Config != protocol.Digest(original) {
				t.Fatal("exact snapshot rejected", err)
			}
			// A provisioner's old token need not exist for readback or version migration.
			if err = os.Remove(filepath.Join(credentials, "token")); err != nil {
				t.Fatal(err)
			}
			target := id
			target.Binary = protocol.Digest([]byte("updated binary"))
			rebind, err := prepareNativeSnapshotRebind(id, target, dir, uint32(uid), layout)
			if err != nil {
				t.Fatal(err)
			}
			if err = rebind.commit(dir, uint32(uid), layout, syncDir); err != nil {
				t.Fatal(err)
			}
			m, err := inspectFRPFiles(target, expected, dir, uint32(uid), layout)
			if err != nil || m == nil || m.Config != marker.Config {
				t.Fatal("retained config lost on version migration", err)
			}
			got, err := os.ReadFile(filepath.Join(dir, layout.Config))
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("retained config bytes rewritten", err)
			}
			// A different explicit choice, proxy, material or spec is never
			// accepted by the omission compatibility check.
			for _, change := range []func(*frpClientConfig){
				func(c *frpClientConfig) {
					x := true
					if tc.value != nil {
						x = !*tc.value
					}
					c.LoginFailExit = &x
				},
				func(c *frpClientConfig) { c.Proxies[0].RemotePort++ },
				func(c *frpClientConfig) { c.Auth.TokenSource.File.Path += "-different" },
			} {
				var changed frpClientConfig
				if err = json.Unmarshal(expected, &changed); err != nil {
					t.Fatal(err)
				}
				change(&changed)
				raw, err := renderFRPClient(changed)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = inspectFRPFiles(target, raw, dir, uint32(uid), layout); !errors.Is(err, ErrForeign) {
					t.Fatal("changed projection accepted", err)
				}
			}
			foreign := target
			foreign.Spec = protocol.Digest([]byte("different reviewed intent"))
			if _, err = inspectFRPFiles(foreign, expected, dir, uint32(uid), layout); !errors.Is(err, ErrForeign) {
				t.Fatal("changed intent accepted", err)
			}
			if err = beginFRPRemoval(*m, dir, uint32(uid), layout); err != nil {
				t.Fatal(err)
			}
			if err = finishFRPRemoval(target, dir, uint32(uid), layout); err != nil {
				t.Fatal(err)
			}
		})
	}
}
